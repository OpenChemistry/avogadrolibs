/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "fluctuationdialog.h"

#include "plotconformer.h"

#include <avogadro/core/elements.h>
#include <avogadro/core/hiddenatoms.h>
#include <avogadro/core/residue.h>
#include <avogadro/qtgui/chartwidget.h>
#include <avogadro/qtgui/conformerquantitytranslator.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <QtCore/QLocale>
#include <QtCore/QSignalBlocker>
#include <QtGui/QColor>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QVBoxLayout>

#include <algorithm>
#include <cctype>

using Avogadro::QtGui::Molecule;

namespace Avogadro::QtPlugins {

namespace {

// More points than this in a line run into each other and hide it.
constexpr size_t MaximumMarkers = 100;

// The hue used when drawing residues of this chain. Those colors are pastels
// meant for a dark scene, so deepen them to show on a white chart.
QtGui::color4ub chainColor(char chainId)
{
  Core::Residue chain;
  chain.setChainId(chainId);
  const Vector3ub rgb = chain.color();
  int hue = 0;
  int saturation = 0;
  int value = 0;
  QColor(rgb[0], rgb[1], rgb[2]).getHsv(&hue, &saturation, &value);
  if (hue >= 0) // not a gray
    saturation = std::max(saturation, 180);
  const QColor deep =
    QColor::fromHsv(hue, saturation, std::min(value, 190)).toRgb();
  return { static_cast<unsigned char>(deep.red()),
           static_cast<unsigned char>(deep.green()),
           static_cast<unsigned char>(deep.blue()), 255 };
}

} // namespace

FluctuationDialog::FluctuationDialog(QWidget* parent_)
  : QDialog(parent_), m_layerManager("PlotConformer"),
    m_chartWidget(new QtGui::ChartWidget(this)),
    m_modeCombo(new QComboBox(this)),
    m_selectedOnlyCheck(
      new QCheckBox(PlotConformer::tr("Selected atoms only"), this)),
    m_countedAtomsLabel(new QLabel(this)), m_pointLabel(new QLabel(this))
{
  setWindowTitle(tr("Atomic Fluctuations"));
  resize(600, 450);

  m_modeCombo->setObjectName("modeCombo");
  m_selectedOnlyCheck->setObjectName("selectedOnlyCheck");
  m_pointLabel->setObjectName("pointLabel");
  m_countedAtomsLabel->setTextFormat(Qt::PlainText);
  m_pointLabel->setTextFormat(Qt::PlainText);

  auto* mainLayout = new QVBoxLayout(this);
  mainLayout->addWidget(m_chartWidget, 1);
  mainLayout->addWidget(m_pointLabel);

  auto* modeLayout = new QHBoxLayout;
  auto* modeLabel = new QLabel(tr("Plot by:"), this);
  modeLabel->setBuddy(m_modeCombo);
  modeLayout->addWidget(modeLabel);
  modeLayout->addWidget(m_modeCombo);
  modeLayout->addStretch();
  mainLayout->addLayout(modeLayout);

  auto* atomsLayout = new QHBoxLayout;
  atomsLayout->addWidget(m_selectedOnlyCheck);
  atomsLayout->addWidget(m_countedAtomsLabel);
  atomsLayout->addStretch();
  mainLayout->addLayout(atomsLayout);

  connect(m_chartWidget, &QtGui::ChartWidget::clicked, this,
          &FluctuationDialog::clicked);
  connect(m_modeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
          this, [this]() {
            m_preferredMode = mode();
            plot();
          });
  connect(m_selectedOnlyCheck, &QCheckBox::toggled, this, [this](bool checked) {
    if (!m_molecule)
      return;
    // Stored on the molecule so the conformer plot and table agree.
    Core::setConformerSelectionOnly(*m_molecule, checked);
    m_molecule->emitChanged(Molecule::Properties);
  });
}

FluctuationDialog::~FluctuationDialog() = default;

void FluctuationDialog::setMolecule(QtGui::Molecule* molecule)
{
  if (m_molecule == molecule)
    return;

  if (m_molecule)
    m_molecule->disconnect(this);

  m_molecule = molecule;
  m_fluctuations.clear();
  m_series.clear();

  if (m_molecule) {
    connect(m_molecule.data(), &Molecule::changed, this,
            &FluctuationDialog::moleculeChanged);
    connect(m_molecule.data(), &QObject::destroyed, this,
            &FluctuationDialog::dismiss);
  }

  if (!isVisible())
    return;
  if (m_molecule && m_molecule->coordinate3dCount() > 1)
    refresh();
  else
    dismiss();
}

void FluctuationDialog::showEvent(QShowEvent* event)
{
  // Changes are ignored while hidden.
  refresh();
  QDialog::showEvent(event);
}

void FluctuationDialog::moleculeChanged(unsigned int changes)
{
  if (!m_molecule || !isVisible())
    return;

  if (m_molecule->coordinate3dCount() < 2) {
    dismiss();
    return;
  }

  const bool countsChanged = m_molecule->atomCount() != m_atomCount ||
                             m_molecule->coordinate3dCount() != m_frameCount;
  if (!countsChanged && !(changes & Molecule::Selection) &&
      Molecule::isFrameChangeOnly(changes))
    return;

  // Measuring walks the whole trajectory, so do it only for a change that can
  // alter the answer.
  constexpr unsigned int geometry = Molecule::Modified | Molecule::Moved |
                                    Molecule::Added | Molecule::Removed |
                                    Molecule::Reordered | Molecule::UnitCell;
  if (countsChanged || (changes & geometry) ||
      Core::conformerAtoms(*m_molecule) != m_countedAtoms)
    refresh();
  else if (changes & Molecule::Residues)
    showFluctuations();
  else
    updateControls();
}

void FluctuationDialog::refresh()
{
  m_fluctuations.clear();
  if (m_molecule) {
    m_atomCount = m_molecule->atomCount();
    m_frameCount = m_molecule->coordinate3dCount();
    m_countedAtoms = Core::conformerAtoms(*m_molecule);
    m_fluctuations = Core::atomFluctuations(*m_molecule, m_countedAtoms);
  }
  showFluctuations();
}

void FluctuationDialog::showFluctuations()
{
  const bool hasResidues =
    m_molecule &&
    !fluctuationSeries(*m_molecule, m_fluctuations, FluctuationMode::Residue)
       .empty();
  {
    QSignalBlocker blocker(m_modeCombo);
    m_modeCombo->clear();
    if (hasResidues) {
      m_modeCombo->addItem(tr("Residue (Cα)"),
                           static_cast<int>(FluctuationMode::Residue));
    }
    m_modeCombo->addItem(tr("Atom"), static_cast<int>(FluctuationMode::Atom));
    const int preferred =
      m_modeCombo->findData(static_cast<int>(m_preferredMode));
    m_modeCombo->setCurrentIndex(std::max(preferred, 0));
  }

  updateControls();
  plot();
}

void FluctuationDialog::updateControls()
{
  if (!m_molecule)
    return;

  const bool selectionOnly = Core::conformerSelectionOnly(*m_molecule);
  QSignalBlocker blocker(m_selectedOnlyCheck);
  m_selectedOnlyCheck->setChecked(selectionOnly);
  m_selectedOnlyCheck->setEnabled(selectionOnly ||
                                  !m_molecule->isSelectionEmpty());
  m_countedAtomsLabel->setText(
    QtGui::ConformerQuantityTranslator::countedAtoms(m_countedAtoms));
}

FluctuationMode FluctuationDialog::mode() const
{
  return static_cast<FluctuationMode>(m_modeCombo->currentData().toInt());
}

void FluctuationDialog::plot()
{
  m_chartWidget->clearPlots();
  m_pointLabel->clear();
  m_series.clear();
  if (m_molecule)
    m_series = fluctuationSeries(*m_molecule, m_fluctuations, mode());
  m_ranges = fluctuationRanges(m_series);

  if (m_series.empty())
    m_pointLabel->setText(tr("No fluctuations to plot."));

  const bool byResidue = mode() == FluctuationMode::Residue;
  m_chartWidget->setLegendLocation(
    m_series.size() > 1 ? QtGui::ChartWidget::LegendLocation::TopRight
                        : QtGui::ChartWidget::LegendLocation::None);
  for (const FluctuationSeries& line : m_series) {
    QtGui::color4ub color{ 255, 0, 0, 255 };
    QString name;
    if (byResidue) {
      color = chainColor(line.chain);
      name = tr("Chain %1").arg(QLatin1Char(line.chain));
    }
    m_chartWidget->setShowPoints(line.x.size() <= MaximumMarkers);
    m_chartWidget->addPlot(line.x, line.y, color, QStringLiteral("x"), name);
  }

  m_chartWidget->setXAxisLimits(m_ranges.xMin, m_ranges.xMax);
  m_chartWidget->setYAxisLimits(0.0f, m_ranges.yMax);
  m_chartWidget->setXAxisTitle(byResidue ? tr("Residue Number")
                                         : tr("Atom Number"));
  m_chartWidget->setYAxisTitle(tr("RMSF (Å)"));
}

QString FluctuationDialog::pointName(Index item) const
{
  if (mode() == FluctuationMode::Atom) {
    return tr("Atom %1 (%2)")
      .arg(item + 1)
      .arg(QString::fromLatin1(
        Core::Elements::symbol(m_molecule->atomicNumber(item))));
  }

  const Core::Residue& residue = m_molecule->residue(item);
  const QString name = QStringLiteral("%1 %2")
                         .arg(QString::fromStdString(residue.residueName()))
                         .arg(static_cast<qlonglong>(residue.residueId()));
  if (!std::isalnum(static_cast<unsigned char>(residue.chainId())))
    return name;
  return tr("%1, chain %2", "residue, then the chain it belongs to")
    .arg(name)
    .arg(QLatin1Char(residue.chainId()));
}

void FluctuationDialog::clicked(float x, float y)
{
  const auto nearest = nearestFluctuationPoint(m_series, m_ranges, x, y);
  if (!m_molecule || !nearest)
    return;

  const FluctuationSeries& line = m_series[nearest->series];
  const Index item = line.items[nearest->point];
  m_pointLabel->setText(
    tr("%1: %2 Å", "an atom or residue, then its fluctuation")
      .arg(pointName(item),
           QLocale().toString(line.y[nearest->point], 'f', 3)));

  // With "Selected atoms only" on, the selection says what is measured, so
  // selecting here would measure again over just the clicked residue.
  if (Core::conformerSelectionOnly(*m_molecule))
    return;

  if (mode() == FluctuationMode::Atom)
    select({ item });
  else
    select(m_molecule->residue(item).atomIndices());
}

void FluctuationDialog::select(const std::vector<Index>& atoms)
{
  std::vector<bool> wanted(m_molecule->atomCount(), false);
  for (Index atom : atoms) {
    if (atom < wanted.size())
      wanted[atom] = true;
  }

  // Selection commands merge, so a macro keeps each click its own undo step. It
  // is opened only for a real change, or it would leave an empty one.
  QtGui::RWMolecule* undoMolecule = m_molecule->undoMolecule();
  bool changed = false;
  for (Index i = 0; i < m_molecule->atomCount(); ++i) {
    // As in the Select plugin, leave locked and hidden atoms alone.
    if (m_molecule->atomSelected(i) == wanted[i] ||
        m_layerManager.atomLocked(i) || Core::isAtomHidden(*m_molecule, i))
      continue;
    if (!changed)
      undoMolecule->undoStack().beginMacro(tr("Select Atoms"));
    changed = true;
    undoMolecule->setAtomSelected(i, wanted[i], tr("Select Atoms"));
  }
  if (!changed)
    return;

  undoMolecule->undoStack().endMacro();
  m_molecule->emitChanged(Molecule::Selection);
}

void FluctuationDialog::dismiss()
{
  m_fluctuations.clear();
  m_series.clear();
  m_chartWidget->clearPlots();
  m_pointLabel->clear();
  hide();
}

} // namespace Avogadro::QtPlugins
