/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "supercelldialog.h"
#include "ui_supercelldialog.h"

#include <avogadro/core/crystaltools.h>
#include <avogadro/core/vector.h>

#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <QtGui/QCursor>
#include <QtGui/QGuiApplication>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QDialogButtonBox>
#include <QtWidgets/QDoubleSpinBox>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLayout>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QPushButton>

#include <cmath>

namespace Avogadro::QtPlugins {

using Core::CrystalTools;

SupercellDialog::SupercellDialog(QWidget* p)
  : QDialog(p), m_ui(new Ui::SupercellDialog)
{
  m_ui->setupUi(this);

  auto addMode = [this](const QString& text, CrystalTools::PackingMode mode) {
    m_ui->packingComboBox->addItem(text, static_cast<int>(mode));
  };
  addMode(tr("Atoms that fit"), CrystalTools::PackingMode::Atoms);
  addMode(tr("Molecules whose centroids fit"),
          CrystalTools::PackingMode::MoleculesCentroid);
  addMode(tr("Molecules with any atom inside"),
          CrystalTools::PackingMode::MoleculesAnyAtom);
  addMode(tr("Molecules with every atom inside"),
          CrystalTools::PackingMode::MoleculesAllAtoms);
  connect(m_ui->packingComboBox, &QComboBox::currentIndexChanged, this,
          &SupercellDialog::packingChanged);

  for (QDoubleSpinBox* spinBox :
       { m_ui->aMinSpinBox, m_ui->aMaxSpinBox, m_ui->bMinSpinBox,
         m_ui->bMaxSpinBox, m_ui->cMinSpinBox, m_ui->cMaxSpinBox }) {
    connect(spinBox, &QDoubleSpinBox::valueChanged, this,
            &SupercellDialog::rangeChanged);
  }

  packingChanged();
}

SupercellDialog::~SupercellDialog()
{
  delete m_ui;
}

CrystalTools::PackingMode SupercellDialog::packingMode() const
{
  return static_cast<CrystalTools::PackingMode>(
    m_ui->packingComboBox->currentData().toInt());
}

void SupercellDialog::setMolecule(QtGui::Molecule& mol)
{
  m_molecule = &mol;
  m_siteCount = CrystalTools::uniqueSiteCount(mol);

  const CrystalTools::FillStatus status = CrystalTools::symmetryFillStatus(mol);
  const bool canFill = status == CrystalTools::FillStatus::Available;
  m_ui->fillCheckBox->setEnabled(canFill);
  m_ui->fillCheckBox->setChecked(canFill);

  QString note;
  if (status == CrystalTools::FillStatus::UnknownSpaceGroup) {
    note = tr("The space group is not known, so only the atoms present will "
              "be packed.");
  } else if (status == CrystalTools::FillStatus::PrimitiveCell) {
    note = tr("The cell looks primitive but the space group is centered, so "
              "only the atoms present will be packed.");
  }
  m_ui->fillNoteLabel->setText(note);
  m_ui->fillNoteLabel->setVisible(!note.isEmpty());
  m_ui->fillCheckBox->setAccessibleDescription(note);

  const int mode =
    static_cast<int>(CrystalTools::suggestedPackingMode(mol, canFill));
  m_ui->packingComboBox->setCurrentIndex(m_ui->packingComboBox->findData(mode));
  packingChanged();
}

void SupercellDialog::packingChanged()
{
  const CrystalTools::PackingMode mode = packingMode();
  m_ui->periodicBondsCheckBox->setEnabled(mode ==
                                          CrystalTools::PackingMode::Atoms);

  const bool keepsCell = mode == CrystalTools::PackingMode::MoleculesAnyAtom ||
                         mode == CrystalTools::PackingMode::MoleculesAllAtoms;
  m_ui->hintLabel->setText(
    keepsCell ? tr("This packing keeps the original cell, even with "
                   "whole-number ranges.")
              : tr("Whole-number ranges build a supercell; fractional ranges "
                   "keep the original cell and pack copies around it."));

  rangeChanged();
}

void SupercellDialog::rangeChanged()
{
  const QDoubleSpinBox* mins[3] = { m_ui->aMinSpinBox, m_ui->bMinSpinBox,
                                    m_ui->cMinSpinBox };
  const QDoubleSpinBox* maxes[3] = { m_ui->aMaxSpinBox, m_ui->bMaxSpinBox,
                                     m_ui->cMaxSpinBox };
  bool ordered = true;
  bool wholeNumbers = true;
  double cells = 1.0;
  for (int i = 0; i < 3; ++i) {
    const double low = mins[i]->value();
    const double high = maxes[i]->value();
    ordered = ordered && high > low;
    wholeNumbers =
      wholeNumbers && low == std::round(low) && high == std::round(high);
    cells *= high - low;
  }

  // Only a supercell has a size that is known before packing it. Anything
  // else is judged when it is packed.
  const CrystalTools::PackingMode mode = packingMode();
  const double atoms = cells * static_cast<double>(m_siteCount);
  const double limit = static_cast<double>(CrystalTools::maxPackedAtoms);
  const bool tooLarge =
    ordered && wholeNumbers &&
    (mode == CrystalTools::PackingMode::Atoms ||
     mode == CrystalTools::PackingMode::MoleculesCentroid) &&
    atoms > limit;

  m_ui->warningLabel->setText(
    tooLarge ? tr("This range would build roughly %L1 atoms, more than the "
                  "%L2 atom limit. Narrow the range to continue.")
                 .arg(static_cast<qlonglong>(atoms))
                 .arg(static_cast<qlonglong>(limit))
             : QString());
  m_ui->warningLabel->setVisible(tooLarge);

  if (QPushButton* ok = m_ui->ok_cancel_bb->button(QDialogButtonBox::Ok))
    ok->setEnabled(ordered && !tooLarge);

  fitHeight();
}

void SupercellDialog::fitHeight()
{
  QLabel* labels[] = { m_ui->fillNoteLabel, m_ui->hintLabel,
                       m_ui->warningLabel };
  for (QLabel* label : labels)
    label->setMinimumHeight(0);
  // Lay out once to learn the widths, then again with the heights they need.
  layout()->activate();
  for (QLabel* label : labels) {
    if (!label->isHidden())
      label->setMinimumHeight(label->heightForWidth(label->width()));
  }
  m_ui->groupBox->layout()->invalidate();
  layout()->invalidate();
  layout()->activate();
  resize(width(), minimumSizeHint().height());
}

void SupercellDialog::showEvent(QShowEvent* event)
{
  QDialog::showEvent(event);
  fitHeight();
}

bool SupercellDialog::buildSupercell(Avogadro::QtGui::Molecule& mol)
{
  setMolecule(mol);
  return exec() == QDialog::Accepted;
}

void SupercellDialog::accept()
{
  if (!m_molecule) {
    reject();
    return;
  }

  const Vector3 rangeMin(m_ui->aMinSpinBox->value(), m_ui->bMinSpinBox->value(),
                         m_ui->cMinSpinBox->value());
  const Vector3 rangeMax(m_ui->aMaxSpinBox->value(), m_ui->bMaxSpinBox->value(),
                         m_ui->cMaxSpinBox->value());

  const CrystalTools::PackingMode mode = packingMode();
  CrystalTools::Options options = CrystalTools::None;
  if (m_ui->periodicBondsCheckBox->isChecked())
    options |= CrystalTools::PerceivePeriodicBonds;

  QGuiApplication::setOverrideCursor(Qt::WaitCursor);
  const CrystalTools::PackingResult result =
    m_molecule->undoMolecule()->packCrystal(
      rangeMin, rangeMax, mode, m_ui->fillCheckBox->isChecked(), options);
  QGuiApplication::restoreOverrideCursor();

  if (!result.success) {
    QString message;
    if (result.tooManyAtoms) {
      message = tr("This would build more than %L1 atoms. Narrow the range.")
                  .arg(static_cast<qlonglong>(CrystalTools::maxPackedAtoms));
    } else if (!result.nothingFits) {
      message = tr("The crystal could not be packed. Check that the unit cell "
                   "is valid and that every atom has a position.");
    } else if (mode == CrystalTools::PackingMode::Atoms) {
      message = tr("No atom fits the requested range. Widen the range.");
    } else {
      message = tr("No molecule fits the requested range. Widen the range or "
                   "choose another packing.");
    }
    QMessageBox::warning(this, windowTitle(), message);
    return;
  }

  if (result.hadPeriodicComponent) {
    QMessageBox::information(
      this, windowTitle(),
      tr("Part of this crystal is a continuous network, not separate "
         "molecules. It was packed atom by atom."));
  }
  QDialog::accept();
}

} // namespace Avogadro::QtPlugins
