/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "crystal.h"

#include "importcrystaldialog.h"
#include "supercelldialog.h"
#include "unitcelldialog.h"
#include "volumescalingdialog.h"

#include <avogadro/core/crystaltools.h>
#include <avogadro/core/unitcell.h>

#include <avogadro/qtgui/commandregistry.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <QAction>
#include <QMessageBox>
#include <QStringList>

#include <utility>

using Avogadro::Core::CrystalTools;
using Avogadro::QtGui::Molecule;

namespace Avogadro::QtPlugins {

Crystal::Crystal(QObject* parent_)
  : Avogadro::QtGui::ExtensionPlugin(parent_), m_molecule(nullptr),
    m_unitCellDialog(nullptr),
    m_importCrystalClipboardAction(new QAction(this)),
    m_editUnitCellAction(new QAction(this)),
    m_buildSupercellAction(new QAction(this)),
    m_niggliReduceAction(new QAction(this)),
    m_scaleVolumeAction(new QAction(this)),
    m_standardOrientationAction(new QAction(this)),
    m_toggleUnitCellAction(new QAction(this)),
    m_wrapAtomsToCellAction(new QAction(this))
{
  m_importCrystalClipboardAction->setText(tr("Import Crystal from Clipboard…"));
  connect(m_importCrystalClipboardAction, &QAction::triggered, this,
          &Crystal::importCrystalClipboard);
  m_actions.push_back(m_importCrystalClipboardAction);
  m_importCrystalClipboardAction->setProperty("menu priority", 220);

  // this will be changed when the molecule is set:
  m_toggleUnitCellAction->setText(tr("Toggle Unit Cell"));
  connect(m_toggleUnitCellAction, &QAction::triggered, this, &Crystal::toggleUnitCell);
  m_actions.push_back(m_toggleUnitCellAction);
  m_toggleUnitCellAction->setProperty("menu priority", 210);

  m_editUnitCellAction->setText(tr("Edit Unit Cell…"));
  connect(m_editUnitCellAction,  &QAction::triggered, this, &Crystal::editUnitCell);
  m_actions.push_back(m_editUnitCellAction);
  m_editUnitCellAction->setProperty("menu priority", 190);

  m_wrapAtomsToCellAction->setText(tr("&Wrap Atoms to Unit Cell"));
  connect(m_wrapAtomsToCellAction, &QAction::triggered, this,
          &Crystal::wrapAtomsToCell);
  m_actions.push_back(m_wrapAtomsToCellAction);
  m_wrapAtomsToCellAction->setProperty("menu priority", 180);

  m_standardOrientationAction->setText(tr("Rotate to Standard &Orientation"));
  connect(m_standardOrientationAction, &QAction::triggered, this,
          &Crystal::standardOrientation);
  m_actions.push_back(m_standardOrientationAction);
  m_standardOrientationAction->setProperty("menu priority", 170);

  m_scaleVolumeAction->setText(tr("Scale Cell &Volume…"));
  connect(m_scaleVolumeAction, &QAction::triggered, this, &Crystal::scaleVolume);
  m_actions.push_back(m_scaleVolumeAction);
  m_scaleVolumeAction->setProperty("menu priority", 160);

  m_buildSupercellAction->setText(tr("Build &Supercell…"));
  connect(m_buildSupercellAction, &QAction::triggered, this,  &Crystal::buildSupercell);
  m_actions.push_back(m_buildSupercellAction);
  m_buildSupercellAction->setProperty("menu priority", 150);

  m_niggliReduceAction->setText(tr("Reduce Cell (&Niggli)"));
  connect(m_niggliReduceAction, &QAction::triggered, this,  &Crystal::niggliReduce);
  m_actions.push_back(m_niggliReduceAction);
  m_niggliReduceAction->setProperty("menu priority", 140);

  updateActions();

  registerCrystalCommands();
}

Crystal::~Crystal()
{
  if (m_unitCellDialog)
    m_unitCellDialog->deleteLater();

  qDeleteAll(m_actions);
  m_actions.clear();
}

QList<QAction*> Crystal::actions() const
{
  return m_actions;
}

QStringList Crystal::menuPath(QAction*) const
{
  return QStringList() << tr("&Crystal");
}

void Crystal::setMolecule(QtGui::Molecule* mol)
{
  if (m_molecule == mol)
    return;

  if (m_molecule)
    m_molecule->disconnect(this);

  m_molecule = mol;
  if (m_unitCellDialog)
    m_unitCellDialog->setMolecule(m_molecule);

  if (m_molecule)
    connect(m_molecule, &QtGui::Molecule::changed, this,
            &Crystal::moleculeChanged);

  updateActions();
}

void Crystal::moleculeChanged(unsigned int c)
{
  Q_ASSERT(m_molecule == qobject_cast<Molecule*>(sender()));

  auto changes = static_cast<Molecule::MoleculeChanges>(c);

  if (changes & Molecule::UnitCell) {
    if (changes & Molecule::Added || changes & Molecule::Removed)
      updateActions();
  }
}

void Crystal::updateActions()
{
  // Disable everything for nullptr molecules.
  if (!m_molecule) {
    foreach (QAction* action, m_actions)
      action->setEnabled(false);
    return;
  }

  if (m_molecule->unitCell()) {
    foreach (QAction* action, m_actions)
      action->setEnabled(true);

    m_toggleUnitCellAction->setText(tr("Remove &Unit Cell"));
  } else {
    foreach (QAction* action, m_actions)
      action->setEnabled(false);

    m_importCrystalClipboardAction->setEnabled(true);
    m_toggleUnitCellAction->setEnabled(true);
    m_toggleUnitCellAction->setText(tr("Add &Unit Cell"));
  }
}

void Crystal::importCrystalClipboard()
{
  ImportCrystalDialog d;
  Core::Molecule m;
  if (d.importCrystalClipboard(m)) {
    // If we succeeded, update m_molecule
    Molecule::MoleculeChanges changes = Molecule::Added | Molecule::Atoms |
                                        Molecule::UnitCell |
                                        Molecule::NewCrystal;
    QString undoText = tr("Import Crystal from Clipboard");
    m_molecule->undoMolecule()->modifyMolecule(m, changes, undoText);
  }
}

void Crystal::registerCrystalCommands()
{
  QtGui::CommandSpec wrapUnitCell;
  wrapUnitCell.name = "wrapUnitCell";
  wrapUnitCell.description = tr("Wrap atoms into the unit cell.");
  wrapUnitCell.needsMolecule = true;
  wrapUnitCell.handler = [this](const QtGui::CommandArguments&) {
    if (m_molecule->unitCell() == nullptr) {
      emit commandFailed(tr("The molecule has no unit cell."));
      return;
    }
    wrapAtomsToCell();
    emit commandFinished();
  };
  commandRegistry().add(std::move(wrapUnitCell));

  QtGui::CommandSpec standardOrientation;
  standardOrientation.name = "standardCrystalOrientation";
  standardOrientation.description =
    tr("Rotate the unit cell to the standard orientation.");
  standardOrientation.needsMolecule = true;
  standardOrientation.handler = [this](const QtGui::CommandArguments&) {
    if (m_molecule->unitCell() == nullptr) {
      emit commandFailed(tr("The molecule has no unit cell."));
      return;
    }
    this->standardOrientation();
    emit commandFinished();
  };
  commandRegistry().add(std::move(standardOrientation));

  using QtGui::CommandArgumentSpec;
  QtGui::CommandSpec supercell;
  supercell.name = "buildSupercell";
  supercell.description =
    tr("Build a supercell or a packing view. Give a, b and c, or rangeMin "
       "and rangeMax.");
  supercell.needsMolecule = true;
  for (const auto& [name, description] :
       { std::pair{ "a", tr("Number of cells along a.") },
         std::pair{ "b", tr("Number of cells along b.") },
         std::pair{ "c", tr("Number of cells along c.") } }) {
    supercell.arguments.push_back(
      CommandArgumentSpec::integer(name, description).withRange(1, 100));
  }
  supercell.arguments.push_back(CommandArgumentSpec::vector3(
    "rangeMin", tr("Lower fractional limit along a, b and c.")));
  supercell.arguments.push_back(CommandArgumentSpec::vector3(
    "rangeMax", tr("Upper fractional limit along a, b and c.")));
  supercell.arguments.push_back(
    CommandArgumentSpec::enumeration(
      "packingMode", tr("What has to be inside the range."),
      { "atoms", "centroid", "anyAtom", "allAtoms" })
      .withDefault(QStringLiteral("atoms")));
  supercell.arguments.push_back(CommandArgumentSpec::boolean(
    "fillFromSymmetry",
    tr("Fill the cell from its space group first. By default this is done "
       "when possible.")));
  supercell.arguments.push_back(
    CommandArgumentSpec::boolean(
      "periodicBonds",
      tr("Bond copies across cell boundaries, when packing by atoms."))
      .withDefault(true));
  supercell.handler = [this](const QtGui::CommandArguments& args) {
    buildSupercellCommand(args);
  };
  commandRegistry().add(std::move(supercell));
}

void Crystal::buildSupercellCommand(const QtGui::CommandArguments& args)
{
  const bool hasCounts = args.has("a") || args.has("b") || args.has("c");
  const bool hasRange = args.has("rangeMin") || args.has("rangeMax");
  if (hasCounts && hasRange) {
    emit commandFailed(
      tr("Give either a, b and c, or rangeMin and rangeMax, not both."));
    return;
  }
  if (!hasCounts && !(args.has("rangeMin") && args.has("rangeMax"))) {
    emit commandFailed(
      tr("Give a, b or c, or else both rangeMin and rangeMax."));
    return;
  }
  if (m_molecule->unitCell() == nullptr) {
    emit commandFailed(tr("The molecule has no unit cell."));
    return;
  }

  Vector3 rangeMin = Vector3::Zero();
  Vector3 rangeMax = Vector3::Ones();
  if (hasRange) {
    rangeMin = args.vector3("rangeMin");
    rangeMax = args.vector3("rangeMax");
    if ((rangeMax.array() <= rangeMin.array()).any()) {
      emit commandFailed(tr("The range is empty: each value of rangeMax must "
                            "be greater than that of rangeMin."));
      return;
    }
  } else {
    const char* names[] = { "a", "b", "c" };
    for (int i = 0; i < 3; ++i) {
      if (args.has(names[i]))
        rangeMax[i] = static_cast<double>(args.integer(names[i]));
    }
  }

  const QString packing = args.string("packingMode");
  auto mode = CrystalTools::PackingMode::Atoms;
  if (packing == "centroid")
    mode = CrystalTools::PackingMode::MoleculesCentroid;
  else if (packing == "anyAtom")
    mode = CrystalTools::PackingMode::MoleculesAnyAtom;
  else if (packing == "allAtoms")
    mode = CrystalTools::PackingMode::MoleculesAllAtoms;

  const CrystalTools::FillStatus status =
    CrystalTools::symmetryFillStatus(*m_molecule);
  QString problem;
  if (status == CrystalTools::FillStatus::UnknownSpaceGroup) {
    problem = tr("The space group is not known, so only the atoms present "
                 "will be packed.");
  } else if (status == CrystalTools::FillStatus::PrimitiveCell) {
    problem = tr("The cell looks primitive but the space group is centered, "
                 "so only the atoms present will be packed.");
  }
  const bool explicitFill = args.has("fillFromSymmetry");
  if (explicitFill && args.boolean("fillFromSymmetry") && !problem.isEmpty()) {
    emit commandFailed(
      status == CrystalTools::FillStatus::PrimitiveCell
        ? tr("The cell cannot be filled: it looks primitive but the space "
             "group is centered.")
        : tr("The cell cannot be filled: the space group is not known."));
    return;
  }
  const bool fill = status == CrystalTools::FillStatus::Available &&
                    (!explicitFill || args.boolean("fillFromSymmetry"));

  CrystalTools::Options options = CrystalTools::None;
  if (args.boolean("periodicBonds"))
    options |= CrystalTools::PerceivePeriodicBonds;

  const CrystalTools::PackingResult packed =
    m_molecule->undoMolecule()->packCrystal(rangeMin, rangeMax, mode, fill,
                                            options);
  if (!packed.success) {
    if (packed.tooManyAtoms) {
      emit commandFailed(
        tr("This would build more than %1 atoms.")
          .arg(static_cast<qulonglong>(CrystalTools::maxPackedAtoms)));
    } else if (packed.nothingFits) {
      emit commandFailed(tr("Nothing fits in the requested range."));
    } else {
      emit commandFailed(tr("The crystal could not be packed. Check the "
                            "range, the unit cell and the atom positions."));
    }
    return;
  }

  QVariantMap result;
  result.insert("atomCount", static_cast<qulonglong>(m_molecule->atomCount()));
  result.insert("fellBackToAtoms", packed.hadPeriodicComponent);
  result.insert("filledFromSymmetry", fill);
  if (!explicitFill && !problem.isEmpty())
    result.insert("warning", problem);
  emit commandFinished(QString(), result);
}

bool Crystal::handleCommand(const QString& command, const QVariantMap& options)
{
  return commandRegistry().handle(command, options, m_molecule);
}

void Crystal::editUnitCell()
{
  if (!m_unitCellDialog) {
    m_unitCellDialog = new UnitCellDialog(qobject_cast<QWidget*>(parent()));
    m_unitCellDialog->setMolecule(m_molecule);
  }

  m_unitCellDialog->show();
  m_unitCellDialog->raise();
  m_unitCellDialog->activateWindow();
}

void Crystal::buildSupercell()
{
  SupercellDialog d(qobject_cast<QWidget*>(parent()));
  d.buildSupercell(*m_molecule);
}

void Crystal::niggliReduce()
{
  if (CrystalTools::isNiggliReduced(*m_molecule)) {
    QMessageBox::information(
      qobject_cast<QWidget*>(parent()), tr("Niggli Reduce Crystal"),
      tr("The unit cell is already reduced."), QMessageBox::Ok);
    return;
  }
  m_molecule->undoMolecule()->niggliReduceCell();
}

void Crystal::scaleVolume()
{
  if (!m_molecule->unitCell())
    return;

  VolumeScalingDialog dlg;
  dlg.setCurrentVolume(m_molecule->unitCell()->volume());
  int reply = dlg.exec();
  if (reply != QDialog::Accepted)
    return;

  m_molecule->undoMolecule()->setCellVolume(
    dlg.newVolume(),
    dlg.transformAtoms() ? CrystalTools::TransformAtoms : CrystalTools::None);
}

void Crystal::standardOrientation()
{
  m_molecule->undoMolecule()->rotateCellToStandardOrientation();
}

void Crystal::toggleUnitCell()
{
  if (m_molecule->unitCell()) {
    m_molecule->undoMolecule()->removeUnitCell();
  } else {
    m_molecule->undoMolecule()->addUnitCell();
    editUnitCell();
  }
}

void Crystal::wrapAtomsToCell()
{
  m_molecule->undoMolecule()->wrapAtomsToCell();
}

} // namespace Avogadro::QtPlugins
