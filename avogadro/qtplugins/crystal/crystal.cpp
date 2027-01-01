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
