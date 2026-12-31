/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "insertpeptide.h"
#include "peptidebuilder.h"
#include "ui_insertpeptidedialog.h"

#include <avogadro/core/secondarystructure.h>

#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>
#include <avogadro/qtgui/utilities.h>

#include <QtCore/QDebug>
#include <QtCore/QSettings>
#include <QtCore/QStandardPaths>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QRegularExpression>

#include <QAction>

namespace Avogadro::QtPlugins {

class InsertPeptideDialog : public QDialog, public Ui::InsertPeptideDialog
{
  Q_OBJECT

public:
  InsertPeptideDialog(QWidget* parent = nullptr) : QDialog(parent)
  {
    setWindowFlags(Qt::Dialog | Qt::Tool);
    setupUi(this);
  }
};

InsertPeptide::InsertPeptide(QObject* parent_)
  : Avogadro::QtGui::ExtensionPlugin(parent_), m_dialog(nullptr)
{
  auto* action = new QAction(tr("Peptide…"), this);
  action->setProperty("menu priority", 880);
  connect(action, &QAction::triggered, this, &InsertPeptide::showDialog);
  m_actions.append(action);
}

InsertPeptide::~InsertPeptide() {}

QList<QAction*> InsertPeptide::actions() const
{
  return m_actions;
}

QStringList InsertPeptide::menuPath(QAction* /*action*/) const
{
  return QStringList() << tr("&Build") << tr("&Insert");
}

void InsertPeptide::setMolecule(QtGui::Molecule* mol)
{
  m_molecule = mol;
}

void InsertPeptide::showDialog()
{
  if (m_molecule == nullptr)
    return;

  if (m_dialog == nullptr) {
    m_dialog = new InsertPeptideDialog(qobject_cast<QWidget*>(parent()));

    connect(m_dialog->insertButton, &QPushButton::clicked, this,
            &InsertPeptide::performInsert);

    // Set the amino buttons to update the sequence
    foreach (const QToolButton* child, m_dialog->findChildren<QToolButton*>()) {
      connect(child, &QToolButton::clicked, this, &InsertPeptide::updateText);
    }

    // connect the structure menu to set the phi / psi
    connect(m_dialog->structureCombo, &QComboBox::currentIndexChanged, this,
            &InsertPeptide::setStructureType);

    // switching between L and D mirrors the preset torsions; one radio
    // button's toggled() fires once per switch
    connect(m_dialog->lStereoButton, &QRadioButton::toggled, this, [this]() {
      setStructureType(m_dialog->structureCombo->currentIndex());
    });
  }

  QSettings settings;

  m_dialog->phiSpin->setValue(settings.value("peptide/phi", 180.0).toDouble());
  m_dialog->psiSpin->setValue(settings.value("peptide/psi", 180.0).toDouble());
  m_dialog->structureCombo->setCurrentIndex(
    settings.value("peptide/structure", 0).toInt());

  m_dialog->show();
  m_dialog->raise();
  m_dialog->activateWindow();

  // deduce the directory for the fragments
  QString directory = "fragments/amino";
  QStringList dirs;
  QStringList stdPaths =
    QStandardPaths::standardLocations(QStandardPaths::AppLocalDataLocation);
  foreach (const QString& dirStr, stdPaths) {
    QString path = dirStr + "/data";
    dirs << path; // we'll check if these exist below
  }

  // add in paths relative to the binary (e.g. for development)
  dirs << QCoreApplication::applicationDirPath() + "/../" +
            QtGui::Utilities::dataDirectory() + "/avogadro2";

#ifdef Q_WS_X11
  dirs << QString(INSTALL_PREFIX) + "/share/avogadro2/";
#else
  // Mac and Windows use relative path from application location
  dirs << QCoreApplication::applicationDirPath() + "/../share/avogadro2";
#endif

  foreach (const QString& dirStr, dirs) {
    qDebug() << "Checking for " << directory << " data in" << dirStr;
    QDir testdir(dirStr + '/' + directory);
    if (testdir.exists() && testdir.isReadable()) {
      m_directory = testdir.absolutePath();
      break;
    }
  }
}

void InsertPeptide::setStructureType(int index)
{
  if (m_dialog == nullptr)
    return;

  // The presets are for L residues. D residues form the mirror-image
  // structure, so the torsions change sign (180 is its own mirror image).
  const double sign = m_dialog->dStereoButton->isChecked() ? -1.0 : 1.0;

  switch (index) {
    case 0: // straight chain
      m_dialog->phiSpin->setValue(180.0);
      m_dialog->psiSpin->setValue(180.0);
      break;
    case 1: // alpha helix
      m_dialog->phiSpin->setValue(sign * -60.0);
      m_dialog->psiSpin->setValue(sign * -40.0);
      break;
    case 2: // beta sheet
      m_dialog->phiSpin->setValue(sign * -135.0);
      m_dialog->psiSpin->setValue(sign * 135.0);
      break;
    case 3: // 3-10 helix
      m_dialog->phiSpin->setValue(sign * -74.0);
      m_dialog->psiSpin->setValue(sign * -4.0);
      break;
    case 4: // pi helix
      m_dialog->phiSpin->setValue(sign * -57.0);
      m_dialog->psiSpin->setValue(sign * -70.0);
      break;
    case 5: // other
    default:
      break;
  }

  QSettings settings;
  settings.setValue("peptide/phi", m_dialog->phiSpin->value());
  settings.setValue("peptide/psi", m_dialog->psiSpin->value());
  settings.setValue("peptide/structure", index);
}

void InsertPeptide::updateText()
{
  QToolButton* button = qobject_cast<QToolButton*>(sender());
  if (button) {
    QString sequenceText = m_dialog->sequenceText->toPlainText();
    sequenceText += '-' + button->text();
    // remove any final or initial dash
    if (sequenceText.endsWith('-'))
      sequenceText.chop(1);
    if (sequenceText.startsWith('-'))
      sequenceText.remove(0, 1);

    m_dialog->sequenceText->setPlainText(sequenceText);
  }
}

AminoAcid InsertPeptide::readAminoAcid(const QString& threeLetterCode)
{
  AminoAcid aa;

  // Construct the filename (e.g., "ALA.zmat")
  QString filename =
    QString(m_directory + "/%1.zmat").arg(threeLetterCode.toUpper());

  // Try opening the file
  QFile file(filename);
  if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
    qDebug() << "Failed to open amino acid file:" << filename;
    return aa;
  }

  QTextStream in(&file);

  while (!in.atEnd()) {
    QString line = in.readLine().trimmed();

    // Skip empty lines
    if (line.isEmpty())
      continue;

    // Parse the line
    static const QRegularExpression whitespace("\\s+");
    QStringList parts = line.split(whitespace, Qt::SkipEmptyParts);

    // Need at least: Element AtomName Distance Angle Dihedral RefAtom1 RefAtom2
    // RefAtom3
    if (parts.size() < 8)
      continue;

    const QString& element = parts[0];
    const QString& atomName = parts[1];
    double distance = parts[2].toDouble();
    double angle = parts[3].toDouble();
    double dihedral = parts[4].toDouble();
    int refAtom1 = parts[5].toInt();
    int refAtom2 = parts[6].toInt();
    int refAtom3 = parts[7].toInt();

    // Get atomic number from element symbol
    unsigned char atomicNum =
      Avogadro::Core::Elements::atomicNumberFromSymbol(element.toStdString());
    aa.atomicNumbers.push_back(atomicNum);
    aa.atomNames.push_back(atomName.toStdString());

    // Create internal coordinate
    Avogadro::Core::InternalCoordinate coord;

    // Convert 1-based indices to 0-based (but keep special cases)
    // 0 means no reference, keep as is
    coord.a = (refAtom1 > 0) ? refAtom1 - 1 : MaxIndex;
    coord.b = (refAtom2 > 0) ? refAtom2 - 1 : MaxIndex;
    coord.c = (refAtom3 > 0) ? refAtom3 - 1 : MaxIndex;

    coord.length = distance;
    // Keep in degrees as used in InternalCoordinate
    coord.angle = angle;
    coord.dihedral = dihedral;

    aa.internalCoords.push_back(coord);
  }

  file.close();

#ifndef NDEBUG
  qDebug() << "Read" << aa.atomicNumbers.size() << "atoms for"
           << threeLetterCode;
#endif

  return aa;
}

void AddTerminus(unsigned char element, QString atomID, Index a,
                 double distance, Index b, double angle, Index c,
                 double dihedral, Molecule& molecule,
                 Array<InternalCoordinate>& coords)
{
  if (molecule.residueCount() == 0)
    return; // can't do anything -- we're in a weird state

  auto residue = molecule.residue(molecule.residueCount() - 1);

  auto atom = molecule.addAtom(element);
  residue.addResidueAtom(atomID.toStdString(), atom);

  InternalCoordinate coord;
  coord.a = a;
  coord.b = b;
  coord.c = c;
  coord.length = distance;
  coord.angle = angle;
  coord.dihedral = dihedral;
  coords.push_back(coord);

  // Add a bond between the recently created atom and our "a"
  molecule.addBond(molecule.atomCount() - 1, a, 1);
}

void InsertPeptide::performInsert()
{
  if (m_molecule == nullptr || m_dialog == nullptr)
    return;

  // get the sequence
  QString sequenceText = m_dialog->sequenceText->toPlainText().trimmed();
  if (sequenceText.isEmpty())
    return;

  PeptideOptions options;
  options.phi = m_dialog->phiSpin->value();
  options.psi = m_dialog->psiSpin->value();

  QString chain = m_dialog->chainNumberCombo->currentText();
  if (!chain.isEmpty())
    options.chain = chain[0];

  // get the N and C terminus
  switch (m_dialog->nGroupCombo->currentIndex()) {
    case 1:
      options.nTerminus = NTerminus::Ammonium;
      break;
    case 2:
      options.nTerminus = NTerminus::Acetyl;
      break;
    default:
      options.nTerminus = NTerminus::Amine;
      break;
  }
  switch (m_dialog->cGroupCombo->currentIndex()) {
    case 1:
      options.cTerminus = CTerminus::Carboxylate;
      break;
    case 2:
      options.cTerminus = CTerminus::Methylamide;
      break;
    default:
      options.cTerminus = CTerminus::Acid;
      break;
  }

  options.stereo =
    m_dialog->lStereoButton->isChecked() ? PeptideStereo::L : PeptideStereo::D;

  Avogadro::QtGui::Molecule newMol(m_molecule->parent());
  if (!buildPeptide(parseSequence(sequenceText), options, m_directory, newMol))
    return;

  // okay, make sure we have secondary structure assigned
  Core::SecondaryStructureAssigner ssa;
  ssa.assign(&newMol);

  m_molecule->undoMolecule()->appendMolecule(newMol, tr("Insert Peptide"));
  emit requestActiveTool("Manipulator");
}

} // namespace Avogadro::QtPlugins

#include "insertpeptide.moc"
