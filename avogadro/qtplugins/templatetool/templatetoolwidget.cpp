/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "templatetoolwidget.h"
#include "templateattachment.h"
#include "ui_templatetoolwidget.h"

#include <avogadro/core/elements.h>

#include <avogadro/qtgui/elementtranslator.h>
#include <avogadro/qtgui/insertfragmentdialog.h>
#include <avogadro/qtgui/periodictableview.h>

#include <algorithm>

#include <QtCore/QDebug>
#include <QtCore/QList>
#include <QtCore/QSettings>

#include <QtGui/QClipboard>

namespace {
// The ItemData of the "Other" entry in the combo box
const int ELEMENT_SELECTOR_TAG = 255;
} // namespace

namespace Avogadro::QtPlugins {

enum TabType
{
  Elements = 0,
  Ligands = 1,
  FunctionalGroups = 2
};

enum LigandType
{
  Monodentate = 0,
  Bidentate = 1,
  Tridentate = 2,
  Tetradentate = 3,
  Hexadentate = 4,
  Haptic = 5,
  Clipboard = 6
};

namespace {
// The denticity a ligand type implies. Custom ("Other...") ligands are
// measured from their template instead, since the file decides.
int denticityForType(int ligandType)
{
  switch (ligandType) {
    case LigandType::Bidentate:
      return 2;
    case LigandType::Tridentate:
      return 3;
    case LigandType::Tetradentate:
      return 4;
    case LigandType::Hexadentate:
      return 6;
    default:
      // monodentate, haptic (one dummy atom) and clipboard
      return 1;
  }
}

// The ligand type matching a measured denticity, or -1 when no type applies.
// Monodentate and haptic templates both have a single attachment point, so
// leave whichever of those the user picked alone.
int typeForDenticity(int denticity)
{
  switch (denticity) {
    case 2:
      return LigandType::Bidentate;
    case 3:
      return LigandType::Tridentate;
    case 4:
      return LigandType::Tetradentate;
    case 6:
      return LigandType::Hexadentate;
    default:
      return -1;
  }
}
} // namespace

TemplateToolWidget::TemplateToolWidget(QWidget* parent_)
  : QWidget(parent_), m_ui(new Ui::TemplateToolWidget),
    m_fragmentDialog(nullptr), m_elementSelector(nullptr), m_currentElement(26),
    m_denticity(1)
{
  m_ui->setupUi(this);

  buildElements();

  // Get default options
  QSettings settings;
  settings.beginGroup("templatetool");
  unsigned int currentElement = settings.value("element", 26).toUInt();
  selectElement(currentElement);

  // In the same order of the coordinationComboBox
  // append ".svg" for the icon and ".cjson" for the template
  m_centers << "1-lin"
            << "2-lin"
            << "3-tpl"
            << "4-tet"
            << "4-sqp"
            << "5-tbp"
            << "5-spy"
            << "6-oct"
            << "6-tpr"
            << "7-pbp"
            << "8-sqa";

  m_groups << "amide"
           << "carboxylate"
           << "ester"
           << "ethylene"
           << "ethyne"
           << "nitro"
           << "phenyl"
           << "phosphate"
           << "sulfonate" << tr("Other…");

  connect(m_ui->tabWidget, &QTabWidget::currentChanged, this,
          &TemplateToolWidget::tabChanged);

  connect(m_ui->elementComboBox, &QComboBox::currentIndexChanged, this,
          &TemplateToolWidget::elementChanged);

  connect(m_ui->coordinationComboBox, &QComboBox::currentIndexChanged, this,
          &TemplateToolWidget::coordinationChanged);

  connect(m_ui->typeComboBox, &QComboBox::currentIndexChanged, this,
          &TemplateToolWidget::typeChanged);

  connect(m_ui->ligandComboBox, &QComboBox::currentIndexChanged, this,
          &TemplateToolWidget::ligandChanged);

  connect(m_ui->groupComboBox, &QComboBox::currentIndexChanged, this,
          &TemplateToolWidget::groupChanged);

  // default coordination = octahedral
  QString currentCoord = settings.value("coordination", "6-oct").toString();
  int index = m_centers.indexOf(currentCoord);
  if (index < 0)
    index = 7; // octahedral
  m_ui->coordinationComboBox->setCurrentIndex(index);

  // update the preview icon
  QString iconPath = QString(":/icons/centers/%1.svg").arg(currentCoord);
  m_ui->centerPreview->setIcon(QIcon(iconPath));

  unsigned int ligandType = settings.value("ligandType", 0).toUInt();
  m_ui->typeComboBox->setCurrentIndex(ligandType);
  // update the ligand combo box
  typeChanged(ligandType);
  groupChanged(0);
}

TemplateToolWidget::~TemplateToolWidget()
{
  delete m_ui;
}

void TemplateToolWidget::setAtomicNumber(unsigned char atomicNum)
{
  selectElement(atomicNum);

  if (m_elementSelector)
    m_elementSelector->setElement(static_cast<int>(atomicNum));
}

unsigned char TemplateToolWidget::atomicNumber() const
{
  int curIndex = m_ui->elementComboBox->currentIndex();
  QVariant itemData = m_ui->elementComboBox->itemData(curIndex);
  if (!itemData.isValid())
    return 0;

  unsigned char atomicNum = static_cast<unsigned char>(itemData.toUInt());

  // "Other..." selected....
  if (atomicNum == 0 && m_elementSelector)
    atomicNum = static_cast<unsigned char>(m_elementSelector->element());

  return atomicNum;
}

signed char TemplateToolWidget::formalCharge() const
{
  return m_ui->chargeSpinBox->value();
}

void TemplateToolWidget::setFormalCharge(int charge)
{
  QSpinBox* spinBox = m_ui->chargeSpinBox;
  if (charge < spinBox->minimum() || charge > spinBox->maximum()) {
    return;
  }
  spinBox->setValue(charge);
}

void TemplateToolWidget::setCoordination(unsigned char order)
{
  if (order < m_ui->coordinationComboBox->count())
    m_ui->coordinationComboBox->setCurrentIndex(static_cast<int>(order));
}

unsigned char TemplateToolWidget::coordination() const
{
  return static_cast<unsigned char>(m_ui->coordinationComboBox->currentIndex());
}

QString TemplateToolWidget::coordinationString() const
{
  return m_centers.at(m_ui->coordinationComboBox->currentIndex());
}

int TemplateToolWidget::currentTab() const
{
  return m_ui->tabWidget->currentIndex();
}

void TemplateToolWidget::setCurrentTab(int index)
{
  if (index < 0)
    index = m_ui->tabWidget->count() - 1;
  else if (index >= m_ui->tabWidget->count())
    index = 0;

  m_ui->tabWidget->setCurrentIndex(index);
}

void TemplateToolWidget::clearSelection()
{
  if (m_selectedUIDs.empty())
    return;

  m_selectedUIDs.clear();
  emit selectionCleared();
}

void TemplateToolWidget::useCustomLigand(const QString& fileName)
{
  m_ligandPath = fileName;

  // The file decides how many placeholders have to be picked, whichever type
  // it was inserted under.
  int denticity = templateDenticity(fileName);
  if (denticity < 1)
    denticity = 1;

  // Show the type the template actually is. This repopulates the ligand list,
  // so "Other..." has to be re-selected afterwards.
  int ligandType = typeForDenticity(denticity);
  if (ligandType >= 0 && ligandType != m_ui->typeComboBox->currentIndex())
    m_ui->typeComboBox->setCurrentIndex(ligandType);

  m_ui->ligandComboBox->blockSignals(true);
  m_ui->ligandComboBox->setCurrentIndex(m_ui->ligandComboBox->count() - 1);
  m_ui->ligandComboBox->blockSignals(false);

  m_denticity = denticity;
  clearSelection();
}

void TemplateToolWidget::tabChanged(int)
{
  // A half-finished ligand can't carry over to another tab - the new tab has
  // its own denticity, so any pending attachment points are meaningless here.
  clearSelection();
}

void TemplateToolWidget::setGroup(const QString& groupName)
{
  // Check if it's in the groups list (excluding "Other" at the end)
  int index = -1;
  for (int i = 0; i < m_groups.size() - 1; ++i) {
    if (m_groups[i] == groupName) {
      index = i;
      break;
    }
  }

  if (index >= 0) {
    m_ui->groupComboBox->setCurrentIndex(index);
    // groupChanged will be called automatically and update the preview
  } else {
    // Not in list, set as custom ligand path
    m_ligandPath = ":/templates/ligands/" + groupName + ".cjson";
    // Set to "Other" without triggering the dialog
    m_ui->groupComboBox->blockSignals(true);
    m_ui->groupComboBox->setCurrentIndex(m_ui->groupComboBox->count() - 1);
    m_ui->groupComboBox->blockSignals(false);
    // Update the preview icon
    m_ui->groupPreview->setIcon(QIcon(":/icons/ligands/" + groupName + ".svg"));
  }
}

void TemplateToolWidget::setLigand(const QString& ligandName)
{
  // Determine the ligand type from the prefix
  int ligandType = LigandType::Monodentate;
  if (ligandName.startsWith("eta") || ligandName.startsWith("e")) {
    ligandType = LigandType::Haptic;
  } else if (ligandName.startsWith("6-")) {
    ligandType = LigandType::Hexadentate;
  } else if (ligandName.startsWith("4-")) {
    ligandType = LigandType::Tetradentate;
  } else if (ligandName.startsWith("3-")) {
    ligandType = LigandType::Tridentate;
  } else if (ligandName.startsWith("2-")) {
    ligandType = LigandType::Bidentate;
  }

  // Set the type combo box (this triggers typeChanged and populates m_ligands)
  if (m_ui->typeComboBox->currentIndex() != ligandType) {
    m_ui->typeComboBox->setCurrentIndex(ligandType);
  }

  // Find the ligand in the list
  int index = m_ligands.indexOf(ligandName);
  if (index >= 0 && index < m_ligands.size() - 1) {
    m_ui->ligandComboBox->setCurrentIndex(index);
  } else {
    // Not in list, so use it as a custom ligand ("Other...")
    useCustomLigand(":/templates/ligands/" + ligandName + ".cjson");
    // Update the preview icon
    m_ui->ligandPreview->setIcon(
      QIcon(":/icons/ligands/" + ligandName + ".svg"));
  }
}

unsigned char TemplateToolWidget::ligand() const
{
  return static_cast<unsigned char>(m_ui->ligandComboBox->currentIndex());
}

QString TemplateToolWidget::ligandString() const
{
  // first check which tab is open
  int tabIndex = m_ui->tabWidget->currentIndex();

  if (tabIndex == TabType::FunctionalGroups) {
    int index = m_ui->groupComboBox->currentIndex();
    // check if it's "other"
    if (index == m_ui->groupComboBox->count() - 1)
      return m_ligandPath;
    else
      return m_groups[index];
  }

  // tell us if we are using the clipboard
  if (m_ui->typeComboBox->currentIndex() == LigandType::Clipboard)
    return "Clipboard";
  // check if it's "other"
  if (m_ligands.at(m_ui->ligandComboBox->currentIndex()).endsWith("other"))
    return m_ligandPath;

  return m_ligands.at(m_ui->ligandComboBox->currentIndex());
}

void TemplateToolWidget::coordinationChanged(int index)
{
  if (index < 0 || index > m_ui->coordinationComboBox->count())
    return;

  // get the icon name
  QString iconName = m_centers[index];
  QSettings settings;
  settings.setValue("templatetool/coordination", iconName);

  m_ui->centerPreview->setIcon(QIcon(":/icons/centers/" + iconName + ".svg"));
}

void TemplateToolWidget::groupChanged(int index)
{
  // get the current name from the text
  int i = m_ui->groupComboBox->currentIndex();
  const QString& groupName = m_groups[i];
  const QString& iconName = groupName;

  // check if it's "other"
  if (index == m_ui->groupComboBox->count() - 1) {
    QString path = "fragments/groups";

    if (m_fragmentDialog != nullptr)
      m_fragmentDialog->deleteLater();

    m_fragmentDialog = new QtGui::InsertFragmentDialog(this, path);
    connect(m_fragmentDialog, &QtGui::InsertFragmentDialog::performInsert, this,
            &TemplateToolWidget::otherLigandInsert);
    m_fragmentDialog->show();
    m_fragmentDialog->raise();
    m_fragmentDialog->activateWindow();
    return;
  }

  m_ui->groupPreview->setIcon(QIcon(":/icons/ligands/" + iconName + ".svg"));
}

void TemplateToolWidget::ligandChanged(int index)
{
  // we need to check if it's "other"
  if (index < 0 || index > m_ui->ligandComboBox->count() - 1)
    return;

  // get the icon name
  QString iconName = m_ligands[index];

  // check if it's "other"
  if (iconName.endsWith("other")) {

    // figure out the ligand type and the resulting path
    // to the fragment files
    int ligandType = m_ui->typeComboBox->currentIndex();
    QString path = "fragments";

    switch (ligandType) {
      case LigandType::Monodentate:
        path += "/ligands/monodentate";
        break;
      case LigandType::Bidentate:
        path += "/ligands/bidentate";
        break;
      case LigandType::Tridentate:
        path += "/ligands/tridentate";
        break;
      case LigandType::Tetradentate:
        path += "/ligands/tetradentate";
        break;
      case LigandType::Hexadentate:
        path += "/ligands/hexadentate";
        break;
      case LigandType::Haptic:
        path += "/ligands/haptic";
        break;
    }

    if (m_fragmentDialog != nullptr)
      m_fragmentDialog->deleteLater();

    m_fragmentDialog = new QtGui::InsertFragmentDialog(this, path);
    connect(m_fragmentDialog, &QtGui::InsertFragmentDialog::performInsert, this,
            &TemplateToolWidget::otherLigandInsert);
    m_fragmentDialog->show();
    m_fragmentDialog->raise();
    m_fragmentDialog->activateWindow();
    return;
  }

  // A built-in ligand always matches the denticity of its type; a custom one
  // may have left a measured value behind.
  m_denticity = denticityForType(m_ui->typeComboBox->currentIndex());

  m_ui->ligandPreview->setIcon(QIcon(":/icons/ligands/" + iconName + ".svg"));
}

void TemplateToolWidget::otherLigandInsert(const QString& fileName,
                                           [[maybe_unused]] bool crystal)
{
  if (m_fragmentDialog == nullptr)
    return;

  // get the ligand name
  QString ligandName = m_fragmentDialog->fileName();
  useCustomLigand(ligandName);

  m_fragmentDialog->hide();
  // it will be deleted later

  // update the icon from the filename (so check for .svg)
  QString iconName = fileName;
  if (iconName.endsWith(".cjson"))
    iconName.chop(6);
  iconName += ".svg";

  // check which tab is active

  m_ui->ligandPreview->setIcon(QIcon(iconName));
}

void TemplateToolWidget::typeChanged(int index)
{
  QSettings settings;
  settings.beginGroup("templatetool");
  settings.setValue("ligandType", index);

  clearSelection();
  m_denticity = denticityForType(index);
  m_ui->ligandComboBox->clear();
  m_ligands = QStringList();
  QStringList ligandNames;
  switch (index) {
    case LigandType::Monodentate: // Monodentate
      ligandNames << "ammine"
                  << "aqua"
                  << "carbonyl"
                  << "cyano"
                  << "phosphine"
                  << "thiol" << tr("Other…");
      m_ligands << "1-ammine"
                << "1-aqua"
                << "1-carbonyl"
                << "1-cyano"
                << "1-phosphine"
                << "1-thiol"
                << "1-other";
      break;
    case LigandType::Bidentate: // Bidentate
      ligandNames << "acetylacetonate"
                  << "bipyridine"
                  << "ethylenediamine" << tr("Other…");
      m_ligands << "2-acetylacetonate"
                << "2-bipyridine"
                << "2-ethylenediamine"
                << "2-other";
      break;
    case LigandType::Tridentate: // Tridentate
      ligandNames << "terpyridine" << tr("Other…");
      m_ligands << "3-terpyridine"
                << "3-other";
      break;
    case LigandType::Tetradentate: // Tetradentate
      ligandNames << "phthalocyanine"
                  << "porphin"
                  << "salen" << tr("Other…");
      m_ligands << "4-phthalocyanine"
                << "4-porphin"
                << "4-salen"
                << "4-other";
      break;
    case LigandType::Hexadentate: // Hexadentate
      ligandNames << "edta" << tr("Other…");
      m_ligands << "6-edta"
                << "6-other";
      break;
    case LigandType::Haptic: // Haptic
      ligandNames << "η2-ethylene"
                  << "η5-cyclopentyl"
                  << "η6-benzene" << tr("Other…");
      m_ligands << "eta2-ethylene"
                << "eta5-cyclopentyl"
                << "eta6-benzene"
                << "eta-other";
      break;
    case LigandType::Clipboard: // Clipboard
      ligandNames << "clipboard";
      m_ligands = ligandNames;
      // technically, we should check the clipboard
      break;
  }
  m_ui->ligandComboBox->addItems(ligandNames);
  ligandChanged(0);
}

void TemplateToolWidget::elementChanged(int index)
{
  QVariant itemData = m_ui->elementComboBox->itemData(index);
  if (itemData.isValid()) {
    if (itemData.toInt() == ELEMENT_SELECTOR_TAG) {
      if (!m_elementSelector) {
        m_elementSelector = new QtGui::PeriodicTableView(this);
        connect(m_elementSelector, &QtGui::PeriodicTableView::elementChanged,
                this, &TemplateToolWidget::elementSelectedFromTable);
      }
      m_elementSelector->setElement(m_currentElement);
      m_elementSelector->show();
      m_elementSelector->raise();
      m_elementSelector->activateWindow();
    } else {
      if (m_elementSelector)
        m_elementSelector->setElement(itemData.toInt());
      m_currentElement = static_cast<unsigned char>(itemData.toInt());
    }
  }

  QSettings settings;
  settings.setValue("templatetool/element", m_currentElement);
}

void TemplateToolWidget::updateElementCombo()
{
  // Build set of all elements:
  QList<unsigned char> allElements;
  allElements << m_defaultElements;
  allElements << m_userElements;
  std::sort(allElements.begin(), allElements.end());

  // Cache selected atomic number for later
  QVariant selectedData;
  int curIndex = m_ui->elementComboBox->currentIndex();
  if (curIndex >= 0)
    selectedData = m_ui->elementComboBox->itemData(curIndex);

  // Clear and repopulate combo
  m_ui->elementComboBox->clear();
  foreach (unsigned char atomicNum, allElements) {
    m_ui->elementComboBox->addItem(
      QString("%1 (%2)")
        .arg(QtGui::ElementTranslator::name(atomicNum))
        .arg(atomicNum),
      atomicNum);
  }
  m_ui->elementComboBox->insertSeparator(m_ui->elementComboBox->count());
  m_ui->elementComboBox->addItem(tr("Other…"), ELEMENT_SELECTOR_TAG);

  // Reset the element if it still exists
  selectElement(static_cast<unsigned char>(
    selectedData.isValid() ? selectedData.toInt() : -1));
}

void TemplateToolWidget::addUserElement(unsigned char element)
{
  // Never add any of the common elements to the user list.
  if (m_defaultElements.contains(element))
    return;

  // If the element is already in the user list, move it to the back of the
  // list.
  if (m_userElements.removeOne(element)) {
    m_userElements << element;
    return;
  }

  m_userElements << element;

  // Limit the number of user elements
  /// @todo Make this number of user elements configurable.
  while (m_userElements.size() > 15)
    m_userElements.pop_front();

  updateElementCombo();
  saveElements();
}

void TemplateToolWidget::elementSelectedFromTable(int element)
{
  addUserElement(static_cast<unsigned char>(element));
  selectElement(static_cast<unsigned char>(element));
}

void TemplateToolWidget::selectElement(unsigned char element)
{
  int curIndex = element > 0 ? m_ui->elementComboBox->findData(element) : -1;
  if (curIndex >= 0)
    m_ui->elementComboBox->setCurrentIndex(curIndex);
  else {
    addUserElement(element);
    curIndex = m_ui->elementComboBox->findData(element);
    if (curIndex >= 0)
      m_ui->elementComboBox->setCurrentIndex(curIndex);
    // if we can't find it after adding it, something is very wrong!
  }
}

void TemplateToolWidget::buildElements()
{
  // Common elements that are always shown in the combo box.
  if (m_defaultElements.isEmpty()) {
    m_defaultElements.append(15); // Phosphorus
    m_defaultElements.append(16); // Sulfur
    m_defaultElements.append(22); // Ti
    m_defaultElements.append(23); // V
    m_defaultElements.append(24); // Cr
    m_defaultElements.append(25); // Mn
    m_defaultElements.append(26); // Fe
    m_defaultElements.append(27); // Co
    m_defaultElements.append(28); // Ni
    m_defaultElements.append(29); // Cu
    m_defaultElements.append(30); // Zn
  }

  // User-added elements
  QVariantList userElementsVar =
    QSettings().value("templatetool/userElements").toList();
  foreach (const QVariant& var, userElementsVar)
    m_userElements << static_cast<unsigned char>(var.toUInt());

  updateElementCombo();
}

void TemplateToolWidget::saveElements()
{
  QVariantList atomicNums;
  for (int i = 0; i < m_userElements.size(); ++i)
    atomicNums << QVariant(m_userElements[i]);

  QSettings().setValue("templatetool/userElements", atomicNums);
}

int TemplateToolWidget::denticity() const
{
  // Functional groups always attach through a single placeholder - m_denticity
  // belongs to the ligand tab, so don't let it leak across.
  if (currentTab() == TabType::FunctionalGroups)
    return 1;

  return m_denticity;
}

std::vector<size_t>& TemplateToolWidget::selectedUIDs()
{
  return m_selectedUIDs;
}

} // namespace Avogadro::QtPlugins
