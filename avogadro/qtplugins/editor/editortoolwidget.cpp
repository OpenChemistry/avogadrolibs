/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "editortoolwidget.h"
#include "ui_editortoolwidget.h"

#include <avogadro/core/elements.h>

#include <avogadro/qtgui/elementtranslator.h>
#include <avogadro/qtgui/periodictableview.h>

#include <QtCore/QList>
#include <QtCore/QSettings>
#include <QSignalBlocker>

#include <algorithm>
#include <utility>

namespace {
// The ItemData of the "Other" entry in the combo box
const int ELEMENT_SELECTOR_TAG = 255;
} // namespace

namespace Avogadro::QtPlugins {

EditorToolWidget::EditorToolWidget(QWidget* parent_)
  : QWidget(parent_), m_ui(new Ui::EditorToolWidget),
    m_elementSelector(nullptr), m_currentElement(6)
{
  m_ui->setupUi(this);

  buildElements();
  buildBondOrders();

  connect(m_ui->element, &QComboBox::currentIndexChanged, this,
          &EditorToolWidget::elementChanged);

  // Show carbon at startup.
  selectElement(6);
  connect(m_ui->bondOrder, &QComboBox::currentIndexChanged, this,
          &EditorToolWidget::optionsChanged);
  connect(m_ui->adjustBondLengths, &QCheckBox::toggled, this,
          &EditorToolWidget::optionsChanged);
  connect(m_ui->adjustHydrogens, &QCheckBox::toggled, this,
          &EditorToolWidget::optionsChanged);
}

EditorToolWidget::~EditorToolWidget()
{
  delete m_ui;
}

void EditorToolWidget::setAtomicNumber(unsigned char atomicNum)
{
  const QSignalBlocker blocker(this);
  selectElement(atomicNum);

  if (m_elementSelector) {
    const QSignalBlocker selectorBlocker(m_elementSelector);
    m_elementSelector->setElement(static_cast<int>(m_currentElement));
  }
}

unsigned char EditorToolWidget::atomicNumber() const
{
  return m_currentElement;
}

void EditorToolWidget::setBondOrder(unsigned char order)
{
  const QSignalBlocker blocker(this);
  if (order < m_ui->bondOrder->count())
    m_ui->bondOrder->setCurrentIndex(static_cast<int>(order));
}

unsigned char EditorToolWidget::bondOrder() const
{
  return static_cast<unsigned char>(m_ui->bondOrder->currentIndex());
}

bool EditorToolWidget::adjustHydrogens() const
{
  return m_ui->adjustHydrogens->isChecked();
}

void EditorToolWidget::setAdjustHydrogens(bool adjust)
{
  const QSignalBlocker blocker(this);
  m_ui->adjustHydrogens->setChecked(adjust);
}

void EditorToolWidget::setAdjustBondLengths(bool adjust)
{
  const QSignalBlocker blocker(this);
  m_ui->adjustBondLengths->setChecked(adjust);
}

bool EditorToolWidget::adjustBondLengths() const
{
  return m_ui->adjustBondLengths->isChecked();
}

void EditorToolWidget::elementChanged(int index)
{
  QVariant itemData = m_ui->element->itemData(index);
  if (itemData.isValid()) {
    if (itemData.toInt() == ELEMENT_SELECTOR_TAG) {
      const QSignalBlocker comboBlocker(m_ui->element);
      m_ui->element->setCurrentIndex(m_ui->element->findData(m_currentElement));
      if (!m_elementSelector) {
        m_elementSelector = new QtGui::PeriodicTableView(this);
        connect(m_elementSelector, &QtGui::PeriodicTableView::elementChanged,
                this, &EditorToolWidget::elementSelectedFromTable);
      }
      {
        const QSignalBlocker selectorBlocker(m_elementSelector);
        m_elementSelector->setElement(m_currentElement);
      }
      m_elementSelector->show();
    } else {
      if (m_elementSelector) {
        const QSignalBlocker blocker(m_elementSelector);
        m_elementSelector->setElement(itemData.toInt());
      }
      m_currentElement = static_cast<unsigned char>(itemData.toInt());
      emit optionsChanged();
    }
  }
}

void EditorToolWidget::updateElementCombo()
{
  // Rebuilding the list must not publish intermediate element selections.
  const QSignalBlocker blocker(m_ui->element);
  // Build set of all elements:
  QList<unsigned char> allElements;
  allElements << m_defaultElements;
  allElements << m_userElements;
  std::sort(allElements.begin(), allElements.end());

  // Clear and repopulate combo
  m_ui->element->clear();
  foreach (unsigned char atomicNum, allElements) {
    m_ui->element->addItem(QString("%1 (%2)")
                             .arg(QtGui::ElementTranslator::name(atomicNum))
                             .arg(atomicNum),
                           atomicNum);
  }
  m_ui->element->insertSeparator(m_ui->element->count());
  m_ui->element->addItem(tr("Other…"), ELEMENT_SELECTOR_TAG);

  m_ui->element->setCurrentIndex(m_ui->element->findData(m_currentElement));
}

void EditorToolWidget::addUserElement(unsigned char element)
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

void EditorToolWidget::elementSelectedFromTable(int element)
{
  addUserElement(static_cast<unsigned char>(element));
  selectElement(static_cast<unsigned char>(element));
}

void EditorToolWidget::selectElement(unsigned char element)
{
  if (element < 1 || element > 118)
    return;
  int curIndex = element > 0 ? m_ui->element->findData(element) : -1;
  if (curIndex >= 0)
    m_ui->element->setCurrentIndex(curIndex);
  else {
    addUserElement(element);
    curIndex = m_ui->element->findData(element);
    if (curIndex >= 0)
      m_ui->element->setCurrentIndex(curIndex);
    // if we can't find it after adding it, something is very wrong!
  }
}

void EditorToolWidget::buildElements()
{
  // Common elements that are always shown in the combo box.
  if (m_defaultElements.isEmpty()) {
    m_defaultElements.append(1);  // Hydrogen
    m_defaultElements.append(5);  // Boron
    m_defaultElements.append(6);  // Carbon
    m_defaultElements.append(7);  // Nitrogen
    m_defaultElements.append(8);  // Oxygen
    m_defaultElements.append(9);  // Fluorine
    m_defaultElements.append(15); // Phosphorus
    m_defaultElements.append(16); // Sulfur
    m_defaultElements.append(17); // Chlorine
    m_defaultElements.append(35); // Bromine
  }

  // User-added elements
  QVariantList userElementsVar =
    QSettings().value("editortool/userElements").toList();
  foreach (const QVariant& var, userElementsVar)
    m_userElements << static_cast<unsigned char>(var.toUInt());

  updateElementCombo();
}

void EditorToolWidget::buildBondOrders()
{
  m_ui->bondOrder->clear();
  m_ui->bondOrder->addItem(tr("Automatic"), 0);
  m_ui->bondOrder->addItem(tr("Single"), 1);
  m_ui->bondOrder->addItem(tr("Double"), 2);
  m_ui->bondOrder->addItem(tr("Triple"), 3);
}

void EditorToolWidget::saveElements()
{
  QVariantList atomicNums;
  for (unsigned char m_userElement : std::as_const(m_userElements))
    atomicNums << QVariant(m_userElement);

  QSettings().setValue("editortool/userElements", atomicNums);
}

} // namespace Avogadro::QtPlugins
