/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "jsonwidget.h"

#include <avogadro/qtgui/filebrowsewidget.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/scientificspinbox.h>

#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QDoubleSpinBox>
#include <QtWidgets/QFileDialog>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QScrollArea>
#include <QtWidgets/QScrollBar>
#include <QtWidgets/QSizePolicy>
#include <QtWidgets/QSpinBox>
#include <QtWidgets/QTableWidget>
#include <QtWidgets/QTextBrowser>
#include <QtWidgets/QTextEdit>

#include <QtCore/QDebug>
#include <QtCore/QEvent>
#include <QtCore/QItemSelectionModel>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QPointer>
#include <QtCore/QSettings>
#include <QtCore/QTimer>

#include <QRegularExpression>

#include <algorithm>
#include <utility>

using namespace Qt::StringLiterals;

namespace Avogadro::QtGui {

namespace {

/// QSettings group holding every command's remembered option values.
const auto settingsGroup = u"commandOptions"_s;

/**
 * Whether a widget's value may be written to disk.
 *
 * Any line edit not echoing normally is a password, however it got that way:
 * createStringWidget() honors "password", and addOptionRow() also switches
 * on a field labeled "Password". Asking the widget rather than re-reading
 * the JSON means the two can never drift apart.
 *
 * Tables are excluded too. A picker's chosen row may not exist next time, and
 * restoring one would overwrite the rows the script had just supplied.
 */
bool isSaveableWidget(const QWidget* widget)
{
  if (widget == nullptr)
    return false;
  if (const auto* edit = qobject_cast<const QLineEdit*>(widget))
    return edit->echoMode() == QLineEdit::Normal;
  return qobject_cast<const QTableWidget*>(widget) == nullptr;
}

/// Which axis the outer array of a table's data names.
enum class TableAxis
{
  Columns,
  Rows
};

QString tableDelimiter(const QTableWidget* table)
{
  const QVariant delimiter = table->property("delimiter");
  return delimiter.isValid() ? delimiter.toString() : u"\t"_s;
}

/**
 * Serialize a table as a JSON object, the same way it is set up by the plugin.
 *
 * Missing values are set to `null`, which turns into `None` in Python.
 */
QJsonObject tableToObject(const QTableWidget* table)
{
  auto getJsonValue = [table](int row, int col) -> QJsonValue {
    if (auto* widget = table->cellWidget(row, col)) {
      if (auto* spinBox = qobject_cast<QSpinBox*>(widget)) {
        return spinBox->value();
      } else if (auto* dSpinBox = qobject_cast<QDoubleSpinBox*>(widget)) {
        return dSpinBox->value();
      } else if (auto* checkBox = qobject_cast<QCheckBox*>(widget)) {
        return checkBox->isChecked();
      } else if (auto* fileBrowse =
                   qobject_cast<QtGui::FileBrowseWidget*>(widget)) {
        return fileBrowse->fileName();
      } else if (auto* lineEdit = qobject_cast<QLineEdit*>(widget)) {
        return lineEdit->text();
      } else if (auto* combo = qobject_cast<QComboBox*>(widget)) {
        const QVariant data = combo->currentData();
        return data.isValid() && data.canConvert<QString>()
                 ? data.toString()
                 : combo->currentText();
      } else {
        qWarning() << JsonWidget::tr(
          "Invalid widget encountered in editable table!");
        return QJsonValue();
      }
    } else if (auto* item = table->item(row, col)) {
      return item->data(Qt::DisplayRole).toString();
    }
    return QJsonValue();
  };

  bool isColumnWise = table->property("direction").toString() == u"columns"_s;
  int rowCount = table->rowCount();
  int columnCount = table->columnCount();

  QJsonObject output;

  int outerCount = isColumnWise ? columnCount : rowCount;
  int innerCount = isColumnWise ? rowCount : columnCount;

  for (int outer = 0; outer < outerCount; outer++) {
    QString headerLabel = QString::number(outer);
    QTableWidgetItem* headerItem;
    if (isColumnWise)
      headerItem = table->horizontalHeaderItem(outer);
    else
      headerItem = table->verticalHeaderItem(outer);

    if (headerItem && !headerItem->data(Qt::UserRole).isNull())
      headerLabel = headerItem->data(Qt::UserRole).toString();

    QJsonArray content;
    for (int inner = 0; inner < innerCount; inner++) {
      int row = isColumnWise ? inner : outer;
      int col = isColumnWise ? outer : inner;
      content.append(getJsonValue(row, col));
    }
    output.insert(headerLabel, content);
  }

  return output;
}

/**
 * Serialize a table the way setTableOption() parses one: cells joined by the
 * widget's delimiter, rows joined by newlines, so an editable table round
 * trips through its own default value.
 *
 * A table created with "selectable" is a picker rather than a grid, so only
 * the row the user chose is returned.  An empty string means nothing is
 * selected, which the script must handle.
 */
QString tableToString(const QTableWidget* table)
{
  const QString delimiter = tableDelimiter(table);

  auto rowText = [table, &delimiter](int row) {
    QStringList cells;
    cells.reserve(table->columnCount());
    for (int column = 0; column < table->columnCount(); ++column) {
      const QTableWidgetItem* cell = table->item(row, column);
      cells << (cell != nullptr ? cell->text() : QString());
    }
    return cells.join(delimiter);
  };

  if (table->property("selectable").toBool()) {
    const QItemSelectionModel* selection = table->selectionModel();
    if (selection == nullptr)
      return QString();
    const QModelIndexList rows = selection->selectedRows();
    if (rows.isEmpty())
      return QString();
    return rowText(rows.first().row());
  }

  QStringList lines;
  lines.reserve(table->rowCount());
  for (int row = 0; row < table->rowCount(); ++row)
    lines << rowText(row);
  return lines.join(u"\n"_s);
}

/**
 * A scroll area that only scrolls vertically, so it is never narrower than its
 * contents. The width follows them, as a form can widen after it is built, for
 * example when a table is filled or a hidden row is shown.
 */
class VerticalScrollArea : public QScrollArea
{
public:
  explicit VerticalScrollArea(QWidget* parent = nullptr) : QScrollArea(parent)
  {
    setWidgetResizable(true);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  }

  QSize minimumSizeHint() const override
  {
    QSize size = QScrollArea::minimumSizeHint();
    if (widget() != nullptr) {
      size.setWidth(widget()->minimumSizeHint().width() + 2 * frameWidth() +
                    verticalScrollBar()->sizeHint().width());
    }
    return size;
  }

protected:
  bool eventFilter(QObject* object, QEvent* event) override
  {
    // QScrollArea already watches its widget, but keeps its own size hint.
    if (object == widget() && event->type() == QEvent::LayoutRequest)
      updateGeometry();
    return QScrollArea::eventFilter(object, event);
  }
};

} // namespace

JsonWidget::JsonWidget(QWidget* parent_)
  : QWidget(parent_), m_molecule(nullptr), m_empty(true), m_batchMode(false),
    m_currentLayout(nullptr), m_centralWidget(nullptr)
{
}

JsonWidget::~JsonWidget() {}

void JsonWidget::setMolecule(QtGui::Molecule* mol)
{
  if (mol != m_molecule) {
    if (m_molecule)
      m_molecule->disconnect(this);
    m_molecule = mol;
  }

  // The same molecule may have changed since the last call, so the options are
  // always brought up to date.
  if (m_molecule != nullptr) {
    // update charge and multiplicity only if those options exist
    // (command scripts don't have them, unlike input generators)
    auto hasUserOption = [&](const QString& key) -> bool {
      if (!m_options.contains(u"userOptions"_s))
        return false;
      return m_options[u"userOptions"_s].toObject().contains(key);
    };

    int charge = static_cast<int>(m_molecule->totalCharge());
    int multiplicity = static_cast<int>(m_molecule->totalSpinMultiplicity());

    if (hasUserOption(u"Charge"_s))
      setOption(u"Charge"_s, charge);
    if (hasUserOption(u"Multiplicity"_s))
      setOption(u"Multiplicity"_s, multiplicity);
    if (hasUserOption(u"Pseudopotentials"_s))
      updatePseudopotentials();

    // check the molecule for "inputParameters" from CJSON
    // e.g.
    // https://github.com/OpenChemistry/chemicaljson/blob/main/chemicaljson.py#L130
    if (m_molecule->hasData("inputParameters")) {
      QByteArray inputData(
        m_molecule->data("inputParameters").toString().c_str());
      QJsonDocument doc = QJsonDocument::fromJson(inputData);
      if (!doc.isNull() && doc.isObject()) {
        const QJsonObject inputParameters = doc.object();
        // The schema has numbers as strings, and unset values may be null.
        auto setNumber = [&](const QString& key, const QString& option) {
          bool ok = false;
          const int value = inputParameters[key].toVariant().toInt(&ok);
          if (ok && hasUserOption(option))
            setOption(option, value);
        };
        auto setText = [&](const QString& key, const QString& option) {
          const QString value = inputParameters[key].toString();
          if (!value.isEmpty() && hasUserOption(option))
            setOption(option, value);
        };
        setNumber(u"processors"_s, u"Processor Cores"_s);
        setNumber(u"memory"_s, u"Memory"_s);
        setText(u"basis"_s, u"Basis"_s);
        setText(u"functional"_s, u"Theory"_s);
        setText(u"task"_s, u"Calculation Type"_s);
      }
    }
  }
}

QString JsonWidget::lookupOptionType(const QString& name) const
{
  if (!m_options.contains(u"userOptions"_s)) {
    qWarning() << tr("'userOptions' missing.");
    return QString();
  }

  QJsonObject userOptions = m_options[u"userOptions"_s].toObject();

  if (!userOptions.contains(name)) {
    qWarning() << tr("Could not find option '%1'.").arg(name);
    return QString();
  }

  QJsonObject obj = userOptions[name].toObject();

  if (!obj.contains(u"type"_s) || !obj[u"type"_s].isString()) {
    qWarning() << tr("'type' is not a string for option '%1'.").arg(name);
    return QString();
  }

  return obj[u"type"_s].toString();
}

void JsonWidget::updateOptions()
{
  // Create the widgets, etc for the gui
  if (!m_centralWidget) {
    m_centralWidget = this;
  }
  buildOptionGui();
  setOptionDefaults();
}

void JsonWidget::buildOptionGui()
{
  if (m_centralWidget == nullptr)
    return;

  m_widgets.clear();
  m_visibleWhen.clear();
  m_enabledWhen.clear();
  delete m_centralWidget->layout();
  m_currentLayout = nullptr;

  // Deleting a layout does not delete the widgets it managed: they stay on as
  // children of m_centralWidget, no longer positioned by anything, and paint
  // over the form built below. Everything under m_centralWidget was put there
  // by a previous run of this function, so it all goes. Unparent first, so the
  // stale form leaves the screen right away, then defer the delete in case
  // this rebuild was triggered from one of those widgets' own signals.
  const QList<QWidget*> stale = m_centralWidget->findChildren<QWidget*>(
    QString(), Qt::FindDirectChildrenOnly);
  for (QWidget* staleWidget : stale) {
    staleWidget->setParent(nullptr);
    staleWidget->deleteLater();
  }

  // Nothing below builds a widget, so the form is empty either way. Say so, or
  // isEmpty() would keep reporting whatever the previous option set produced.
  if (!m_options.contains(u"userOptions"_s)) {
    m_empty = true;
    return;
  }

  // Always expect an object now, should never be an array
  if (m_options[u"userOptions"_s].isArray()) {
    m_empty = true;
    return;
  }
  QJsonObject userOptions = m_options[u"userOptions"_s].toObject();

  // If a tabbed interface is specified, we'll create tabs for it
  QTabWidget* tabsWidget = nullptr;
  QWidget* currentPage = nullptr;

  // First work out whether a tabbed interface is specified
  bool isTabbed;
  if (userOptions.contains(u"tabs"_s)) {
    isTabbed = true;
  } else {
    // Interface doesn't have tabs at all
    isTabbed = false;
  }
  m_isTabbed = isTabbed;

  QJsonArray tabs;
  QMap<QString, QJsonObject> sortedOptions;
  // We need to store the tab names in order of position
  if (isTabbed) {
    tabs = userOptions.take(u"tabs"_s).toArray();

    // Sort the options by tab
    for (auto it = tabs.constBegin(); it != tabs.constEnd(); ++it) {
      QString tabName = it->toString();
      sortedOptions.insert(tabName, QJsonObject());
    }
    // Iterate over all options
    for (auto it = userOptions.constBegin(); it != userOptions.constEnd();
         ++it) {
      if (!it.value().isObject())
        continue;
      QJsonObject obj = it.value().toObject();
      QString tab = obj[u"tab"_s].toString();
      if (sortedOptions.contains(tab)) {
        QJsonObject& tabObj = sortedOptions[tab];
        tabObj.insert(it.key(), it.value());
      }
    }
  }

  // Lambda to add a set of options to the current layout
  auto addOptions = [this](QJsonObject options) {
    // Title first
    if (options.contains(u"Title"_s))
      addOptionRow(u"Title"_s, tr("Title"), options.take(u"Title"_s));

    // File basename next:
    if (options.contains(u"Filename Base"_s))
      addOptionRow(u"Filename Base"_s, tr("Filename Base"),
                   options.take(u"Filename Base"_s));

    // Number of cores and memory next:
    if (options.contains(u"Processor Cores"_s) &&
        options.contains(u"Memory"_s)) {
      combinedOptionRow(u"Processor Cores"_s, u"Memory"_s,
                        tr("Processor Cores"), tr("Memory"), options,
                        true); // both labels
    } else {
      // do them separately
      if (options.contains(u"Processor Cores"_s))
        addOptionRow(u"Processor Cores"_s, tr("Processor Cores"),
                     options.take(u"Processor Cores"_s));
      if (options.contains(u"Memory"_s))
        addOptionRow(u"Memory"_s, tr("Memory"), options.take(u"Memory"_s));
    }

    // Calculation Type next:
    if (options.contains(u"Calculation Type"_s))
      addOptionRow(u"Calculation Type"_s, tr("Calculation Type"),
                   options.take(u"Calculation Type"_s));

    // Theory/basis next. Combine into one row if both present.
    combinedOptionRow(u"Theory"_s, u"Basis"_s, tr("Theory"), tr("Basis"),
                      options);

    // Pseudopotentials come next.
    // This will dynamically resize to provide an option for each element/label
    if (options.contains(u"Pseudopotentials"_s))
      addOptionRow(u"Pseudopotentials"_s, tr("Pseudopotentials"),
                   options.take(u"Pseudopotentials"_s));

    // Other special cases: Charge / Multiplicity
    if (options.contains(u"Charge"_s) && options.contains(u"Multiplicity"_s))
      combinedOptionRow(u"Charge"_s, u"Multiplicity"_s, tr("Charge"),
                        tr("Multiplicity"), options, true); // both labels
    else {
      if (options.contains(u"Charge"_s))
        addOptionRow(u"Charge"_s, tr("Charge"), options.take(u"Charge"_s));
      if (options.contains(u"Multiplicity"_s))
        addOptionRow(u"Multiplicity"_s, tr("Multiplicity"),
                     options.take(u"Multiplicity"_s));
    }

    // How the geometry is written: Cartesian or a z-matrix. The values are
    // the script's own strings; only the label shown beside them is
    // translated, so the script and replaceKeywords() still agree on what
    // was chosen.
    if (options.contains(u"Coordinates"_s))
      addOptionRow(u"Coordinates"_s, tr("Coordinates"),
                   options.take(u"Coordinates"_s));

    // Solvation / model
    if (options.contains(u"Solvent"_s) &&
        options.contains(u"Solvation Model"_s)) {
      combinedOptionRow(u"Solvent"_s, u"Solvation Model"_s, tr("Solvent"),
                        tr("Model", "solvation method / model"), options,
                        true); // both labels
    }

    // Add remaining keys at bottom.
    // Look for "order" key to determine order
    QMap<int, QString> keys;
    int order = 0;
    for (QJsonObject::const_iterator it = options.constBegin(),
                                     itEnd = options.constEnd();
         it != itEnd; ++it) {
      if (it.value().isObject()) {
        QJsonObject obj = it.value().toObject();
        if (obj.contains(u"order"_s) && obj[u"order"_s].isDouble()) {
          order = obj[u"order"_s].toInt();
          keys.insert(order, it.key());
        } else { // object doesn't contain "order"
          keys.insert(order, it.key());
          order++;
        }
      } else {
        keys.insert(order++, it.key());
      }
    }

    // Now loop over keys and add them
    for (const QString& key : std::as_const(keys))
      addOptionRow(key, key, options.take(key));
  };

  // Create new widgets using the lambda
  if (isTabbed) {
    // Create a layout for inserting the tabs
    tabsWidget = new QTabWidget(this);
    auto* layout = new QVBoxLayout;
    layout->addWidget(tabsWidget);
    m_centralWidget->setLayout(layout);
    // Loop over the tabs, which are the top-level key/value pairs
    for (auto it = tabs.constBegin(); it != tabs.constEnd(); ++it) {
      QString tabName = it->toString();
      QJsonObject tabOptions = sortedOptions.value(tabName);
      // Add the new tab
      currentPage = new QWidget(this);
      auto* tabLayout = new QFormLayout(currentPage);
      tabLayout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
      currentPage->setLayout(tabLayout);

      // Make the created tab the current layout so that the lambda adds the
      // tab's options to it
      m_currentLayout = tabLayout;
      addOptions(tabOptions);

      // Make any tab that is not the basic tab scrollable.
      // This means the basic tab will determine the size of the
      // dialog instead of the other tabs, which may contain many
      // advanced options.
      if (it != tabs.constBegin()) {
        auto* scrollArea = new VerticalScrollArea;
        scrollArea->setWidget(currentPage);
        tabsWidget->addTab(scrollArea, tabName);
      } else {
        tabsWidget->addTab(currentPage, tabName);
      }
    } // End loop over tabs
  } else {
    // Create the form layout for the widgets
    auto* layout = new QFormLayout;
    // Not the default in the macOS style, which leaves tables and line edits
    // at their size hint however wide the dialog is.
    layout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    m_currentLayout = layout;
    m_centralWidget->setLayout(layout);
    // Options are just the top level
    addOptions(userOptions);
  }

  // Widgets emit change signals while the form is built, before the
  // conditions are validated; settle every row now rather than rely on the
  // caller to apply defaults next.
  validateConditions();
  updateConditions();
  m_empty = m_widgets.isEmpty();
}

void JsonWidget::combinedOptionRow(const QString& label1, const QString& label2,
                                   const QString& tr1, const QString& tr2,
                                   QJsonObject& options, bool bothLabels)
{
  if (m_currentLayout == nullptr)
    return;

  bool option1 = options.contains(label1);
  bool option2 = options.contains(label2);
  // A row shared by two options has no way to hide or disable just one half
  // cleanly, so an option with a condition gets a row of its own.
  auto hasCondition = [&options](const QString& name) {
    const QJsonObject obj = options.value(name).toObject();
    return obj.contains(u"visibleWhen"_s) || obj.contains(u"enabledWhen"_s);
  };
  if (option1 && option2 && !hasCondition(label1) && !hasCondition(label2)) {
    QWidget* widget1 = createOptionWidget(options.take(label1));
    QWidget* widget2 = createOptionWidget(options.take(label2));
    auto* hbox = new QHBoxLayout;
    if (option1) {
      widget1->setObjectName(label1);
      hbox->addWidget(widget1);
      m_widgets.insert(label1, widget1);
    }
    if (bothLabels) {
      QLabel* label = new QLabel(tr2 + ":");
      hbox->addWidget(label);
    }
    if (option2) {
      widget2->setObjectName(label2);
      hbox->addWidget(widget2);
      m_widgets.insert(label2, widget2);
    }
    hbox->addStretch();

    m_currentLayout->addRow(tr1, hbox);
  } else {
    if (option1)
      addOptionRow(label1, tr1, options.take(label1));
    if (option2)
      addOptionRow(label2, tr2, options.take(label2));
  }
}

void JsonWidget::addOptionRow(const QString& key, const QString& name,
                              const QJsonValue& option)
{
  QWidget* widget = createOptionWidget(option);
  if (!widget)
    return;

  QFormLayout* form = m_currentLayout;
  if (!form) {
    qWarning() << "Cannot add option" << name
               << "to GUI -- layout is not a form.";
    widget->deleteLater();
    return;
  }

  // For lookups during unit testing:
  widget->setObjectName(key);
  QString label(name);

  QJsonObject obj = option.toObject();

  if (obj.contains(u"label"_s) && obj[u"label"_s].isString()) {
    label = obj[u"label"_s].toString();
  }

  // also check for "User Name" or "Password" for translation
  // with case-insensitive comparison
  if (label.toLower() == u"user name"_s || label.toLower() == u"username"_s)
    label = tr("User Name");
  else if (label.toLower() == u"password"_s) {
    label = tr("Password");
    // make sure the widget has the right echo
    if (auto* lineEdit = qobject_cast<QLineEdit*>(widget)) {
      lineEdit->setEchoMode(QLineEdit::Password);
    }
  }

  form->addRow(label + ":", widget);
  m_widgets.insert(key, widget);

  // Conditions are checked once the whole form exists, since they refer to
  // other options by name.
  const bool hasVisibleWhen = obj.contains(u"visibleWhen"_s);
  if (hasVisibleWhen) {
    Condition condition;
    condition.raw = obj[u"visibleWhen"_s];
    m_visibleWhen.insert(key, condition);
  }
  if (obj.contains(u"enabledWhen"_s)) {
    Condition condition;
    condition.raw = obj[u"enabledWhen"_s];
    m_enabledWhen.insert(key, condition);
  }

  // optionally hide rows .. can be shown by the script later
  // (a "visibleWhen" condition takes over from the static "hide")
  bool hide = false;
  if (!hasVisibleWhen && obj.contains(u"hide"_s) && obj[u"hide"_s].isBool()) {
    hide = obj[u"hide"_s].toBool();
  }
  if (hide) {
    widget->hide();
    // find the label and hide that too
    auto* fLabel = form->labelForField(widget);
    if (fLabel)
      fLabel->hide();
  }
}

QWidget* JsonWidget::createOptionWidget(const QJsonValue& option)
{
  if (!option.isObject())
    return nullptr;

  QJsonObject obj = option.toObject();

  if (!obj.contains(u"type"_s) || !obj[u"type"_s].isString())
    return nullptr;

  QString type = obj[u"type"_s].toString();

  if (type == u"stringList"_s)
    return createStringListWidget(obj);
  else if (type == u"string"_s)
    return createStringWidget(obj);
  else if (type == u"filePath"_s)
    return createFilePathWidget(obj);
  else if (type == u"integer"_s)
    return createIntegerWidget(obj);
  else if (type == u"float"_s)
    return createFloatWidget(obj);
  else if (type == u"scientific"_s)
    return createScientificWidget(obj);
  else if (type == u"boolean"_s)
    return createBooleanWidget(obj);
  else if (type == u"text"_s)
    return createTextWidget(obj);
  else if (type == u"table"_s)
    return createTableWidget(obj);
  else if (type == u"editableTable"_s)
    return createEditableTableWidget(obj);

  qDebug() << "Unrecognized option type:" << type;
  return nullptr;
}

QWidget* JsonWidget::createStringListWidget(const QJsonObject& obj)
{
  if (!obj.contains(u"values"_s) || !obj[u"values"_s].isArray()) {
    qDebug() << "JsonWidget::createStringListWidget()"
                "values missing, or not array!";
    return nullptr;
  }

  QJsonArray valueArray = obj[u"values"_s].toArray();

  auto* combo = new QComboBox(this);
  for (QJsonArray::const_iterator vit = valueArray.constBegin(),
                                  vitEnd = valueArray.constEnd();
       vit != vitEnd; ++vit) {
    if ((*vit).isString()) {
      QString value = (*vit).toString();
      if (value == '-') {
        combo->insertSeparator(combo->count());
      } else {
        // The script's own spelling is carried in the item data, and that is
        // what is sent back to it. The displayed text is free to be
        // translated without breaking a generator that compares the value it
        // gets against the strings it declared.
        combo->addItem(value, value);
      }
    } else
      qDebug() << "Cannot convert value to string for stringList:" << *vit;
  }
  connect(combo, &QComboBox::currentIndexChanged, this,
          &JsonWidget::optionChanged);

  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    combo->setToolTip(obj[u"toolTip"_s].toString());
  }

  return combo;
}

QWidget* JsonWidget::createStringWidget(const QJsonObject& obj)
{
  auto* edit = new QLineEdit(this);
  connect(edit, &QLineEdit::textChanged, this, &JsonWidget::optionChanged);
  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    edit->setToolTip(obj[u"toolTip"_s].toString());
  }
  if (obj.contains(u"placeholderText"_s) &&
      obj[u"placeholderText"_s].isString()) {
    edit->setPlaceholderText(obj[u"placeholderText"_s].toString());
    if (m_fitWidthToContents) {
      // The default width cuts off a hint such as an example URL. The extra
      // characters allow for the frame and margins; a very long hint is cut.
      const QFontMetrics metrics = edit->fontMetrics();
      const int unit = metrics.averageCharWidth();
      edit->setMinimumWidth(
        std::min(metrics.horizontalAdvance(edit->placeholderText()) + 4 * unit,
                 60 * unit));
    }
  }
  // don't echo password fields
  if (obj.contains(u"password"_s) && obj[u"password"_s].isBool() &&
      obj[u"password"_s].toBool()) {
    edit->setEchoMode(QLineEdit::Password);
  }

  return edit;
}

QWidget* JsonWidget::createTextWidget(const QJsonObject& obj)
{
  auto* text = new QLabel(this);
  text->setWordWrap(true);

  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    text->setToolTip(obj[u"toolTip"_s].toString());
  }

  return text;
}

QWidget* JsonWidget::createFilePathWidget(const QJsonObject& obj)
{
  auto* fileBrowse = new QtGui::FileBrowseWidget(this);
  connect(fileBrowse, &FileBrowseWidget::fileNameChanged, this,
          &JsonWidget::optionChanged);

  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    fileBrowse->setToolTip(obj[u"toolTip"_s].toString());
  }
  if (obj.contains(u"pathType"_s) && obj[u"pathType"_s].isString()) {
    QString pathType = obj[u"pathType"_s].toString();
    if (pathType == u"file"_s) {
      fileBrowse->setMode(FileBrowseWidget::Mode::ExistingFile);
    } else if (pathType == u"directory"_s) {
      fileBrowse->setMode(FileBrowseWidget::Mode::ExistingDirectory);
    } else {
      qWarning()
        << tr("Unrecognize pathType '%1', defaulting to 'file'!").arg(pathType);
    }
  }
  return fileBrowse;
}

QWidget* JsonWidget::createIntegerWidget(const QJsonObject& obj)
{
  auto* spin = new QSpinBox(this);
  if (obj.contains(u"minimum"_s) && obj[u"minimum"_s].isDouble()) {
    spin->setMinimum(static_cast<int>(obj[u"minimum"_s].toDouble()));
  }
  if (obj.contains(u"maximum"_s) && obj[u"maximum"_s].isDouble()) {
    spin->setMaximum(static_cast<int>(obj[u"maximum"_s].toDouble()));
  }
  if (obj.contains(u"prefix"_s) && obj[u"prefix"_s].isString()) {
    spin->setPrefix(obj[u"prefix"_s].toString());
  }
  if (obj.contains(u"suffix"_s) && obj[u"suffix"_s].isString()) {
    spin->setSuffix(obj[u"suffix"_s].toString());
  }
  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    spin->setToolTip(obj[u"toolTip"_s].toString());
  }
  if (obj.contains(u"hasSentinel"_s) && obj[u"hasSentinel"_s].isBool()) {
    if (obj[u"hasSentinel"_s].toBool()) {
      spin->setSpecialValueText(u"Unset"_s);
      // Set minimum to one below the actual minimum
      spin->setMinimum(spin->minimum() - 1);
      spin->setValue(spin->minimum());
    }
  }
  connect(spin, &QSpinBox::valueChanged, this, &JsonWidget::optionChanged);
  return spin;
}

QWidget* JsonWidget::createFloatWidget(const QJsonObject& obj)
{
  auto* spin = new QDoubleSpinBox(this);
  if (obj.contains(u"minimum"_s) && obj[u"minimum"_s].isDouble()) {
    spin->setMinimum(obj[u"minimum"_s].toDouble());
  }
  if (obj.contains(u"maximum"_s) && obj[u"maximum"_s].isDouble()) {
    spin->setMaximum(obj[u"maximum"_s].toDouble());
  }
  if (obj.contains(u"precision"_s) && obj[u"precision"_s].isDouble()) {
    spin->setDecimals(static_cast<int>(obj[u"precision"_s].toDouble()));
  }
  if (obj.contains(u"prefix"_s) && obj[u"prefix"_s].isString()) {
    spin->setPrefix(obj[u"prefix"_s].toString());
  }
  if (obj.contains(u"suffix"_s) && obj[u"suffix"_s].isString()) {
    spin->setSuffix(obj[u"suffix"_s].toString());
  }
  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    spin->setToolTip(obj[u"toolTip"_s].toString());
  }
  if (obj.contains(u"hasSentinel"_s) && obj[u"hasSentinel"_s].isBool()) {
    if (obj[u"hasSentinel"_s].toBool()) {
      spin->setSpecialValueText(u"Unset"_s);
      // Set minimum to one increment below the existing minimum
      spin->setMinimum(spin->minimum() - (std::pow(10.0, -spin->decimals())));
      spin->setValue(spin->minimum());
    }
  }
  connect(spin, &QDoubleSpinBox::valueChanged, this,
          &JsonWidget::optionChanged);
  return spin;
}

QWidget* JsonWidget::createScientificWidget(const QJsonObject& obj)
{
  auto* spin = new ScientificSpinBox(this);
  // Precision and exponent first: they set the internal rounding that the
  // range is stored with.
  if (obj.contains(u"precision"_s) && obj[u"precision"_s].isDouble()) {
    spin->setPrecision(static_cast<int>(obj[u"precision"_s].toDouble()));
  }
  if (obj.contains(u"minExponent"_s) && obj[u"minExponent"_s].isDouble()) {
    spin->setMinimumExponent(
      static_cast<int>(obj[u"minExponent"_s].toDouble()));
  }
  if (obj.contains(u"minimum"_s) && obj[u"minimum"_s].isDouble()) {
    spin->setMinimum(obj[u"minimum"_s].toDouble());
  }
  if (obj.contains(u"maximum"_s) && obj[u"maximum"_s].isDouble()) {
    spin->setMaximum(obj[u"maximum"_s].toDouble());
  }
  if (obj.contains(u"prefix"_s) && obj[u"prefix"_s].isString()) {
    spin->setPrefix(obj[u"prefix"_s].toString());
  }
  if (obj.contains(u"suffix"_s) && obj[u"suffix"_s].isString()) {
    spin->setSuffix(obj[u"suffix"_s].toString());
  }
  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    spin->setToolTip(obj[u"toolTip"_s].toString());
  }
  if (obj.contains(u"hasSentinel"_s) && obj[u"hasSentinel"_s].isBool()) {
    if (obj[u"hasSentinel"_s].toBool()) {
      spin->setSpecialValueText(u"Unset"_s);
      // This code is largely a reproduction of ScientificSpinBox::stepBy()
      double minimum = spin->minimum();
      auto minExp = spin->minimumExponent();
      ScientificSpinBox::Parts parts = spin->split(minimum);
      int exponent = parts.exponent;
      if (parts.mantissa == 0.0) {
        exponent = minExp; // zero, or rounds to it, below the floor
      } else if (std::fabs(parts.mantissa) == 1.0 && exponent > minExp &&
                 minimum > 0.0) {
        // Toward zero from a power of ten: 1.00e-3 down gives 9.90e-4.
        --exponent;
      }
      // Change the first digit after the point, or the leading digit when no
      // decimals are shown, so every step changes the displayed text.
      const double step =
        std::pow(10, exponent - std::min(spin->precision(), 1));
      // Set minimum to one increment below the existing minimum
      spin->setMinimum(minimum - step);
      spin->setValue(spin->minimum());
    }
  }
  connect(spin, &QDoubleSpinBox::valueChanged, this,
          &JsonWidget::optionChanged);
  return spin;
}

QWidget* JsonWidget::createBooleanWidget(const QJsonObject& obj)
{
  auto* checkBox = new QCheckBox(this);
  connect(checkBox, &QCheckBox::checkStateChanged, this,
          &JsonWidget::optionChanged);

  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    checkBox->setToolTip(obj[u"toolTip"_s].toString());
  }
  if (obj.contains(u"hasSentinel"_s) && obj[u"hasSentinel"_s].isBool()) {
    checkBox->setTristate(obj[u"hasSentinel"_s].toBool());
    // Checked and Unchecked look like normal logic, so don't signal to the user
    // that the box has 3 possible states, which is confusing
    checkBox->setCheckState(Qt::PartiallyChecked);
  }
  return checkBox;
}

void JsonWidget::fitTableWidth(QTableWidget* table) const
{
  if (!m_fitWidthToContents || table->columnCount() == 0)
    return;

  int width = table->horizontalHeader()->length() + 2 * table->frameWidth() +
              table->verticalScrollBar()->sizeHint().width();
  if (!table->verticalHeader()->isHidden())
    width += table->verticalHeader()->sizeHint().width();

  const int limit = table->fontMetrics().averageCharWidth() * 100;
  table->setMinimumWidth(std::min(width, limit));
}

QWidget* JsonWidget::createEditableTableWidget(const QJsonObject& obj)
{
  auto* tableWidget = new QTableWidget(this);
  connect(tableWidget, &QTableWidget::cellChanged, this,
          &JsonWidget::optionChanged);

  // Make table widget have a fixed size based on its contents.
  tableWidget->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
  tableWidget->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Maximum);

  tableWidget->setProperty("type", u"editable"_s);
  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    tableWidget->setToolTip(obj[u"toolTip"_s].toString());
  }

  auto populate = [this, tableWidget](const QJsonObject& outer,
                                      TableAxis axis) {
    const bool outerIsRows = axis == TableAxis::Rows;
    // The longest inner array sets the size of the other axis. Ragged input
    // is allowed: missing cells are simply left empty.
    int nEntries = static_cast<int>(outer.size());
    if (outerIsRows) {
      if (nEntries > tableWidget->rowCount())
        tableWidget->setRowCount(nEntries);
    } else if (nEntries > tableWidget->columnCount()) {
      tableWidget->setColumnCount(nEntries);
    }

    QSet<int> usedOrders;

    const QStringList keys = outer.keys();
    for (const auto& key : keys) {
      const QJsonObject current = outer[key].toObject();
      if (!(current.contains(u"defaults"_s) &&
            current[u"defaults"_s].isArray())) {
        qWarning() << tr(
          "Row/Column does not contain defaults or defaults are not an array!");
        continue;
      }
      if (!(current.contains(u"order"_s) && current[u"order"_s].isDouble())) {
        qWarning() << tr(
          "Row/Column does not contain order or order is not a number!");
        continue;
      }

      QString type = u"string"_s;
      if (current.contains(u"type"_s) && current[u"type"_s].isString())
        type = current[u"type"_s].toString();
      else
        qInfo() << tr(
          "Row/Column does not contain a type, defaulting to string!");

      const QJsonArray defaults = current[u"defaults"_s].toArray();
      const int order = current[u"order"_s].toInt(-1);
      if (order < 0 || order >= nEntries || usedOrders.contains(order)) {
        qWarning() << tr("Invalid or duplicate order for '%1'.").arg(key);
        continue;
      }
      usedOrders.insert(order);

      const int nDefaults = static_cast<int>(defaults.size());
      if (outerIsRows) {
        if (nDefaults > tableWidget->columnCount())
          tableWidget->setColumnCount(nDefaults);
      } else {
        if (nDefaults > tableWidget->rowCount())
          tableWidget->setRowCount(nDefaults);
      }

      QString label = key;
      if (current.contains(u"label"_s) && current[u"label"_s].isString())
        label = current[u"label"_s].toString();
      auto* header = new QTableWidgetItem(label);
      header->setData(Qt::UserRole, key);
      if (outerIsRows) {
        tableWidget->setVerticalHeaderItem(order, header);
      } else {
        tableWidget->setHorizontalHeaderItem(order, header);
      }
      bool editable = true;
      if (current.contains(u"editable"_s) && current[u"editable"_s].isBool())
        editable = current[u"editable"_s].toBool();

      for (int j = 0; j < nDefaults; ++j) {
        QJsonValue defaultValue = defaults[j];

        int row = outerIsRows ? order : j;
        int column = outerIsRows ? j : order;

        if (type == u"string"_s) {
          auto* item = qobject_cast<QLineEdit*>(createStringWidget(current));
          if (!item) {
            qWarning()
              << tr("Failed to create string widget for row %1 column %2")
                   .arg(row)
                   .arg(column);
            continue;
          }
          item->setText(defaultValue.toString(u""_s));
          item->setEnabled(editable);
          tableWidget->setCellWidget(row, column, item);
        } else if (type == u"boolean"_s) {
          auto* checkBox =
            qobject_cast<QCheckBox*>(createBooleanWidget(current));
          if (!checkBox) {
            qWarning()
              << tr("Failed to create boolean widget for row %1 column %2")
                   .arg(row)
                   .arg(column);
            continue;
          }
          checkBox->setChecked(defaults[j].toBool(false));
          checkBox->setEnabled(editable);
          tableWidget->setCellWidget(row, column, checkBox);
        } else if (type == u"integer"_s) {
          auto* spin = qobject_cast<QSpinBox*>(createIntegerWidget(current));
          if (!spin) {
            qWarning()
              << tr("Failed to create integer widget for row %1 column %2")
                   .arg(row)
                   .arg(column);
            continue;
          }
          spin->setValue(defaultValue.toInt(0));
          spin->setEnabled(editable);
          tableWidget->setCellWidget(row, column, spin);
        } else if (type == u"float"_s) {
          auto* spin =
            qobject_cast<QDoubleSpinBox*>(createFloatWidget(current));
          if (!spin) {
            qWarning()
              << tr("Failed to create float widget for row %1 column %2")
                   .arg(row)
                   .arg(column);
            continue;
          }
          spin->setValue(defaultValue.toDouble(0.0));
          spin->setEnabled(editable);
          tableWidget->setCellWidget(row, column, spin);
        } else if (type == u"scientific"_s) {
          auto* spin =
            qobject_cast<ScientificSpinBox*>(createScientificWidget(current));
          if (!spin) {
            qWarning()
              << tr("Failed to create scientific widget for row %1 column %2")
                   .arg(row)
                   .arg(column);
            continue;
          }
          spin->setScientificValue(defaultValue.toDouble(0.0));
          spin->setEnabled(editable);
          tableWidget->setCellWidget(row, column, spin);
        } else if (type == u"filePath"_s) {
          auto* fileBrowse = qobject_cast<QtGui::FileBrowseWidget*>(
            createFilePathWidget(current));
          if (!fileBrowse) {
            qWarning()
              << tr("Failed to create filePath widget for row %1 column %2")
                   .arg(row)
                   .arg(column);
            continue;
          }
          fileBrowse->setFileName(defaultValue.toString(u""_s));
          fileBrowse->setEnabled(editable);
          tableWidget->setCellWidget(row, column, fileBrowse);
        } else if (type == u"stringList"_s) {
          auto* combo =
            qobject_cast<QComboBox*>(createStringListWidget(current));
          if (!combo) {
            qWarning()
              << tr("Failed to create stringList widget for row %1 column %2")
                   .arg(row)
                   .arg(column);
            continue;
          }
          int index = -1;
          if (defaultValue.isDouble()) {
            index = static_cast<int>(defaultValue.toDouble() + 0.5);
          } else if (defaultValue.isString()) {
            index = combo->findData(defaultValue.toString());
            if (index < 0)
              index = combo->findText(defaultValue.toString());
          }

          if (index < 0 || index > combo->count()) {
            qWarning()
              << tr("Error setting default for table row/column '%1'. "
                    "Could not find valid combo entry index from value:")
                   .arg(key)
              << defaultValue;
            continue;
          }
          combo->setCurrentIndex(index);
          combo->setEnabled(editable);
          tableWidget->setCellWidget(row, column, combo);
        } else {
          qWarning() << tr("Error setting type for table row/column '%1'. "
                           "Unknown type '%2'.")
                          .arg(key, type);
          continue;
        }
      }
    }
    // This should be redundant, but better to be safe than sorry.
    tableWidget->resizeColumnsToContents();
    tableWidget->resizeRowsToContents();
    fitTableWidth(tableWidget);
  };

  if (obj.contains(u"columns"_s) && obj.contains(u"rows"_s)) {
    qWarning() << tr("Can not set both columns and rows!");
    return tableWidget;
  }
  if (!(obj.contains(u"columns"_s) || obj.contains(u"rows"_s))) {
    qWarning() << tr("Must supply columns or rows!");
    return tableWidget;
  }

  if (obj[u"columns"_s].isObject()) {
    auto columns = obj[u"columns"_s].toObject();
    populate(columns, TableAxis::Columns);
    tableWidget->setProperty("direction", QString("columns"));
  } else if (obj[u"rows"_s].isObject()) {
    auto rows = obj["rows"_L1].toObject();
    populate(rows, TableAxis::Rows);
    tableWidget->setProperty("direction", QString("rows"));
  } else {
    qWarning() << tr("Neither columns nor rows are objects!");
    return tableWidget;
  }

  return tableWidget;
}

QWidget* JsonWidget::createTableWidget(const QJsonObject& obj)
{
  auto* tableWidget = new QTableWidget(this);
  connect(tableWidget, &QTableWidget::cellChanged, this,
          &JsonWidget::optionChanged);

  tableWidget->setProperty("type", u"basic"_s);
  if (obj.contains(u"toolTip"_s) && obj[u"toolTip"_s].isString()) {
    tableWidget->setToolTip(obj[u"toolTip"_s].toString());
  }
  if (obj.contains(u"headers"_s) && obj[u"headers"_s].isArray()) {
    QJsonArray headers = obj[u"headers"_s].toArray();
    tableWidget->setColumnCount(headers.size());
    for (int i = 0; i < headers.size(); ++i) {
      tableWidget->setHorizontalHeaderItem(
        i, new QTableWidgetItem(headers[i].toString()));
    }
  }
  if (obj.contains(u"delimiter"_s) && obj[u"delimiter"_s].isString()) {
    tableWidget->setProperty("delimiter", obj[u"delimiter"_s].toString());
  }

  // A "selectable" table is a picker rather than an editable grid: the user
  // chooses one row and collectOptions() hands that row to the script.
  if (obj[u"selectable"_s].toBool()) {
    tableWidget->setProperty("selectable", true);
    tableWidget->setEditTriggers(QAbstractItemView::NoEditTriggers);
    tableWidget->setSelectionBehavior(QAbstractItemView::SelectRows);
    tableWidget->setSelectionMode(QAbstractItemView::SingleSelection);
    tableWidget->verticalHeader()->setVisible(false);
    connect(tableWidget, &QTableWidget::itemSelectionChanged, this,
            &JsonWidget::optionChanged);
  }

  // Data may be supplied either as columns or as rows: both are arrays of
  // arrays of cell strings, and only the nesting order differs.  Fill the
  // table from one of them, mapping the outer index to whichever axis it
  // names.  Note that setItem() takes (row, column) in that order.
  auto populate = [tableWidget](const QJsonArray& outer, TableAxis axis) {
    const bool outerIsRows = axis == TableAxis::Rows;
    // The longest inner array sets the size of the other axis. Ragged input
    // is allowed: missing cells are simply left empty.
    int innerCount = 0;
    for (const QJsonValue& inner : outer)
      innerCount = qMax(innerCount, static_cast<int>(inner.toArray().size()));

    const auto outerCount = static_cast<int>(outer.size());
    tableWidget->setRowCount(outerIsRows ? outerCount : innerCount);
    // Headers, if any, have already set the column count; only grow it.
    const int columnCount = outerIsRows ? innerCount : outerCount;
    if (columnCount > tableWidget->columnCount())
      tableWidget->setColumnCount(columnCount);

    for (int i = 0; i < outerCount; ++i) {
      const QJsonArray cells = outer[i].toArray();
      for (int j = 0; j < cells.size(); ++j)
        tableWidget->setItem(outerIsRows ? i : j, outerIsRows ? j : i,
                             new QTableWidgetItem(cells[j].toString()));
    }
    tableWidget->resizeColumnsToContents();
  };

  if (obj[u"columns"_s].isArray())
    populate(obj[u"columns"_s].toArray(), TableAxis::Columns);
  if (obj[u"rows"_s].isArray())
    populate(obj[u"rows"_s].toArray(), TableAxis::Rows);

  // Sorting has to be switched on after the data is in place, or the rows are
  // re-ordered underneath setItem() as they are inserted.
  if (obj[u"sortable"_s].toBool()) {
    tableWidget->setSortingEnabled(true);
    // Make room in the headers for the sort indicator.
    tableWidget->resizeColumnsToContents();
  }
  fitTableWidth(tableWidget);

  return tableWidget;
}

void JsonWidget::setOptionDefaults()
{
  if (!m_options.contains(u"userOptions"_s)) {
    return;
  }
  QJsonObject userOptions = m_options[u"userOptions"_s].toObject();
  // Remove those keys that aren't for options
  userOptions.take(u"tabs"_s);

  // Loop over all options
  for (auto it = userOptions.constBegin(); it != userOptions.constEnd(); ++it) {
    QString label = it.key();
    QJsonObject obj = it.value().toObject();

    if (obj.contains(u"default"_s)) {
      setOption(label, obj[u"default"_s]);
    }
  }

  // Anything the user chose last time wins over the script's default. Applied
  // second, so a saved value that has gone stale - an entry dropped from a
  // stringList, say - leaves the default in place rather than nothing.
  restoreOptionValues();
  updateConditions();
}

bool JsonWidget::optionIsSaveable(const QString& name) const
{
  if (!isSaveableWidget(m_widgets.value(name, nullptr)))
    return false;

  // A script can opt out an option that would only confuse when it came back,
  // such as a one-shot value or a deliberate per-run choice.
  const QJsonValue option = m_options[u"userOptions"_s].toObject().value(name);
  if (option.isObject()) {
    const QJsonValue save = option.toObject().value(u"save"_s);
    if (save.isBool())
      return save.toBool();
  }
  return true;
}

void JsonWidget::saveOptionValues() const
{
  if (m_settingsKey.isEmpty())
    return;

  const QJsonObject collected = collectOptions();
  QJsonObject saved;
  for (auto it = collected.constBegin(); it != collected.constEnd(); ++it) {
    if (optionIsSaveable(it.key()))
      saved.insert(it.key(), it.value());
  }

  QSettings settings;
  settings.setValue(
    settingsGroup + '/' + m_settingsKey,
    QString::fromUtf8(QJsonDocument(saved).toJson(QJsonDocument::Compact)));
}

void JsonWidget::restoreOptionValues()
{
  if (m_settingsKey.isEmpty())
    return;

  QSettings settings;
  const QString stored =
    settings.value(settingsGroup + '/' + m_settingsKey).toString();
  if (stored.isEmpty())
    return;

  const QJsonObject saved = QJsonDocument::fromJson(stored.toUtf8()).object();
  for (auto it = saved.constBegin(); it != saved.constEnd(); ++it) {
    // The option may be gone, may have become a password, or may have been
    // opted out since it was written; in every case the saved value is not
    // ours to apply any more.
    if (optionIsSaveable(it.key()))
      setOption(it.key(), it.value());
  }
}

void JsonWidget::setOption(const QString& name, const QJsonValue& defaultValue)
{
  QString type = lookupOptionType(name);

  if (type == u"stringList"_s) {
    setStringListOption(name, defaultValue);
    return;
  } else if (type == u"string"_s) {
    setStringOption(name, defaultValue);
    return;
  } else if (type == u"filePath"_s) {
    setFilePathOption(name, defaultValue);
    return;
  } else if (type == u"integer"_s) {
    setIntegerOption(name, defaultValue);
    return;
  } else if (type == u"float"_s) {
    setFloatOption(name, defaultValue);
    return;
  } else if (type == u"scientific"_s) {
    setFloatOption(name, defaultValue);
    return;
  } else if (type == u"boolean"_s) {
    setBooleanOption(name, defaultValue);
    return;
  } else if (type == u"text"_s) {
    setTextOption(name, defaultValue);
    return;
  } else if (type == u"table"_s) {
    setTableOption(name, defaultValue);
    return;
  }

  qWarning()
    << tr("Unrecognized option type '%1' for option '%2'.").arg(type, name);
}

void JsonWidget::setStringListOption(const QString& name,
                                     const QJsonValue& value)
{
  auto* combo = qobject_cast<QComboBox*>(m_widgets.value(name, nullptr));
  if (!combo) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }

  if (!value.isDouble() && !value.isString()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad default value:")
                    .arg(name)
               << value;
    return;
  }

  int index = -1;
  if (value.isDouble()) {
    index = static_cast<int>(value.toDouble() + 0.5);
  } else if (value.isString()) {
    // Settings and defaults hold the script's own spelling, so match on the
    // item data and fall back to the displayed text for a combo built
    // without any.
    index = combo->findData(value.toString());
    if (index < 0)
      index = combo->findText(value.toString());
  }

  if (index < 0 || index > combo->count()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Could not find valid combo entry index from value:")
                    .arg(name)
               << value;
    return;
  }

  combo->setCurrentIndex(index);
}

void JsonWidget::setStringOption(const QString& name, const QJsonValue& value)
{
  auto* lineEdit = qobject_cast<QLineEdit*>(m_widgets.value(name, nullptr));
  if (!lineEdit) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }

  if (!value.isString()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad default value:")
                    .arg(name)
               << value;
    return;
  }

  lineEdit->setText(value.toString());
}

void JsonWidget::setTextOption(const QString& name, const QJsonValue& value)
{
  auto* text = qobject_cast<QLabel*>(m_widgets.value(name, nullptr));
  if (text == nullptr) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }

  if (!value.isString()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad default value:")
                    .arg(name)
               << value;
    return;
  }

  text->setText(value.toString());
}

void JsonWidget::setTableOption(const QString& name, const QJsonValue& value)
{
  auto* table = qobject_cast<QTableWidget*>(m_widgets.value(name, nullptr));
  if (table == nullptr) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }

  if (!value.isString()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad default value:")
                    .arg(name)
               << value;
    return;
  }

  // Parse the table up front: the rows are needed twice, to size it and to
  // fill it, and splitting each line again for the second pass allocates a
  // fresh QString per cell.
  const QString delimiter = tableDelimiter(table);
  const QStringList lines = value.toString().split(u"\n"_s);
  QList<QStringList> rows;
  rows.reserve(lines.size());
  // Without headers the column count is still zero, and setItem() would drop
  // every cell, so widen the table to the longest line first.
  int columnCount = table->columnCount();
  for (const QString& line : lines) {
    rows.append(line.split(delimiter));
    columnCount = qMax(columnCount, static_cast<int>(rows.last().size()));
  }

  // A sortable table re-sorts on every setItem() into the column the sort
  // indicator is on, moving rows out from under the insertion and scattering
  // each row's cells across the others. Fill it with sorting off, then put the
  // setting back and let the view sort the finished rows as a whole.
  const bool sortingEnabled = table->isSortingEnabled();
  table->setSortingEnabled(false);

  table->clearContents();
  table->setRowCount(static_cast<int>(rows.size()));
  table->setColumnCount(columnCount);
  for (int i = 0; i < rows.size(); ++i) {
    const QStringList& entry = rows.at(i);
    for (int j = 0; j < entry.size(); ++j) {
      table->setItem(i, j, new QTableWidgetItem(entry.at(j)));
    }
  }
  table->setSortingEnabled(sortingEnabled);
  // createTableWidget() only sizes the columns when the JSON carried the data;
  // a table filled from its default gets its turn here. After sorting is back
  // on, so that the headers have room for the sort indicator.
  table->resizeColumnsToContents();
  fitTableWidth(table);
}

void JsonWidget::setFilePathOption(const QString& name, const QJsonValue& value)
{
  auto* fileBrowse =
    qobject_cast<QtGui::FileBrowseWidget*>(m_widgets.value(name, nullptr));
  if (!fileBrowse) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }

  if (!value.isString()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad default value:")
                    .arg(name)
               << value;
    return;
  }

  fileBrowse->setFileName(value.toString());
}

void JsonWidget::setIntegerOption(const QString& name, const QJsonValue& value)
{
  auto* spin = qobject_cast<QSpinBox*>(m_widgets.value(name, nullptr));
  if (!spin) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }

  if (!value.isDouble()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad default value:")
                    .arg(name)
               << value;
    return;
  }

  int intVal = static_cast<int>(value.toDouble());
  spin->setValue(intVal);
}

void JsonWidget::setFloatOption(const QString& name, const QJsonValue& value)
{
  auto* spin = qobject_cast<QDoubleSpinBox*>(m_widgets.value(name, nullptr));
  if (!spin) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }

  if (!value.isDouble()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad default value:")
                    .arg(name)
               << value;
    return;
  }

  if (auto* scientific = qobject_cast<ScientificSpinBox*>(spin))
    scientific->setScientificValue(value.toDouble());
  else
    spin->setValue(value.toDouble());
}

void JsonWidget::setBooleanOption(const QString& name, const QJsonValue& value)
{
  auto* checkBox = qobject_cast<QCheckBox*>(m_widgets.value(name, nullptr));
  if (!checkBox) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }

  if (!value.isBool()) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad default value:")
                    .arg(name)
               << value;
    return;
  }

  checkBox->setChecked(value.toBool());
}

namespace {

/**
 * The value a combo box stands for, as the script that declared it spelled
 * it.
 *
 * Item data holds the script's own string, so that a translated display text
 * never reaches the script. A combo built elsewhere, without that data, still
 * answers with what it shows.
 */
QString comboValue(const QComboBox* combo)
{
  const QVariant data = combo->currentData();
  return data.isValid() && data.canConvert<QString>() ? data.toString()
                                                      : combo->currentText();
}

} // namespace

bool JsonWidget::optionString(const QString& option, QString& value) const
{
  QWidget* widget = m_widgets.value(option, nullptr);
  bool retval = false;
  value.clear();

  if (auto* edit = qobject_cast<QLineEdit*>(widget)) {
    retval = true;
    value = edit->text();
  } else if (auto* combo = qobject_cast<QComboBox*>(widget)) {
    retval = true;
    value = comboValue(combo);
  } else if (auto* spinbox = qobject_cast<QSpinBox*>(widget)) {
    retval = true;
    value = QString::number(spinbox->value());
  } else if (auto* dspinbox = qobject_cast<QDoubleSpinBox*>(widget)) {
    retval = true;
    // Scientific boxes give the displayed digits, e.g. "1.00e-6".
    if (auto* scientific = qobject_cast<ScientificSpinBox*>(dspinbox))
      value = scientific->valueString();
    else
      value = QString::number(dspinbox->value());
  } else if (auto* fileBrowse =
               qobject_cast<QtGui::FileBrowseWidget*>(widget)) {
    retval = true;
    value = fileBrowse->fileName();
  }

  return retval;
}

QJsonValue JsonWidget::optionValue(const QString& key) const
{
  QWidget* widget = m_widgets.value(key, nullptr);
  if (auto* combo = qobject_cast<QComboBox*>(widget))
    return comboValue(combo);
  if (auto* lineEdit = qobject_cast<QLineEdit*>(widget))
    return lineEdit->text();
  if (auto* spinBox = qobject_cast<QSpinBox*>(widget)) {
    // Handle widgets with sentinels
    if (spinBox->specialValueText() != u""_s &&
        spinBox->value() == spinBox->minimum()) {
      return QJsonValue();
    } else {
      return spinBox->value();
    }
  }
  if (auto* doubleSpinBox = qobject_cast<QDoubleSpinBox*>(widget)) {
    // Handle widgets with sentinels
    if (doubleSpinBox->specialValueText() != u""_s &&
        doubleSpinBox->value() == doubleSpinBox->minimum()) {
      return QJsonValue();
    } else {
      return doubleSpinBox->value();
    }
  }
  if (auto* checkBox = qobject_cast<QCheckBox*>(widget)) {
    if (checkBox->isTristate()) {
      if (checkBox->checkState() == Qt::PartiallyChecked) {
        return QJsonValue();
      } else {
        return checkBox->checkState() == Qt::Checked;
      }
    } else {
      return checkBox->isChecked();
    }
  }
  if (auto* fileBrowse = qobject_cast<QtGui::FileBrowseWidget*>(widget))
    return fileBrowse->fileName();
  if (auto* table = qobject_cast<QTableWidget*>(widget)) {
    const QString tableType = table->property("type").toString();
    if (tableType == u"basic"_s)
      return tableToString(table);
    if (tableType == u"editable"_s)
      return tableToObject(table);
  }
  return QJsonValue(QJsonValue::Undefined);
}

QJsonObject JsonWidget::collectOptions() const
{
  QJsonObject ret;

  for (auto it = m_widgets.constBegin(); it != m_widgets.constEnd(); ++it) {
    const QString& label = it.key();
    QWidget* widget = it.value();
    QJsonValue value = optionValue(label);

    if (value.isUndefined()) {
      if (auto* table = qobject_cast<QTableWidget*>(widget)) {
        qWarning() << tr("Unhandled table type %1 in collectOptions!")
                        .arg(table->property("type").toString());
      } else {
        qWarning() << tr("Unhandled widget in collectOptions for option '%1'.")
                        .arg(label);
      }
      continue;
    }
    if (label == u"Title"_s && value.toString().isEmpty() &&
        qobject_cast<QLineEdit*>(widget))
      value = generateJobTitle();
    ret.insert(label, value);
  }

  return ret;
}

void JsonWidget::applyOptions(const QJsonObject& opts)
{
  foreach (const QString& label, opts.keys()) {
    setOption(label, opts[label]);

    qDebug() << "Setting option" << label << "to" << opts[label];
  }
  updateConditions();
}

QString JsonWidget::parseCondition(Condition& condition)
{
  static const QList<std::pair<QString, Condition::Op>> ops = {
    { u"equals"_s, Condition::Op::Equals },
    { u"notEquals"_s, Condition::Op::NotEquals },
    { u"in"_s, Condition::Op::In },
    { u"notIn"_s, Condition::Op::NotIn },
    { u"greaterThan"_s, Condition::Op::GreaterThan },
    { u"lessThan"_s, Condition::Op::LessThan }
  };

  if (!condition.raw.isObject())
    return u"not an object"_s;
  const QJsonObject obj = condition.raw.toObject();
  if (obj.contains(u"allOf"_s) || obj.contains(u"anyOf"_s))
    return u"\"allOf\" and \"anyOf\" are reserved"_s;
  if (!obj.value(u"key"_s).isString())
    return u"\"key\" missing or not a string"_s;
  condition.key = obj.value(u"key"_s).toString();

  int found = 0;
  for (const auto& [name, op] : ops) {
    if (obj.contains(name)) {
      ++found;
      condition.op = op;
      condition.operand = obj.value(name);
    }
  }
  if (found != 1)
    return u"expected exactly one operator, found %1"_s.arg(found);

  const Condition::Op op = condition.op;
  if ((op == Condition::Op::In || op == Condition::Op::NotIn) &&
      !condition.operand.isArray())
    return u"\"in\"/\"notIn\" needs an array"_s;
  if ((op == Condition::Op::GreaterThan || op == Condition::Op::LessThan) &&
      !condition.operand.isDouble())
    return u"\"greaterThan\"/\"lessThan\" needs a number"_s;
  return {};
}

void JsonWidget::validateConditions()
{
  for (auto* conditions : { &m_visibleWhen, &m_enabledWhen }) {
    const QString kind =
      conditions == &m_visibleWhen ? u"visibleWhen"_s : u"enabledWhen"_s;
    for (auto it = conditions->begin(); it != conditions->end(); ++it) {
      Condition& condition = it.value();
      QString error = parseCondition(condition);
      if (error.isEmpty() && !m_widgets.contains(condition.key))
        error = u"unknown key '%1'"_s.arg(condition.key);
      condition.valid = error.isEmpty();
      if (!condition.valid) {
        qWarning().noquote()
          << u"Option '%1': %2 condition ignored (always false): %3"_s.arg(
               it.key(), kind, error);
      }
    }
  }
}

namespace {
/// Equality across JSON types: numbers by value, anything else only against
/// its own type.
bool jsonValuesEqual(const QJsonValue& a, const QJsonValue& b)
{
  if (a.isDouble() && b.isDouble())
    return a.toDouble() == b.toDouble();
  if (a.isString() && b.isString())
    return a.toString() == b.toString();
  if (a.isBool() && b.isBool())
    return a.toBool() == b.toBool();
  return false;
}
} // namespace

bool JsonWidget::evaluateCondition(const Condition& condition) const
{
  if (!condition.valid)
    return false;

  const QJsonValue value = optionValue(condition.key);
  if (value.isUndefined())
    return false;

  switch (condition.op) {
    case Condition::Op::Equals:
      return jsonValuesEqual(value, condition.operand);
    case Condition::Op::NotEquals:
      return !jsonValuesEqual(value, condition.operand);
    case Condition::Op::In:
    case Condition::Op::NotIn: {
      const QJsonArray array = condition.operand.toArray();
      const bool found =
        std::any_of(array.begin(), array.end(), [&value](const auto& item) {
          return jsonValuesEqual(value, item);
        });
      return condition.op == Condition::Op::In ? found : !found;
    }
    case Condition::Op::GreaterThan:
    case Condition::Op::LessThan: {
      if (!value.isDouble())
        return false;
      const double v = value.toDouble();
      const double operand = condition.operand.toDouble();
      return condition.op == Condition::Op::GreaterThan ? v > operand
                                                        : v < operand;
    }
  }
  return false;
}

void JsonWidget::updateConditions()
{
  // A row's form is its field's parent layout (one form per tab).
  auto formOf =
    [this](const QString& key) -> std::pair<QWidget*, QFormLayout*> {
    QWidget* widget = m_widgets.value(key, nullptr);
    if (widget == nullptr || widget->parentWidget() == nullptr)
      return { nullptr, nullptr };
    return { widget,
             qobject_cast<QFormLayout*>(widget->parentWidget()->layout()) };
  };

  for (auto it = m_visibleWhen.constBegin(); it != m_visibleWhen.constEnd();
       ++it) {
    const auto [widget, form] = formOf(it.key());
    if (form != nullptr)
      form->setRowVisible(widget, evaluateCondition(it.value()));
  }
  for (auto it = m_enabledWhen.constBegin(); it != m_enabledWhen.constEnd();
       ++it) {
    const auto [widget, form] = formOf(it.key());
    if (form == nullptr)
      continue;
    const bool enabled = evaluateCondition(it.value());
    widget->setEnabled(enabled);
    if (QWidget* label = form->labelForField(widget))
      label->setEnabled(enabled);
  }
}

void JsonWidget::optionChanged()
{
  updateConditions();
  updatePreviewText();
}

QString JsonWidget::generateJobTitle() const
{
  QString calculation;
  bool haveCalculation(optionString(u"Calculation Type"_s, calculation));

  QString theory;
  bool haveTheory(optionString(u"Theory"_s, theory));

  QString basis;
  bool haveBasis(optionString(u"Basis"_s, basis));

  // Merge theory/basis into theory
  if (haveBasis) {
    if (haveTheory)
      theory += "/";
    theory += basis;
    static const QRegularExpression whitespace("\\s+");
    theory.replace(whitespace, "");
    haveTheory = true;
  }

  if (m_batchMode) {
    QString result;
    result = haveCalculation ? calculation : QString();
    result += haveTheory ? (result.size() != 0 ? " | " : QString()) + theory
                         : QString();
    return result;
  }

  QString formula(m_molecule ? QString::fromStdString(m_molecule->formula())
                             : tr("[no molecule]"));

  return QString("%1%2%3").arg(
    formula, haveCalculation ? " | " + calculation : QString(),
    haveTheory ? " | " + theory : QString());
}

void JsonWidget::updatePseudopotentials()
{
  if (m_molecule == nullptr || !m_options.contains(u"userOptions"_s))
    return;
  if (!m_options[u"userOptions"_s].toObject().contains(u"Pseudopotentials"_s))
    return;

  const QString name = u"Pseudopotentials"_s;
  auto* table = qobject_cast<QTableWidget*>(m_widgets.value(name, nullptr));
  if (table == nullptr) {
    qWarning() << tr("Error setting default for option '%1'. "
                     "Bad widget type.")
                    .arg(name);
    return;
  }
  // Let the table get as large as it can horizontally to hopefully see the full
  // file path.
  table->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
  // Leave room for a file name beside the browse button. This stays modest, as
  // the input generators show a preview next to the form.
  table->setMinimumWidth(table->fontMetrics().averageCharWidth() * 45);
  // Make sure the single column stretches to fill the table.
  table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
  // One column for files
  if (table->columnCount() != 1) {
    table->setColumnCount(1);
    auto* header = new QTableWidgetItem(tr("Pseudopotential File"));
    header->setData(Qt::UserRole, u"files"_s);
    table->setHorizontalHeaderItem(0, header);
  }

  // One row for each atom label, or for each element without one.
  QStringList labels;
  for (Index i = 0; i < m_molecule->atomCount(); ++i) {
    QString label = QString::fromStdString(m_molecule->atomLabel(i));
    if (label.isEmpty())
      label = Core::Elements::symbol(m_molecule->atomicNumber(i));
    if (!labels.contains(label))
      labels << label;
  }

  QStringList oldLabels;
  QMap<QString, QString> fileNames;
  for (int row = 0; row < table->rowCount(); ++row) {
    const QTableWidgetItem* header = table->verticalHeaderItem(row);
    const QString label = header ? header->text() : QString();
    oldLabels << label;
    if (const auto* fileBrowse =
          qobject_cast<QtGui::FileBrowseWidget*>(table->cellWidget(row, 0)))
      fileNames.insert(label, fileBrowse->fileName());
  }
  if (labels == oldLabels)
    return;

  // Rebuild the rows in the new order, keeping the files already chosen.
  const QJsonObject fileSpec{ { u"pathType"_s, u"file"_s } };
  table->setRowCount(0);
  table->setRowCount(static_cast<int>(labels.size()));
  for (int row = 0; row < table->rowCount(); ++row) {
    const QString& label = labels.at(row);
    auto* header = new QTableWidgetItem(label);
    header->setData(Qt::UserRole, label);
    table->setVerticalHeaderItem(row, header);
    auto* fileBrowse =
      qobject_cast<QtGui::FileBrowseWidget*>(createFilePathWidget(fileSpec));
    if (!fileBrowse) {
      qWarning() << tr("Failed to create filePath widget for row %1 column %2")
                      .arg(row)
                      .arg(0);
      continue;
    }
    table->setCellWidget(row, 0, fileBrowse);
    fileBrowse->setFileName(fileNames.value(label));
  }
  table->resizeColumnsToContents();
  table->resizeRowsToContents();
}
} // namespace Avogadro::QtGui
