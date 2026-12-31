/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#ifdef AVOGADRO_USE_SUBPROCESS
#include <avogadro/qtgui/interfacescript.h>
#include <avogadro/qtgui/interfacewidget.h>
#endif
#include <avogadro/qtgui/filebrowsewidget.h>
#include <avogadro/qtgui/jsonwidget.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/scientificspinbox.h>

#include <QtCore/QCoreApplication>
#include <QtCore/QEvent>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QLocale>
#include <QtCore/QPointer>
#include <QtCore/QSettings>
#include <QtCore/QtMessageHandler>
#include <QtWidgets/QApplication>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QDoubleSpinBox>
#include <QtWidgets/QFormLayout>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QScrollArea>
#include <QtWidgets/QScrollBar>
#include <QtWidgets/QSpinBox>
#include <QtWidgets/QTabWidget>
#include <QtWidgets/QTableWidget>

#ifdef AVOGADRO_USE_SUBPROCESS
using Avogadro::QtGui::InterfaceWidget;
#endif
using Avogadro::QtGui::FileBrowseWidget;
using Avogadro::QtGui::JsonWidget;
using Avogadro::QtGui::Molecule;

namespace {

/// The full options object an InterfaceScript hands to the widget.
QJsonObject wrapOptions(const QJsonObject& userOptions)
{
  QJsonObject options;
  options.insert(QStringLiteral("userOptions"), userOptions);
  return options;
}

/// Thin subclass so the test can push option JSON in and reach the widgets.
class TestableJsonWidget : public JsonWidget
{
public:
  explicit TestableJsonWidget(QWidget* parent = nullptr) : JsonWidget(parent) {}

  /// Replace the options wholesale, without the "userOptions" wrapper.
  void setRawOptions(const QJsonObject& options)
  {
    m_options = options;
    updateOptions();
  }

  void setOptions(const QJsonObject& userOptions)
  {
    setRawOptions(wrapOptions(userOptions));
  }

  void setFitWidthToContents(bool fit) { m_fitWidthToContents = fit; }

  QWidget* widgetFor(const QString& name) const
  {
    return m_widgets.value(name, nullptr);
  }

  /// The form that holds @a name's widget, or nullptr.
  QFormLayout* formFor(const QString& name) const
  {
    QWidget* widget = m_widgets.value(name, nullptr);
    if (widget == nullptr || widget->parentWidget() == nullptr)
      return nullptr;
    return qobject_cast<QFormLayout*>(widget->parentWidget()->layout());
  }

  QTableWidget* table(const QString& name) const
  {
    return qobject_cast<QTableWidget*>(m_widgets.value(name, nullptr));
  }
};

/// A trivial single-line option, for tests that only care about the form.
QJsonObject stringOption()
{
  QJsonObject option;
  option.insert(QStringLiteral("type"), QStringLiteral("string"));
  return option;
}

QJsonArray toArray(const QStringList& values)
{
  QJsonArray array;
  for (const QString& value : values)
    array.append(value);
  return array;
}

/// One option named "Job" holding the given table definition.
QJsonObject jobTable(QJsonObject table)
{
  table.insert(QStringLiteral("type"), QStringLiteral("table"));
  QJsonObject userOptions;
  userOptions.insert(QStringLiteral("Job"), table);
  return userOptions;
}

/// Build the form for a lone "table" option named "Job" and hand back its view.
QTableWidget* buildTable(TestableJsonWidget& widget, const QJsonObject& table)
{
  widget.setOptions(jobTable(table));
  return widget.table(QStringLiteral("Job"));
}

/// The value the "Job" table hands back to the script.
std::string collectedJob(const TestableJsonWidget& widget)
{
  return widget.collectOptions()
    .value(QStringLiteral("Job"))
    .toString()
    .toStdString();
}

/// Settings written by these tests all live under here, and only here.
const QString settingsKey = QStringLiteral("AvogadroTest_JsonWidget/case");
const QString settingsRoot =
  QStringLiteral("commandOptions/AvogadroTest_JsonWidget");

/// An option set with one string, one integer and one combo.
QJsonObject mixedOptions()
{
  QJsonObject mode;
  mode.insert(QStringLiteral("type"), QStringLiteral("stringList"));
  mode.insert(QStringLiteral("values"), toArray({ "fast", "slow" }));
  mode.insert(QStringLiteral("default"), 0);

  QJsonObject count;
  count.insert(QStringLiteral("type"), QStringLiteral("integer"));
  count.insert(QStringLiteral("default"), 5);

  QJsonObject server = stringOption();
  server.insert(QStringLiteral("default"), QStringLiteral("factory.example"));

  QJsonObject options;
  options.insert(QStringLiteral("Server"), server);
  options.insert(QStringLiteral("Count"), count);
  options.insert(QStringLiteral("Mode"), mode);
  return options;
}

/// The empty table that a generator declares for its pseudopotentials.
QJsonObject pseudopotentialOptions()
{
  QJsonObject table;
  table.insert(QStringLiteral("type"), QStringLiteral("editableTable"));
  table.insert(QStringLiteral("rows"), QJsonObject());
  QJsonObject options;
  options.insert(QStringLiteral("Pseudopotentials"), table);
  return options;
}

/// The rows of the pseudopotentials table, as "label=file".
QStringList pseudopotentials(const TestableJsonWidget& widget)
{
  QStringList rows;
  const QTableWidget* view = widget.table(QStringLiteral("Pseudopotentials"));
  for (int i = 0; view != nullptr && i < view->rowCount(); ++i) {
    const auto* file = qobject_cast<FileBrowseWidget*>(view->cellWidget(i, 0));
    const QTableWidgetItem* label = view->verticalHeaderItem(i);
    rows << (label ? label->text() : QStringLiteral("?")) + '=' +
              (file ? file->fileName() : QStringLiteral("?"));
  }
  return rows;
}

void setPseudopotential(const TestableJsonWidget& widget, int row,
                        const QString& fileName)
{
  const QTableWidget* view = widget.table(QStringLiteral("Pseudopotentials"));
  ASSERT_NE(view, nullptr);
  auto* file = qobject_cast<FileBrowseWidget*>(view->cellWidget(row, 0));
  ASSERT_NE(file, nullptr);
  file->setFileName(fileName);
}

const QStringList headers = { "Job", "Name", "Calculation" };
const QStringList row0 = { "1963207", "H2N", "Molecular Energy" };
const QStringList row1 = { "1963205", "CH3F", "NMR" };

} // namespace

/**
 * Every case needs a QApplication before it can build a widget, and skips
 * rather than fails if another test in this binary got in first with a plain
 * QCoreApplication.
 */
class JsonWidgetTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    // QSettings needs an organization to file anything under; match the
    // application so a stray key is at least in the expected place.
    if (QCoreApplication::organizationName().isEmpty())
      QCoreApplication::setOrganizationName(QStringLiteral("OpenChemistry"));
    forgetSavedOptions();
  }

  void TearDown() override
  {
    forgetSavedOptions();
    // buildOptionGui() unparents the previous form and hands it to
    // deleteLater(). No event loop runs in a test, so without this those
    // widgets sit in the posted-event queue for the life of the process:
    // still reachable, so LSan stays quiet, but never actually freed.
    if (QCoreApplication::instance() != nullptr)
      QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  }

  static void forgetSavedOptions()
  {
    QSettings settings;
    settings.remove(settingsRoot);
  }

  /// A widget that remembers its options, built from `options`.
  static void build(TestableJsonWidget& widget, const QJsonObject& options,
                    const QString& key = settingsKey)
  {
    widget.setSettingsKey(key);
    widget.setOptions(options);
  }
};

// Rows are arrays of cells; setItem() takes (row, column) in that order, so a
// table given by rows must come back with row 0 holding row0.
TEST_F(JsonWidgetTest, RowsPopulateInOrder)
{
  QJsonObject table;
  table.insert(QStringLiteral("headers"), toArray(headers));
  QJsonArray rows;
  rows.append(toArray(row0));
  rows.append(toArray(row1));
  table.insert(QStringLiteral("rows"), rows);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  EXPECT_EQ(view->rowCount(), 2);
  EXPECT_EQ(view->columnCount(), 3);

  ASSERT_NE(view->item(0, 0), nullptr);
  EXPECT_EQ(view->item(0, 0)->text().toStdString(), "1963207");
  ASSERT_NE(view->item(0, 2), nullptr);
  EXPECT_EQ(view->item(0, 2)->text().toStdString(), "Molecular Energy");
  ASSERT_NE(view->item(1, 1), nullptr);
  EXPECT_EQ(view->item(1, 1)->text().toStdString(), "CH3F");
}

// The same data supplied column-wise has to produce the identical grid.
TEST_F(JsonWidgetTest, ColumnsPopulateInOrder)
{
  QJsonObject table;
  table.insert(QStringLiteral("headers"), toArray(headers));
  QJsonArray columns;
  for (int i = 0; i < headers.size(); ++i)
    columns.append(toArray({ row0[i], row1[i] }));
  table.insert(QStringLiteral("columns"), columns);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  EXPECT_EQ(view->rowCount(), 2);
  EXPECT_EQ(view->columnCount(), 3);

  ASSERT_NE(view->item(0, 0), nullptr);
  EXPECT_EQ(view->item(0, 0)->text().toStdString(), "1963207");
  ASSERT_NE(view->item(1, 2), nullptr);
  EXPECT_EQ(view->item(1, 2)->text().toStdString(), "NMR");
}

// A short row leaves the trailing cells empty rather than shifting them, and
// the header still fixes the column count.
TEST_F(JsonWidgetTest, RaggedRowsLeaveMissingCellsEmpty)
{
  QJsonObject table;
  table.insert(QStringLiteral("headers"), toArray(headers));
  QJsonArray rows;
  rows.append(toArray(row0));
  rows.append(toArray({ "1963205" }));
  table.insert(QStringLiteral("rows"), rows);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  EXPECT_EQ(view->columnCount(), 3);
  ASSERT_NE(view->item(1, 0), nullptr);
  EXPECT_EQ(view->item(1, 0)->text().toStdString(), "1963205");
  EXPECT_EQ(view->item(1, 1), nullptr);
}

// A "selectable" table is a picker: the script gets the chosen row, and an
// empty string while nothing is chosen.
TEST_F(JsonWidgetTest, SelectableTableCollectsSelectedRow)
{
  QJsonObject table;
  table.insert(QStringLiteral("selectable"), true);
  table.insert(QStringLiteral("headers"), toArray(headers));
  QJsonArray rows;
  rows.append(toArray(row0));
  rows.append(toArray(row1));
  table.insert(QStringLiteral("rows"), rows);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);

  ASSERT_TRUE(widget.collectOptions().contains(QStringLiteral("Job")));
  EXPECT_EQ(collectedJob(widget), "")
    << "an unselected picker must not claim a row";

  view->selectRow(1);
  EXPECT_EQ(collectedJob(widget), "1963205\tCH3F\tNMR");
}

// A selectable table honors a custom delimiter, so a script can pick one that
// cannot occur in its own data.
TEST_F(JsonWidgetTest, SelectableTableHonorsDelimiter)
{
  QJsonObject table;
  table.insert(QStringLiteral("selectable"), true);
  table.insert(QStringLiteral("delimiter"), QStringLiteral("|"));
  table.insert(QStringLiteral("headers"), toArray(headers));
  QJsonArray rows;
  rows.append(toArray(row0));
  table.insert(QStringLiteral("rows"), rows);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  view->selectRow(0);

  EXPECT_EQ(collectedJob(widget), "1963207|H2N|Molecular Energy");
}

// An ordinary (non-selectable) table is an editable grid: its "default" string
// is parsed by setTableOption() and collectOptions() must give it back
// unchanged, with no headers to establish the column count.
TEST_F(JsonWidgetTest, EditableTableRoundTripsItsDefault)
{
  const QString contents = QStringLiteral("1.0\t2.0\t3.0\n4.0\t5.0\t6.0");

  QJsonObject table;
  table.insert(QStringLiteral("default"), contents);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  EXPECT_EQ(view->rowCount(), 2);
  EXPECT_EQ(view->columnCount(), 3);

  EXPECT_EQ(collectedJob(widget), contents.toStdString());
}

// Sorting is applied after the rows are inserted, so the data must survive it,
// and a selection made afterwards must report the row the user actually sees.
TEST_F(JsonWidgetTest, SortableTableCollectsTheVisibleRow)
{
  QJsonObject table;
  table.insert(QStringLiteral("selectable"), true);
  table.insert(QStringLiteral("sortable"), true);
  table.insert(QStringLiteral("headers"), toArray(headers));
  QJsonArray rows;
  rows.append(toArray(row0)); // 1963207
  rows.append(toArray(row1)); // 1963205
  table.insert(QStringLiteral("rows"), rows);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  EXPECT_TRUE(view->isSortingEnabled());
  EXPECT_EQ(view->rowCount(), 2);

  view->sortItems(0, Qt::AscendingOrder);
  view->selectRow(0);
  EXPECT_EQ(collectedJob(widget), "1963205\tCH3F\tNMR");
}

// Rebuilding the form has to take the old widgets with it. Deleting the layout
// leaves them behind as children, where they keep painting over the new form.
TEST_F(JsonWidgetTest, RebuildDiscardsTheOldForm)
{
  TestableJsonWidget widget;

  QJsonObject first;
  first.insert(QStringLiteral("Alpha"), stringOption());
  first.insert(QStringLiteral("Beta"), stringOption());
  widget.setOptions(first);

  QPointer<QWidget> alpha = widget.widgetFor(QStringLiteral("Alpha"));
  QPointer<QWidget> beta = widget.widgetFor(QStringLiteral("Beta"));
  ASSERT_FALSE(alpha.isNull());
  ASSERT_FALSE(beta.isNull());

  QJsonObject second;
  second.insert(QStringLiteral("Gamma"), stringOption());
  widget.setOptions(second);

  // Off the form immediately: an orphan that is merely scheduled for deletion
  // would still be drawn until the event loop next runs.
  const QList<QWidget*> children =
    widget.findChildren<QWidget*>(QString(), Qt::FindDirectChildrenOnly);
  EXPECT_FALSE(children.contains(alpha.data()));
  EXPECT_FALSE(children.contains(beta.data()));
  EXPECT_NE(widget.widgetFor(QStringLiteral("Gamma")), nullptr);
  EXPECT_EQ(children.size(), 2) << "one field plus the label QFormLayout makes";

  // ...and genuinely freed, not just orphaned.
  QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
  EXPECT_TRUE(alpha.isNull());
  EXPECT_TRUE(beta.isNull());
}

// An option set with nothing in it must report itself empty, so that Command
// runs the script straight away instead of showing a blank dialog.
TEST_F(JsonWidgetTest, RebuildWithoutOptionsReportsEmpty)
{
  TestableJsonWidget widget;

  QJsonObject first;
  first.insert(QStringLiteral("Alpha"), stringOption());
  widget.setOptions(first);
  EXPECT_FALSE(widget.isEmpty());

  widget.setRawOptions(QJsonObject());
  EXPECT_TRUE(widget.isEmpty());
}

#ifdef AVOGADRO_USE_SUBPROCESS
// Command::menuActivated() refreshes a cached dialog for a "dynamic" feature by
// pushing a freshly generated option set through the same InterfaceWidget. The
// new set has to replace the old one outright rather than accumulate on it.
TEST_F(JsonWidgetTest, InterfaceWidgetReloadsOptionsInPlace)
{
  InterfaceWidget widget{ QString() };

  QJsonObject alpha;
  alpha.insert(QStringLiteral("Alpha"), stringOption());
  widget.interfaceScript().setOptionsJson(wrapOptions(alpha));
  widget.reloadOptions();

  EXPECT_FALSE(widget.isEmpty());
  EXPECT_TRUE(widget.collectOptions().contains(QStringLiteral("Alpha")));

  QJsonObject gamma;
  gamma.insert(QStringLiteral("Gamma"), stringOption());
  widget.interfaceScript().setOptionsJson(wrapOptions(gamma));
  widget.reloadOptions();

  const QJsonObject collected = widget.collectOptions();
  EXPECT_TRUE(collected.contains(QStringLiteral("Gamma")));
  EXPECT_FALSE(collected.contains(QStringLiteral("Alpha")))
    << "the previous option set must not survive the refresh";
  EXPECT_EQ(collected.size(), 1);
}

#endif

// A table that is both "sortable" and filled from a "default" has its cells
// inserted while sorting is live, and QTableWidget re-sorts on every setItem(),
// moving rows out from under the insertion. The default must survive intact.
TEST_F(JsonWidgetTest, SortableTableKeepsItsDefaultIntact)
{
  const QString contents = QStringLiteral("3\tgamma\n1\talpha\n2\tbeta");

  QJsonObject table;
  table.insert(QStringLiteral("sortable"), true);
  table.insert(QStringLiteral("default"), contents);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  EXPECT_EQ(view->rowCount(), 3);
  EXPECT_EQ(view->columnCount(), 2);

  EXPECT_EQ(collectedJob(widget), contents.toStdString());
}

// Once the user clicks a header the sort indicator sits on a live column, and
// a later applyOptions() (forcefielddialog, or InputGeneratorWidget reverting
// to its cached options) refills the table. Sorting has to be suspended for
// that, or QTableWidget shuffles rows between setItem() calls and each row
// ends up holding cells that belong to its neighbors.
TEST_F(JsonWidgetTest, SortedTableSurvivesANewDefault)
{
  QJsonObject table;
  table.insert(QStringLiteral("sortable"), true);
  table.insert(QStringLiteral("headers"), toArray({ "Num", "Word" }));
  table.insert(QStringLiteral("default"), QStringLiteral("3\tgamma"));

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  view->sortByColumn(0, Qt::AscendingOrder);

  QJsonObject opts;
  opts.insert(QStringLiteral("Job"),
              QStringLiteral("3\tgamma\n1\talpha\n2\tbeta"));
  widget.applyOptions(opts);

  ASSERT_EQ(view->rowCount(), 3);
  ASSERT_EQ(view->columnCount(), 2);

  // Every number must still be beside its own word. The view is sorted on
  // column 0, so the rows read in numeric order.
  const QStringList expected = { "1\talpha", "2\tbeta", "3\tgamma" };
  for (int row = 0; row < 3; ++row) {
    ASSERT_NE(view->item(row, 0), nullptr) << "row " << row << " column 0";
    ASSERT_NE(view->item(row, 1), nullptr) << "row " << row << " column 1";
    const QString actual =
      view->item(row, 0)->text() + '\t' + view->item(row, 1)->text();
    EXPECT_EQ(actual.toStdString(), expected.at(row).toStdString());
  }
}

// The whole point: what the user chose last time comes back, in place of the
// script's defaults.
TEST_F(JsonWidgetTest, RemembersWhatTheUserChose)
{
  TestableJsonWidget first;
  build(first, mixedOptions());

  QJsonObject chosen;
  chosen.insert(QStringLiteral("Server"), QStringLiteral("webmo.example"));
  chosen.insert(QStringLiteral("Count"), 42);
  chosen.insert(QStringLiteral("Mode"), QStringLiteral("slow"));
  first.applyOptions(chosen);
  first.saveOptionValues();

  TestableJsonWidget second;
  build(second, mixedOptions());

  const QJsonObject collected = second.collectOptions();
  EXPECT_EQ(collected.value(QStringLiteral("Server")).toString().toStdString(),
            "webmo.example");
  EXPECT_EQ(collected.value(QStringLiteral("Count")).toInt(), 42);
  EXPECT_EQ(collected.value(QStringLiteral("Mode")).toString().toStdString(),
            "slow");
}

// Without a key the mechanism is off, and a dialog opens at its defaults.
TEST_F(JsonWidgetTest, WithoutASettingsKeyNothingIsRemembered)
{
  TestableJsonWidget first;
  first.setOptions(mixedOptions());
  QJsonObject chosen;
  chosen.insert(QStringLiteral("Server"), QStringLiteral("webmo.example"));
  first.applyOptions(chosen);
  first.saveOptionValues();

  TestableJsonWidget second;
  second.setOptions(mixedOptions());
  EXPECT_EQ(second.collectOptions()
              .value(QStringLiteral("Server"))
              .toString()
              .toStdString(),
            "factory.example");
}

// A text field opens wide enough for its placeholder, up to a limit.
TEST_F(JsonWidgetTest, PlaceholderFitsItsField)
{
  const QString hint = QStringLiteral("https://host.example/cgi-bin/rest.cgi");
  QJsonObject url = stringOption();
  url.insert(QStringLiteral("placeholderText"), hint);
  QJsonObject endless = stringOption();
  endless.insert(QStringLiteral("placeholderText"), hint.repeated(20));

  QJsonObject options;
  options.insert(QStringLiteral("Server"), url);
  options.insert(QStringLiteral("Endless"), endless);

  TestableJsonWidget widget;
  widget.setOptions(options);
  const QWidget* server = widget.widgetFor(QStringLiteral("Server"));
  ASSERT_NE(server, nullptr);
  EXPECT_GT(server->minimumWidth(),
            server->fontMetrics().horizontalAdvance(hint));

  const QWidget* capped = widget.widgetFor(QStringLiteral("Endless"));
  ASSERT_NE(capped, nullptr);
  EXPECT_LE(capped->minimumWidth(),
            capped->fontMetrics().averageCharWidth() * 60);
}

// A password must never reach the disk, however the field was marked.
TEST_F(JsonWidgetTest, PasswordsAreNeverSaved)
{
  QJsonObject secret = stringOption();
  secret.insert(QStringLiteral("password"), true);

  QJsonObject options = mixedOptions();
  options.insert(QStringLiteral("Secret"), secret);
  // ...and one relying only on the label, which addOptionRow() also hides.
  options.insert(QStringLiteral("Password"), stringOption());

  TestableJsonWidget first;
  build(first, options);
  QJsonObject typed;
  typed.insert(QStringLiteral("Secret"), QStringLiteral("hunter2"));
  typed.insert(QStringLiteral("Password"), QStringLiteral("hunter2"));
  typed.insert(QStringLiteral("Server"), QStringLiteral("webmo.example"));
  first.applyOptions(typed);
  first.saveOptionValues();

  QSettings settings;
  const QString stored =
    settings.value(QStringLiteral("commandOptions/") + settingsKey).toString();
  EXPECT_EQ(stored.contains(QStringLiteral("hunter2")), false)
    << "a password reached QSettings: " << stored.toStdString();

  TestableJsonWidget second;
  build(second, options);
  const QJsonObject collected = second.collectOptions();
  EXPECT_EQ(collected.value(QStringLiteral("Secret")).toString().toStdString(),
            "");
  EXPECT_EQ(
    collected.value(QStringLiteral("Password")).toString().toStdString(), "");
  // The rest of the form is still remembered.
  EXPECT_EQ(collected.value(QStringLiteral("Server")).toString().toStdString(),
            "webmo.example");
}

// PasswordEchoOnEdit would show the characters while they are being typed.
TEST_F(JsonWidgetTest, PasswordsStayHiddenWhileTyped)
{
  QJsonObject secret = stringOption();
  secret.insert(QStringLiteral("password"), true);

  QJsonObject options;
  options.insert(QStringLiteral("Secret"), secret);
  options.insert(QStringLiteral("Password"), stringOption());

  TestableJsonWidget widget;
  widget.setOptions(options);

  for (const char* name : { "Secret", "Password" }) {
    auto* edit = qobject_cast<QLineEdit*>(widget.widgetFor(name));
    ASSERT_NE(edit, nullptr) << name;
    EXPECT_EQ(edit->echoMode(), QLineEdit::Password) << name;
  }
}

// The macOS style keeps fields at their size hint unless told otherwise.
TEST_F(JsonWidgetTest, FormFieldsGrowWithTheDialog)
{
  QJsonObject plainOptions;
  plainOptions.insert(QStringLiteral("Server"), stringOption());
  TestableJsonWidget plain;
  plain.setOptions(plainOptions);

  QJsonObject server = stringOption();
  server.insert(QStringLiteral("tab"), QStringLiteral("One"));
  QJsonObject tabbedOptions;
  tabbedOptions.insert(QStringLiteral("tabs"), toArray({ "One" }));
  tabbedOptions.insert(QStringLiteral("Server"), server);
  TestableJsonWidget tabbed;
  tabbed.setOptions(tabbedOptions);

  for (const TestableJsonWidget* widget : { &plain, &tabbed }) {
    QFormLayout* form = widget->formFor(QStringLiteral("Server"));
    ASSERT_NE(form, nullptr);
    EXPECT_EQ(form->fieldGrowthPolicy(), QFormLayout::AllNonFixedFieldsGrow);
  }
}

TEST_F(JsonWidgetTest, TablesAreWideEnoughForTheirColumns)
{
  QJsonArray rows;
  rows.append(toArray(row0));
  rows.append(toArray(row1));
  QJsonObject fromRows;
  fromRows.insert(QStringLiteral("headers"), toArray(headers));
  fromRows.insert(QStringLiteral("rows"), rows);

  QJsonObject fromDefault;
  fromDefault.insert(QStringLiteral("headers"), toArray(headers));
  fromDefault.insert(QStringLiteral("sortable"), true);
  fromDefault.insert(QStringLiteral("default"),
                     row0.join('\t') + '\n' + row1.join('\t'));

  for (const QJsonObject& table : { fromRows, fromDefault }) {
    TestableJsonWidget widget;
    QTableWidget* view = buildTable(widget, table);
    ASSERT_NE(view, nullptr);
    ASSERT_EQ(view->rowCount(), 2);
    // The row numbers, frame and scroll bar take room beside the columns.
    EXPECT_GE(view->minimumWidth(),
              view->horizontalHeader()->length() + 2 * view->frameWidth() +
                view->verticalHeader()->sizeHint().width() +
                view->verticalScrollBar()->sizeHint().width());
  }
}

// A very wide table scrolls instead of forcing the dialog off the screen.
TEST_F(JsonWidgetTest, WideTablesStopGrowing)
{
  const QString longCell(1000, QLatin1Char('x'));
  QJsonArray rows;
  rows.append(toArray({ longCell, longCell }));
  QJsonObject table;
  table.insert(QStringLiteral("rows"), rows);

  TestableJsonWidget widget;
  QTableWidget* view = buildTable(widget, table);
  ASSERT_NE(view, nullptr);
  EXPECT_GT(view->minimumWidth(), 0);
  EXPECT_LE(view->minimumWidth(), view->fontMetrics().averageCharWidth() * 100);
  EXPECT_LT(view->minimumWidth(), view->horizontalHeader()->length());
}

// A form that shares its window, as in the input generators, must not have its
// width dictated by a wide table or a long placeholder.
TEST_F(JsonWidgetTest, FittingWidthsToContentsIsOptional)
{
  QJsonArray rows;
  rows.append(toArray(row0));
  QJsonObject fromRows;
  fromRows.insert(QStringLiteral("type"), QStringLiteral("table"));
  fromRows.insert(QStringLiteral("rows"), rows);

  QJsonObject fromDefault;
  fromDefault.insert(QStringLiteral("type"), QStringLiteral("table"));
  fromDefault.insert(QStringLiteral("headers"), toArray(headers));
  fromDefault.insert(QStringLiteral("default"), row0.join('\t'));

  QJsonObject column;
  column.insert(QStringLiteral("type"), QStringLiteral("string"));
  column.insert(QStringLiteral("order"), 0);
  column.insert(QStringLiteral("defaults"), toArray({ "a", "b" }));
  QJsonObject columns;
  columns.insert(QStringLiteral("labels"), column);
  QJsonObject editable;
  editable.insert(QStringLiteral("type"), QStringLiteral("editableTable"));
  editable.insert(QStringLiteral("columns"), columns);

  QJsonObject url = stringOption();
  url.insert(QStringLiteral("placeholderText"),
             QStringLiteral("https://host.example/cgi-bin/rest.cgi"));

  QJsonObject options;
  options.insert(QStringLiteral("Rows"), fromRows);
  options.insert(QStringLiteral("Default"), fromDefault);
  options.insert(QStringLiteral("Editable"), editable);
  options.insert(QStringLiteral("Server"), url);

  TestableJsonWidget fitted;
  fitted.setOptions(options);
  TestableJsonWidget shared;
  shared.setFitWidthToContents(false);
  shared.setOptions(options);

  for (const QString& name : options.keys()) {
    SCOPED_TRACE(name.toStdString());
    ASSERT_NE(fitted.widgetFor(name), nullptr);
    ASSERT_NE(shared.widgetFor(name), nullptr);
    EXPECT_GT(fitted.widgetFor(name)->minimumWidth(), 0);
    EXPECT_EQ(shared.widgetFor(name)->minimumWidth(), 0);
  }
}

// The path needs room beside the browse button, even in a form that otherwise
// keeps the default widths, but must leave room for a preview.
TEST_F(JsonWidgetTest, PseudopotentialsLeaveRoomForFileNames)
{
  Molecule molecule;
  molecule.addAtom(30);

  TestableJsonWidget widget;
  widget.setFitWidthToContents(false);
  widget.setOptions(pseudopotentialOptions());
  widget.setMolecule(&molecule);

  const QTableWidget* view = widget.table(QStringLiteral("Pseudopotentials"));
  ASSERT_NE(view, nullptr);
  ASSERT_EQ(view->rowCount(), 1);
  const int unit = view->fontMetrics().averageCharWidth();
  EXPECT_GE(view->minimumWidth(), 30 * unit);
  EXPECT_LE(view->minimumWidth(), 50 * unit);
}

// Tabs after the first scroll, but only vertically, so they have to follow a
// table that widens once the molecule is set or nothing can reach its edge.
TEST_F(JsonWidgetTest, ScrollableTabsFollowTheirContents)
{
  QJsonObject options = pseudopotentialOptions();
  QJsonObject table =
    options.value(QStringLiteral("Pseudopotentials")).toObject();
  table.insert(QStringLiteral("tab"), QStringLiteral("Two"));
  options.insert(QStringLiteral("Pseudopotentials"), table);
  QJsonObject server = stringOption();
  server.insert(QStringLiteral("tab"), QStringLiteral("One"));
  options.insert(QStringLiteral("Server"), server);
  options.insert(QStringLiteral("tabs"), toArray({ "One", "Two" }));

  Molecule molecule;
  molecule.addAtom(30);

  TestableJsonWidget widget;
  widget.setFitWidthToContents(false);
  widget.setOptions(options);
  widget.setMolecule(&molecule);

  auto* tabs = widget.findChild<QTabWidget*>();
  ASSERT_NE(tabs, nullptr);
  ASSERT_EQ(tabs->count(), 2);
  EXPECT_EQ(qobject_cast<QScrollArea*>(tabs->widget(0)), nullptr);
  auto* scrollArea = qobject_cast<QScrollArea*>(tabs->widget(1));
  ASSERT_NE(scrollArea, nullptr);

  tabs->setCurrentIndex(1);
  widget.show();
  QCoreApplication::processEvents();
  widget.resize(widget.minimumSizeHint());
  QCoreApplication::processEvents();
  EXPECT_LE(scrollArea->widget()->width(), scrollArea->viewport()->width());

  // The same while the tab is showing.
  QTableWidget* view = widget.table(QStringLiteral("Pseudopotentials"));
  ASSERT_NE(view, nullptr);
  view->setMinimumWidth(2 * view->minimumWidth());
  // Each pass of the event loop carries the new size up a few parents.
  for (int i = 0; i < 10; ++i)
    QCoreApplication::processEvents();
  EXPECT_LE(scrollArea->widget()->width(), scrollArea->viewport()->width());
}

// Command dialogs set the molecule each time they open.
TEST_F(JsonWidgetTest, PseudopotentialFilesSurviveReopening)
{
  Molecule molecule;
  molecule.addAtom(30);
  molecule.addAtom(16);

  TestableJsonWidget widget;
  widget.setOptions(pseudopotentialOptions());
  widget.setMolecule(&molecule);
  EXPECT_EQ(pseudopotentials(widget), QStringList({ "Zn=", "S=" }));
  setPseudopotential(widget, 0, "zn.upf");
  setPseudopotential(widget, 1, "s.upf");

  widget.setMolecule(&molecule);
  EXPECT_EQ(pseudopotentials(widget), QStringList({ "Zn=zn.upf", "S=s.upf" }));
}

TEST_F(JsonWidgetTest, PseudopotentialFilesFollowTheirElements)
{
  Molecule first;
  first.addAtom(30);
  first.addAtom(16);
  first.addAtom(8);

  TestableJsonWidget widget;
  widget.setOptions(pseudopotentialOptions());
  widget.setMolecule(&first);
  ASSERT_EQ(pseudopotentials(widget), QStringList({ "Zn=", "S=", "O=" }));
  setPseudopotential(widget, 0, "zn.upf");
  setPseudopotential(widget, 1, "s.upf");
  setPseudopotential(widget, 2, "o.upf");

  // Reordered, with one element gone and another added.
  Molecule second;
  second.addAtom(8);
  second.addAtom(6);
  second.addAtom(30);
  widget.setMolecule(&second);
  EXPECT_EQ(pseudopotentials(widget),
            QStringList({ "O=o.upf", "C=", "Zn=zn.upf" }));

  Molecule empty;
  widget.setMolecule(&empty);
  EXPECT_TRUE(pseudopotentials(widget).isEmpty());
}

// The options describe the new molecule, not the one it replaces.
TEST_F(JsonWidgetTest, OptionsComeFromTheNewMolecule)
{
  QJsonObject charge;
  charge.insert(QStringLiteral("type"), QStringLiteral("integer"));
  charge.insert(QStringLiteral("minimum"), -5);
  charge.insert(QStringLiteral("maximum"), 5);
  charge.insert(QStringLiteral("default"), 0);
  QJsonObject options;
  options.insert(QStringLiteral("Charge"), charge);

  Molecule cation;
  cation.addAtom(11);
  cation.setData("totalCharge", 1);
  Molecule anion;
  anion.addAtom(17);
  anion.setData("totalCharge", -1);

  TestableJsonWidget widget;
  widget.setOptions(options);
  const auto* spin =
    qobject_cast<QSpinBox*>(widget.widgetFor(QStringLiteral("Charge")));
  ASSERT_NE(spin, nullptr);

  widget.setMolecule(&cation);
  EXPECT_EQ(spin->value(), 1);
  widget.setMolecule(&anion);
  EXPECT_EQ(spin->value(), -1);
  widget.setMolecule(nullptr);
  EXPECT_EQ(spin->value(), -1);
}

// A CJSON file can carry the settings of the calculation it came from.
TEST_F(JsonWidgetTest, AllInputParametersAreApplied)
{
  QJsonObject number;
  number.insert(QStringLiteral("type"), QStringLiteral("integer"));
  number.insert(QStringLiteral("minimum"), 1);
  number.insert(QStringLiteral("maximum"), 64);
  number.insert(QStringLiteral("default"), 2);
  QJsonObject choice;
  choice.insert(QStringLiteral("type"), QStringLiteral("stringList"));
  choice.insert(QStringLiteral("values"),
                toArray({ "initial", "def2-SVP", "PBE0", "Optimize" }));
  choice.insert(QStringLiteral("default"), 0);

  QJsonObject options;
  options.insert(QStringLiteral("Processor Cores"), number);
  options.insert(QStringLiteral("Memory"), number);
  options.insert(QStringLiteral("Basis"), choice);
  options.insert(QStringLiteral("Theory"), choice);
  options.insert(QStringLiteral("Calculation Type"), choice);

  struct Case
  {
    const char* parameters;
    QJsonObject expected;
  };
  const auto expect = [](int cores, int memory, const QString& basis,
                         const QString& theory, const QString& task) {
    QJsonObject values;
    values.insert(QStringLiteral("Processor Cores"), cores);
    values.insert(QStringLiteral("Memory"), memory);
    values.insert(QStringLiteral("Basis"), basis);
    values.insert(QStringLiteral("Theory"), theory);
    values.insert(QStringLiteral("Calculation Type"), task);
    return values;
  };
  const Case cases[] = {
    { R"({"processors": 4, "memory": 8, "basis": "def2-SVP",
          "functional": "PBE0", "task": "Optimize"})",
      expect(4, 8, "def2-SVP", "PBE0", "Optimize") },
    // The schema has the numbers as strings.
    { R"({"processors": "4", "memory": "8", "functional": "PBE0"})",
      expect(4, 8, "initial", "PBE0", "initial") },
    // Unset or unusable values leave the options alone.
    { R"({"processors": null, "memory": "8 GB", "basis": null,
          "functional": "", "task": "Optimize"})",
      expect(2, 2, "initial", "initial", "Optimize") },
  };

  for (const Case& test : cases) {
    SCOPED_TRACE(test.parameters);
    Molecule molecule;
    molecule.addAtom(6);
    molecule.setData("inputParameters", std::string(test.parameters));
    TestableJsonWidget widget;
    widget.setOptions(options);
    widget.setMolecule(&molecule);
    const QJsonObject collected = widget.collectOptions();
    for (const QString& key : test.expected.keys()) {
      EXPECT_EQ(collected.value(key).toVariant().toString().toStdString(),
                test.expected.value(key).toVariant().toString().toStdString())
        << key.toStdString();
    }
  }
}

// A script can opt an option out of being remembered.
TEST_F(JsonWidgetTest, SaveFalseOptsAnOptionOut)
{
  QJsonObject options = mixedOptions();
  QJsonObject once = stringOption();
  once.insert(QStringLiteral("save"), false);
  options.insert(QStringLiteral("Once"), once);

  TestableJsonWidget first;
  build(first, options);
  QJsonObject typed;
  typed.insert(QStringLiteral("Once"), QStringLiteral("this time only"));
  typed.insert(QStringLiteral("Server"), QStringLiteral("webmo.example"));
  first.applyOptions(typed);
  first.saveOptionValues();

  TestableJsonWidget second;
  build(second, options);
  const QJsonObject collected = second.collectOptions();
  EXPECT_EQ(collected.value(QStringLiteral("Once")).toString().toStdString(),
            "");
  EXPECT_EQ(collected.value(QStringLiteral("Server")).toString().toStdString(),
            "webmo.example");
}

// A table is data the script supplied, not a preference. Restoring a saved
// one would overwrite the rows that were just fetched.
TEST_F(JsonWidgetTest, TablesAreNotRemembered)
{
  QJsonObject table;
  table.insert(QStringLiteral("selectable"), true);
  table.insert(QStringLiteral("headers"), toArray(headers));
  QJsonArray firstRows;
  firstRows.append(toArray(row0));
  firstRows.append(toArray(row1));
  table.insert(QStringLiteral("rows"), firstRows);

  TestableJsonWidget first;
  build(first, jobTable(table));
  first.table(QStringLiteral("Job"))->selectRow(1);
  first.saveOptionValues();

  // Next time the server returns entirely different jobs.
  QJsonObject fresh;
  fresh.insert(QStringLiteral("selectable"), true);
  fresh.insert(QStringLiteral("headers"), toArray(headers));
  QJsonArray freshRows;
  freshRows.append(toArray({ "42", "newjob", "NMR" }));
  fresh.insert(QStringLiteral("rows"), freshRows);

  TestableJsonWidget second;
  build(second, jobTable(fresh));
  QTableWidget* view = second.table(QStringLiteral("Job"));
  ASSERT_NE(view, nullptr);
  EXPECT_EQ(view->rowCount(), 1);
  ASSERT_NE(view->item(0, 0), nullptr);
  EXPECT_EQ(view->item(0, 0)->text().toStdString(), "42");
  EXPECT_EQ(collectedJob(second), "") << "a stale row came back selected";
}

// A remembered combo entry the script no longer offers leaves the default
// showing, rather than an empty combo.
TEST_F(JsonWidgetTest, AStaleComboValueFallsBackToTheDefault)
{
  QJsonObject options = mixedOptions();
  TestableJsonWidget first;
  build(first, options);
  QJsonObject chosen;
  chosen.insert(QStringLiteral("Mode"), QStringLiteral("slow"));
  first.applyOptions(chosen);
  first.saveOptionValues();

  // "slow" is gone, and the default is now the second entry.
  QJsonObject mode;
  mode.insert(QStringLiteral("type"), QStringLiteral("stringList"));
  mode.insert(QStringLiteral("values"), toArray({ "fast", "faster" }));
  mode.insert(QStringLiteral("default"), 1);
  options.insert(QStringLiteral("Mode"), mode);

  TestableJsonWidget second;
  build(second, options);
  EXPECT_EQ(second.collectOptions()
              .value(QStringLiteral("Mode"))
              .toString()
              .toStdString(),
            "faster");
}

// An option that has since been removed from the script is simply skipped.
TEST_F(JsonWidgetTest, AVanishedOptionIsIgnored)
{
  QJsonObject options = mixedOptions();
  options.insert(QStringLiteral("Retired"), stringOption());

  TestableJsonWidget first;
  build(first, options);
  QJsonObject typed;
  typed.insert(QStringLiteral("Retired"), QStringLiteral("obsolete"));
  typed.insert(QStringLiteral("Server"), QStringLiteral("webmo.example"));
  first.applyOptions(typed);
  first.saveOptionValues();

  TestableJsonWidget second;
  build(second, mixedOptions());
  const QJsonObject collected = second.collectOptions();
  EXPECT_FALSE(collected.contains(QStringLiteral("Retired")));
  EXPECT_EQ(collected.value(QStringLiteral("Server")).toString().toStdString(),
            "webmo.example");
}

// Two commands must not read each other's values.
TEST_F(JsonWidgetTest, EachCommandKeepsItsOwnValues)
{
  TestableJsonWidget first;
  build(first, mixedOptions(), QStringLiteral("AvogadroTest_JsonWidget/one"));
  QJsonObject chosen;
  chosen.insert(QStringLiteral("Server"), QStringLiteral("webmo.example"));
  first.applyOptions(chosen);
  first.saveOptionValues();

  TestableJsonWidget second;
  build(second, mixedOptions(), QStringLiteral("AvogadroTest_JsonWidget/two"));
  EXPECT_EQ(second.collectOptions()
              .value(QStringLiteral("Server"))
              .toString()
              .toStdString(),
            "factory.example");
}

// Pins the default locale while a scientific test builds and reads widgets,
// so the expected text does not depend on the machine running the tests.
class CLocaleScope
{
public:
  CLocaleScope() { QLocale::setDefault(QLocale::c()); }
  ~CLocaleScope() { QLocale::setDefault(m_saved); }

private:
  QLocale m_saved;
};

// "scientific" options build a ScientificSpinBox, apply the default rounded to
// the displayed digits, and hand back a plain double.
TEST_F(JsonWidgetTest, ScientificOptionDefaultAndCollect)
{
  const CLocaleScope cLocale;
  QJsonObject option;
  option.insert(QStringLiteral("type"), QStringLiteral("scientific"));
  option.insert(QStringLiteral("minimum"), 0.0);
  option.insert(QStringLiteral("maximum"), 1.0);
  option.insert(QStringLiteral("minExponent"), -8);
  option.insert(QStringLiteral("precision"), 2);
  option.insert(QStringLiteral("default"), 1.2345e-6);
  QJsonObject userOptions;
  userOptions.insert(QStringLiteral("Tolerance"), option);

  TestableJsonWidget widget;
  build(widget, userOptions);

  auto* spin = qobject_cast<Avogadro::QtGui::ScientificSpinBox*>(
    widget.widgetFor(QStringLiteral("Tolerance")));
  ASSERT_NE(nullptr, spin);
  EXPECT_EQ(-8, spin->minimumExponent());
  EXPECT_EQ(QStringLiteral("1.23e-6"), spin->text());

  const QJsonObject collected = widget.collectOptions();
  ASSERT_TRUE(collected.value(QStringLiteral("Tolerance")).isDouble());
  EXPECT_DOUBLE_EQ(1.23e-6,
                   collected.value(QStringLiteral("Tolerance")).toDouble());
}

// Templates get the displayed digits as a clean C-locale string.
TEST_F(JsonWidgetTest, ScientificOptionValueString)
{
  const CLocaleScope cLocale;
  QJsonObject option;
  option.insert(QStringLiteral("type"), QStringLiteral("scientific"));
  option.insert(QStringLiteral("minimum"), 0.0);
  option.insert(QStringLiteral("maximum"), 1.0);
  option.insert(QStringLiteral("default"), 1.0e-6);
  QJsonObject userOptions;
  userOptions.insert(QStringLiteral("Tolerance"), option);

  TestableJsonWidget widget;
  build(widget, userOptions);
  auto* spin = qobject_cast<Avogadro::QtGui::ScientificSpinBox*>(
    widget.widgetFor(QStringLiteral("Tolerance")));
  ASSERT_NE(nullptr, spin);
  EXPECT_EQ(QStringLiteral("1.00e-6"), spin->valueString());
}

namespace {

/// Collects qWarning() output while it is in scope.
QStringList* g_warnings = nullptr;
void collectWarnings(QtMsgType type, const QMessageLogContext&,
                     const QString& message)
{
  if (type == QtWarningMsg && g_warnings != nullptr)
    g_warnings->append(message);
}
class WarningCapture
{
public:
  WarningCapture() : m_previous(qInstallMessageHandler(collectWarnings))
  {
    g_warnings = &warnings;
  }
  ~WarningCapture()
  {
    g_warnings = nullptr;
    qInstallMessageHandler(m_previous);
  }
  QStringList warnings;

private:
  QtMessageHandler m_previous;
};

QJsonObject condition(const QString& key, const QString& op,
                      const QJsonValue& operand)
{
  QJsonObject c;
  c.insert(QStringLiteral("key"), key);
  c.insert(op, operand);
  return c;
}

QJsonObject listOption(const QStringList& values, int def = 0)
{
  QJsonObject o;
  o.insert(QStringLiteral("type"), QStringLiteral("stringList"));
  o.insert(QStringLiteral("values"), toArray(values));
  o.insert(QStringLiteral("default"), def);
  return o;
}

QJsonObject typedOption(const QString& type, const QJsonValue& def)
{
  QJsonObject o;
  o.insert(QStringLiteral("type"), type);
  o.insert(QStringLiteral("default"), def);
  return o;
}

QJsonObject withCondition(QJsonObject option, const QString& when,
                          const QJsonValue& cond)
{
  option.insert(when, cond);
  return option;
}

const QString vis = QStringLiteral("visibleWhen");
const QString ena = QStringLiteral("enabledWhen");

/// "Model" stringList plus "Solvent" shown when Model != None.
QJsonObject solventOptions()
{
  QJsonObject o;
  o.insert(QStringLiteral("Model"), listOption({ "None", "PCM", "SMD" }));
  o.insert(QStringLiteral("Extra"),
           withCondition(stringOption(), vis,
                         condition(QStringLiteral("Model"),
                                   QStringLiteral("notEquals"),
                                   QStringLiteral("None"))));
  return o;
}

void selectItem(QWidget* w, const QString& text)
{
  auto* combo = qobject_cast<QComboBox*>(w);
  ASSERT_NE(nullptr, combo);
  combo->setCurrentText(text);
}

} // namespace

TEST_F(JsonWidgetTest, VisibleWhenNotEqualsFollowsTheCombo)
{
  TestableJsonWidget widget;
  build(widget, solventOptions());
  QWidget* extra = widget.widgetFor(QStringLiteral("Extra"));
  QFormLayout* form = widget.formFor(QStringLiteral("Extra"));
  ASSERT_NE(nullptr, extra);
  ASSERT_NE(nullptr, form);
  QWidget* label = form->labelForField(extra);
  ASSERT_NE(nullptr, label);

  EXPECT_TRUE(extra->isHidden());
  EXPECT_TRUE(label->isHidden());
  selectItem(widget.widgetFor(QStringLiteral("Model")), QStringLiteral("PCM"));
  EXPECT_FALSE(extra->isHidden());
  EXPECT_FALSE(label->isHidden());
  selectItem(widget.widgetFor(QStringLiteral("Model")), QStringLiteral("None"));
  EXPECT_TRUE(extra->isHidden());
  EXPECT_TRUE(label->isHidden());
}

TEST_F(JsonWidgetTest, EnabledWhenInOnCombo)
{
  QJsonObject o;
  o.insert(QStringLiteral("Type"), listOption({ "SP", "TD-DFT", "EOM-CCSD" }));
  QJsonArray in;
  in.append(QStringLiteral("TD-DFT"));
  in.append(QStringLiteral("EOM-CCSD"));
  o.insert(
    QStringLiteral("States"),
    withCondition(typedOption(QStringLiteral("integer"), 3), ena,
                  condition(QStringLiteral("Type"), QStringLiteral("in"), in)));
  TestableJsonWidget widget;
  build(widget, o);
  QWidget* states = widget.widgetFor(QStringLiteral("States"));
  QWidget* label =
    widget.formFor(QStringLiteral("States"))->labelForField(states);
  ASSERT_NE(nullptr, label);
  EXPECT_FALSE(states->isEnabled());
  EXPECT_FALSE(label->isEnabled());
  EXPECT_FALSE(states->isHidden()) << "disabled is not hidden";
  selectItem(widget.widgetFor(QStringLiteral("Type")),
             QStringLiteral("TD-DFT"));
  EXPECT_TRUE(states->isEnabled());
  EXPECT_TRUE(label->isEnabled());
  selectItem(widget.widgetFor(QStringLiteral("Type")), QStringLiteral("SP"));
  EXPECT_FALSE(states->isEnabled());
}

TEST_F(JsonWidgetTest, NotInAndEqualsTrueOnBoolean)
{
  QJsonObject o;
  o.insert(QStringLiteral("Repeat"),
           typedOption(QStringLiteral("boolean"), false));
  o.insert(QStringLiteral("Count"),
           withCondition(typedOption(QStringLiteral("integer"), 1), ena,
                         condition(QStringLiteral("Repeat"),
                                   QStringLiteral("equals"), true)));
  TestableJsonWidget widget;
  build(widget, o);
  auto* repeat =
    qobject_cast<QCheckBox*>(widget.widgetFor(QStringLiteral("Repeat")));
  QWidget* count = widget.widgetFor(QStringLiteral("Count"));
  ASSERT_NE(nullptr, repeat);
  EXPECT_FALSE(count->isEnabled());
  repeat->setChecked(true);
  EXPECT_TRUE(count->isEnabled());
  repeat->setChecked(false);
  EXPECT_FALSE(count->isEnabled());
}

TEST_F(JsonWidgetTest, NumericComparisons)
{
  QJsonObject o;
  o.insert(QStringLiteral("N"), typedOption(QStringLiteral("integer"), 2));
  o.insert(QStringLiteral("X"), typedOption(QStringLiteral("float"), 0.5));
  o.insert(QStringLiteral("Big"),
           withCondition(
             stringOption(), ena,
             condition(QStringLiteral("N"), QStringLiteral("greaterThan"), 2)));
  o.insert(QStringLiteral("Small"),
           withCondition(
             stringOption(), ena,
             condition(QStringLiteral("X"), QStringLiteral("lessThan"), 1.0)));
  o.insert(QStringLiteral("EqInt"),
           withCondition(
             stringOption(), ena,
             condition(QStringLiteral("N"), QStringLiteral("equals"), 2.0)));
  o.insert(QStringLiteral("EqFloat"),
           withCondition(
             stringOption(), ena,
             condition(QStringLiteral("X"), QStringLiteral("equals"), 0.5)));
  TestableJsonWidget widget;
  build(widget, o);
  auto on = [&](const char* name) {
    return widget.widgetFor(QString::fromLatin1(name))->isEnabled();
  };
  EXPECT_FALSE(on("Big"));
  EXPECT_TRUE(on("Small"));
  EXPECT_TRUE(on("EqInt")) << "integer 2 equals operand 2.0";
  EXPECT_TRUE(on("EqFloat"));

  auto* n = qobject_cast<QSpinBox*>(widget.widgetFor(QStringLiteral("N")));
  auto* x =
    qobject_cast<QDoubleSpinBox*>(widget.widgetFor(QStringLiteral("X")));
  ASSERT_NE(nullptr, n);
  ASSERT_NE(nullptr, x);
  n->setValue(3);
  x->setValue(1.0);
  EXPECT_TRUE(on("Big"));
  EXPECT_FALSE(on("Small")) << "lessThan is strict";
  EXPECT_FALSE(on("EqInt"));
  EXPECT_FALSE(on("EqFloat"));
}

TEST_F(JsonWidgetTest, ConditionsCompareValuesNotLabels)
{
  TestableJsonWidget widget;
  build(widget, solventOptions());
  auto* model =
    qobject_cast<QComboBox*>(widget.widgetFor(QStringLiteral("Model")));
  ASSERT_NE(nullptr, model);
  // A translated label: the item data still carries the script's spelling.
  model->setItemText(0, QStringLiteral("Aucun"));
  model->setItemText(1, QStringLiteral("None"));
  model->setCurrentIndex(1); // shows "None" but the value is "PCM"
  EXPECT_FALSE(widget.widgetFor(QStringLiteral("Extra"))->isHidden());
  model->setCurrentIndex(0); // shows "Aucun" but the value is "None"
  EXPECT_TRUE(widget.widgetFor(QStringLiteral("Extra"))->isHidden());
}

TEST_F(JsonWidgetTest, HiddenAndDisabledControlsAreStillCollected)
{
  QJsonObject o = solventOptions();
  QJsonObject d =
    withCondition(typedOption(QStringLiteral("integer"), 7), ena,
                  condition(QStringLiteral("Model"), QStringLiteral("equals"),
                            QStringLiteral("SMD")));
  o.insert(QStringLiteral("Dis"), d);
  QJsonObject ex = o.value(QStringLiteral("Extra")).toObject();
  ex.insert(QStringLiteral("default"), QStringLiteral("kept"));
  o.insert(QStringLiteral("Extra"), ex);
  TestableJsonWidget widget;
  build(widget, o);
  EXPECT_TRUE(widget.widgetFor(QStringLiteral("Extra"))->isHidden());
  EXPECT_FALSE(widget.widgetFor(QStringLiteral("Dis"))->isEnabled());
  const QJsonObject got = widget.collectOptions();
  EXPECT_EQ(QStringLiteral("kept"),
            got.value(QStringLiteral("Extra")).toString());
  EXPECT_EQ(7, got.value(QStringLiteral("Dis")).toInt());
}

TEST_F(JsonWidgetTest, InvalidConditionsAreUnsatisfiableAndWarnOnce)
{
  const QString M = QStringLiteral("Model");
  QJsonObject noKey;
  noKey.insert(QStringLiteral("equals"), 1);
  QJsonObject noOp;
  noOp.insert(QStringLiteral("key"), M);
  QJsonObject two = condition(M, QStringLiteral("equals"), QStringLiteral("a"));
  two.insert(QStringLiteral("notEquals"), QStringLiteral("b"));
  QJsonObject combinator =
    condition(M, QStringLiteral("equals"), QStringLiteral("None"));
  combinator.insert(QStringLiteral("anyOf"), QJsonArray());

  const QList<QJsonValue> bad = {
    QJsonValue(QStringLiteral("nonsense")),
    QJsonValue(noKey),
    QJsonValue(condition(QStringLiteral("Nope"), QStringLiteral("equals"), 1)),
    QJsonValue(noOp),
    QJsonValue(two),
    QJsonValue(condition(M, QStringLiteral("in"), QStringLiteral("None"))),
    QJsonValue(condition(M, QStringLiteral("notIn"), 3)),
    QJsonValue(
      condition(M, QStringLiteral("greaterThan"), QStringLiteral("1"))),
    QJsonValue(condition(M, QStringLiteral("lessThan"), true)),
    QJsonValue(combinator)
  };
  for (const QString& when : { vis, ena }) {
    for (const QJsonValue& cond : bad) {
      QJsonObject o;
      o.insert(M, listOption({ "None", "PCM" }));
      o.insert(QStringLiteral("T"), withCondition(stringOption(), when, cond));
      WarningCapture capture;
      TestableJsonWidget widget;
      build(widget, o);
      QWidget* t = widget.widgetFor(QStringLiteral("T"));
      ASSERT_NE(nullptr, t);
      if (when == vis)
        EXPECT_TRUE(t->isHidden());
      else
        EXPECT_FALSE(t->isEnabled());
      selectItem(widget.widgetFor(M), QStringLiteral("PCM"));
      widget.collectOptions();
      ASSERT_EQ(1, capture.warnings.size())
        << qPrintable(QJsonDocument(QJsonArray{ cond }).toJson());
      EXPECT_TRUE(capture.warnings.first().contains(QStringLiteral("'T'")));
    }
  }
}

TEST_F(JsonWidgetTest, ConditionsWorkAcrossTabs)
{
  QJsonObject o;
  QJsonObject model = listOption({ "None", "PCM" });
  model.insert(QStringLiteral("tab"), QStringLiteral("One"));
  QJsonObject extra =
    withCondition(stringOption(), vis,
                  condition(QStringLiteral("Model"), QStringLiteral("equals"),
                            QStringLiteral("PCM")));
  extra.insert(QStringLiteral("tab"), QStringLiteral("Two"));
  o.insert(QStringLiteral("Model"), model);
  o.insert(QStringLiteral("Extra"), extra);
  o.insert(QStringLiteral("tabs"), toArray({ "One", "Two" }));
  TestableJsonWidget widget;
  build(widget, o);
  QWidget* e = widget.widgetFor(QStringLiteral("Extra"));
  ASSERT_NE(nullptr, e);
  EXPECT_NE(widget.formFor(QStringLiteral("Extra")),
            widget.formFor(QStringLiteral("Model")));
  EXPECT_TRUE(e->isHidden());
  selectItem(widget.widgetFor(QStringLiteral("Model")), QStringLiteral("PCM"));
  EXPECT_FALSE(e->isHidden());
}

TEST_F(JsonWidgetTest, ApplyOptionsReevaluatesConditions)
{
  TestableJsonWidget widget;
  build(widget, solventOptions());
  QWidget* e = widget.widgetFor(QStringLiteral("Extra"));
  EXPECT_TRUE(e->isHidden());
  QJsonObject opts;
  opts.insert(QStringLiteral("Model"), QStringLiteral("SMD"));
  widget.applyOptions(opts);
  EXPECT_FALSE(e->isHidden());
}

TEST_F(JsonWidgetTest, StaticHideAndVisibleWhen)
{
  QJsonObject plain = stringOption();
  plain.insert(QStringLiteral("hide"), true);
  QJsonObject o = solventOptions();
  QJsonObject cond =
    withCondition(stringOption(), vis,
                  condition(QStringLiteral("Model"), QStringLiteral("equals"),
                            QStringLiteral("None")));
  cond.insert(QStringLiteral("hide"), true);
  o.insert(QStringLiteral("Plain"), plain);
  o.insert(QStringLiteral("Both"), cond);
  TestableJsonWidget widget;
  build(widget, o);
  EXPECT_TRUE(widget.widgetFor(QStringLiteral("Plain"))->isHidden());
  EXPECT_FALSE(widget.widgetFor(QStringLiteral("Both"))->isHidden());
}

TEST_F(JsonWidgetTest, ConditionalOptionGetsItsOwnRow)
{
  QJsonObject o;
  o.insert(QStringLiteral("Solvation Model"), listOption({ "None", "PCM" }));
  o.insert(QStringLiteral("Solvent"),
           withCondition(listOption({ "Water", "Benzene" }), vis,
                         condition(QStringLiteral("Solvation Model"),
                                   QStringLiteral("notEquals"),
                                   QStringLiteral("None"))));
  TestableJsonWidget widget;
  build(widget, o);
  QWidget* solvent = widget.widgetFor(QStringLiteral("Solvent"));
  QWidget* model = widget.widgetFor(QStringLiteral("Solvation Model"));
  ASSERT_NE(nullptr, widget.formFor(QStringLiteral("Solvent")));
  EXPECT_NE(nullptr,
            widget.formFor(QStringLiteral("Solvent"))->labelForField(solvent));
  ASSERT_NE(nullptr, widget.formFor(QStringLiteral("Solvation Model")));
  EXPECT_NE(
    nullptr,
    widget.formFor(QStringLiteral("Solvation Model"))->labelForField(model));
  EXPECT_TRUE(solvent->isHidden());
  EXPECT_FALSE(model->isHidden());

  // Without a condition the pair still shares a row.
  QJsonObject s = o.value(QStringLiteral("Solvent")).toObject();
  s.remove(vis);
  o.insert(QStringLiteral("Solvent"), s);
  TestableJsonWidget plain;
  build(plain, o);
  QWidget* shared = plain.widgetFor(QStringLiteral("Solvent"));
  ASSERT_NE(nullptr, shared);
  ASSERT_NE(nullptr, plain.formFor(QStringLiteral("Solvent")));
  EXPECT_EQ(nullptr,
            plain.formFor(QStringLiteral("Solvent"))->labelForField(shared));
}

TEST_F(JsonWidgetTest, RebuildDropsOldConditions)
{
  TestableJsonWidget widget;
  build(widget, solventOptions());
  QJsonObject o;
  o.insert(QStringLiteral("Model"), listOption({ "None", "PCM" }));
  o.insert(QStringLiteral("Extra"), stringOption());
  widget.setOptions(o);
  for (const char* name : { "Model", "Extra" }) {
    QWidget* w = widget.widgetFor(QString::fromLatin1(name));
    ASSERT_NE(nullptr, w);
    EXPECT_FALSE(w->isHidden());
    EXPECT_TRUE(w->isEnabled());
  }
  selectItem(widget.widgetFor(QStringLiteral("Model")), QStringLiteral("PCM"));
  EXPECT_FALSE(widget.widgetFor(QStringLiteral("Extra"))->isHidden());
}
