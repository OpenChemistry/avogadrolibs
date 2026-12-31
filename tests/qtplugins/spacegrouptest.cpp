/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "spacegroup.h"

#include <avogadro/core/cube.h>
#include <avogadro/core/spacegroups.h>
#include <avogadro/core/unitcell.h>
#include <avogadro/qtgui/utilities.h>

#include <QtCore/QTimer>
#include <QtGui/QStandardItemModel>
#include <QtWidgets/QAbstractButton>
#include <QtWidgets/QApplication>
#include <QtWidgets/QDialog>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QTableView>

#include <gtest/gtest.h>

#include <set>

using Avogadro::Vector3;
using Avogadro::Vector3i;
using Avogadro::Core::Cube;
using Avogadro::Core::SpaceGroups;
using Avogadro::Core::UnitCell;
using Avogadro::QtPlugins::SpaceGroup;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;
using Avogadro::QtPluginsTests::MoleculeSnapshot;
namespace Utilities = Avogadro::QtGui::Utilities;

namespace {

// NaCl in the conventional cell, space group F m -3 m (225, Hall number 523).
// Na on the fcc sites and Cl on the octahedral holes: 4 + 4 atoms per cell.
constexpr unsigned short NaClHall = 523;
constexpr double NaClA = 5.64;

// F -4 3 m (216, Hall symbol "F -4 2 3"), zinc blende type. checkPrimitiveCell
// looks at the first character of the Hall symbol, so it only recognizes
// the centered groups that are not centrosymmetric (those start with "-").
constexpr unsigned short ZincBlendeHall = 512;

// Fraction of the way to a dialog that must never appear: while a command
// runs, look for a modal widget and close it, so a bug fails the test
// instead of hanging it.
class DialogWatcher
{
public:
  DialogWatcher()
  {
    QObject::connect(&m_timer, &QTimer::timeout, [this] { check(); });
    m_timer.start(10);
  }

  virtual ~DialogWatcher() { m_timer.stop(); }

  bool dialogSeen() const { return m_seen; }

protected:
  virtual void check()
  {
    QWidget* modal = QApplication::activeModalWidget();
    if (modal == nullptr) {
      for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (qobject_cast<QDialog*>(widget) && widget->isVisible()) {
          modal = widget;
          break;
        }
      }
    }
    if (modal != nullptr) {
      m_seen = true;
      auto* box = qobject_cast<QMessageBox*>(modal);
      if (box != nullptr && box->button(QMessageBox::Cancel) != nullptr)
        box->button(QMessageBox::Cancel)->click();
      else if (auto* dialog = qobject_cast<QDialog*>(modal))
        dialog->reject();
      else
        modal->close();
    }
  }

  QTimer m_timer;
  bool m_seen = false;
};

// Sets what avogadroapp sets for --skip-dialogs, restores it after
class SkipDialogs
{
public:
  explicit SkipDialogs(bool skip) : m_previous(Utilities::dialogsSkipped())
  {
    Utilities::setDialogsSkipped(skip);
  }
  ~SkipDialogs() { Utilities::setDialogsSkipped(m_previous); }

private:
  bool m_previous;
};

class SpaceGroupCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_harness.buildEmpty();
    m_harness.attach(&m_plugin);
    m_harness.registerCommands();
  }

  void buildNaCl(unsigned short hallNumber = 0)
  {
    m_harness.buildEmpty();
    auto* mol = m_harness.molecule();
    mol->setUnitCell(new UnitCell(Vector3(NaClA, 0.0, 0.0),
                                  Vector3(0.0, NaClA, 0.0),
                                  Vector3(0.0, 0.0, NaClA)));
    mol->addAtom(11, Vector3(0.0, 0.0, 0.0));
    mol->addAtom(17, Vector3(0.5 * NaClA, 0.5 * NaClA, 0.5 * NaClA));
    mol->setHallNumber(hallNumber);
  }

  // The fill actions, found by the menu priority they are registered with
  QAction* actionWithPriority(int priority)
  {
    for (QAction* action : m_plugin.actions()) {
      if (action->property("menu priority").toInt() == priority)
        return action;
    }
    return nullptr;
  }

  unsigned int atomCount() const { return m_harness.molecule()->atomCount(); }

  CommandOutcome runWatched(const QString& command, const QVariantMap& options,
                            bool* dialogSeen)
  {
    DialogWatcher watcher;
    CommandOutcome out = m_harness.run(command, options);
    *dialogSeen = watcher.dialogSeen();
    return out;
  }

  // Run a command that has to fail, without a dialog and without touching
  // the molecule.
  void expectFailure(const QString& command, const QVariantMap& options,
                     const QString& messagePart)
  {
    const MoleculeSnapshot before = m_harness.snapshot();
    const unsigned short hallBefore = m_harness.molecule()->hallNumber();
    bool dialogSeen = false;
    const CommandOutcome out = runWatched(command, options, &dialogSeen);
    EXPECT_FALSE(dialogSeen) << "a dialog was shown";
    EXPECT_TRUE(out.claimed) << describe(out);
    EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
    EXPECT_TRUE(out.clean()) << describe(out);
    EXPECT_TRUE(out.message.contains(messagePart))
      << "message: " << out.message.toStdString();
    EXPECT_EQ(m_harness.snapshot().differences(before), QStringList());
    EXPECT_EQ(m_harness.molecule()->hallNumber(), hallBefore);
  }

  // The primitive (60 degree) fcc cell of lattice constant NaClA with one Zn
  // atom, which a centered space group does not expect.
  void buildPrimitiveFcc(unsigned short hallNumber)
  {
    m_harness.buildEmpty();
    auto* mol = m_harness.molecule();
    const double h = 0.5 * NaClA;
    mol->setUnitCell(
      new UnitCell(Vector3(0.0, h, h), Vector3(h, 0.0, h), Vector3(h, h, 0.0)));
    mol->addAtom(30, Vector3(0.0, 0.0, 0.0));
    mol->setHallNumber(hallNumber);
  }

  // Run a command that has to succeed without a dialog, leaving the molecule
  // with @p atoms atoms (and the space group @p hall, unless that is 0).
  void expectFilled(const QString& command, const QVariantMap& options,
                    unsigned int atoms, unsigned short hall = 0,
                    const std::string& what = std::string())
  {
    bool dialogSeen = false;
    const CommandOutcome out = runWatched(command, options, &dialogSeen);
    EXPECT_FALSE(dialogSeen) << what;
    EXPECT_EQ(out.status, CommandStatus::Finished)
      << what << ": " << describe(out);
    EXPECT_TRUE(out.clean()) << what << ": " << describe(out);
    EXPECT_EQ(atomCount(), atoms) << what;
    if (hall != 0)
      EXPECT_EQ(m_harness.molecule()->hallNumber(), hall) << what;
  }

  SpaceGroup m_plugin;
  // Every command of the plugin finishes before run() returns, so there are
  // no late signals to wait for: the harness only needs to process events
  // once after each command, not for its default grace period (50 ms).
  CommandTestHarness m_harness{ 5000, 1 };
};

} // namespace

TEST_F(SpaceGroupCommandTest, registersDocumentedCommands)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(),
            QStringList({ "fillTranslationalCell", "fillUnitCell" }));
}

TEST_F(SpaceGroupCommandTest, unknownCommandIsNotClaimed)
{
  buildNaCl();
  const CommandOutcome out = m_harness.run("noSuchCommand");
  EXPECT_FALSE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::NotHandled);
}

TEST_F(SpaceGroupCommandTest, fillWithHallNumber)
{
  buildNaCl();
  EXPECT_EQ(SpaceGroups::internationalNumber(NaClHall), 225);

  QVariantMap options;
  options["hallNumber"] = NaClHall;
  // 4 Na + 4 Cl: the fcc translations of each atom, nothing on the boundary
  expectFilled("fillTranslationalCell", options, 8u, NaClHall);

  // fillUnitCell also copies the atoms on the cell boundary: Na (0,0,0) gets
  // 7 copies, the three Na at a face center 1 each, the three Cl on an edge
  // center 3 each, and Cl (1/2,1/2,1/2) none: 8 + 7 + 3 + 9 = 27.
  buildNaCl();
  expectFilled("fillUnitCell", options, 27u, NaClHall);

  // and it is one step on the undo stack
  EXPECT_TRUE(m_harness.undo().isEmpty());
  EXPECT_EQ(atomCount(), 2u);
}

TEST_F(SpaceGroupCommandTest, fillWithSpaceGroupSymbol)
{
  for (const char* symbol : { "F m -3 m", "F m 3 m", "Fm-3m", "225" }) {
    buildNaCl();
    QVariantMap options;
    options["spaceGroup"] = QString(symbol);
    expectFilled("fillTranslationalCell", options, 8u, NaClHall, symbol);
  }
}

TEST_F(SpaceGroupCommandTest, storedHallNumberNeedsNoParameter)
{
  buildNaCl(NaClHall);
  expectFilled("fillTranslationalCell", QVariantMap(), 8u);

  buildNaCl(NaClHall);
  expectFilled("fillUnitCell", QVariantMap(), 27u);
}

TEST_F(SpaceGroupCommandTest, explicitParameterWinsOverStoredHallNumber)
{
  // P 1 (hall number 1) would add nothing at all
  buildNaCl(1);
  QVariantMap options;
  options["hallNumber"] = NaClHall;
  expectFilled("fillTranslationalCell", options, 8u, NaClHall);

  buildNaCl(1);
  QVariantMap symbolOptions;
  symbolOptions["spaceGroup"] = QString("F m -3 m");
  expectFilled("fillTranslationalCell", symbolOptions, 8u);
}

TEST_F(SpaceGroupCommandTest, missingSpaceGroupFailsWithoutDialog)
{
  for (bool skip : { false, true }) {
    SkipDialogs skipDialogs(skip);
    for (const char* command : { "fillUnitCell", "fillTranslationalCell" }) {
      buildNaCl();
      EXPECT_EQ(m_harness.molecule()->hallNumber(), 0);
      expectFailure(command, QVariantMap(), "hallNumber");
      EXPECT_EQ(atomCount(), 2u);
    }
  }

  // also when a file reader kept the table number of an ambiguous setting:
  // a command does not ask which one.
  buildNaCl();
  m_harness.molecule()->setData(SpaceGroups::internationalNumberKey(), 225);
  expectFailure("fillUnitCell", QVariantMap(), "hallNumber");
}

TEST_F(SpaceGroupCommandTest, storedOperationsFillWithoutParameters)
{
  // B -1 is in no table entry: the molecule keeps the operations of the file
  const std::vector<std::string> operations = { "x,y,z", "-x,-y,-z",
                                                "x,y+1/2,z+1/2",
                                                "-x,-y+1/2,-z+1/2" };
  for (bool skip : { false, true }) {
    SkipDialogs skipDialogs(skip);
    for (const char* command : { "fillUnitCell", "fillTranslationalCell" }) {
      m_harness.buildEmpty();
      auto* mol = m_harness.molecule();
      mol->setUnitCell(new UnitCell(Vector3(10.0, 0.0, 0.0),
                                    Vector3(0.0, 11.0, 0.0),
                                    Vector3(0.0, 0.0, 12.0)));
      mol->addAtom(6, Vector3(1.0, 2.0, 3.0));
      ASSERT_TRUE(SpaceGroups::setStoredOperations(*mol, operations, "B -1"));
      mol->setHallNumber(0);

      expectFilled(command, QVariantMap(), 4u, 0, command);
      // still Hall 0, still the operations, so the cell can be reduced
      EXPECT_EQ(SpaceGroups::storedOperations(*mol), operations);
    }
  }
}

TEST_F(SpaceGroupCommandTest, invalidHallNumberFails)
{
  // even when the molecule has a valid space group of its own
  for (unsigned short stored : { 0, 523 }) {
    buildNaCl(stored);
    for (const QVariant& value :
         { QVariant(0), QVariant(SpaceGroups::lastHallNumber + 1), QVariant(-1),
           QVariant(1000), QVariant(523.5), QVariant(QString("abc")),
           QVariant(true), QVariant(QString("523")), QVariant() }) {
      QVariantMap options;
      options["hallNumber"] = value;
      expectFailure("fillTranslationalCell", options, "hallNumber");
    }
    EXPECT_EQ(atomCount(), 2u);
  }
}

TEST_F(SpaceGroupCommandTest, invalidSpaceGroupFails)
{
  for (unsigned short stored : { 0, 523 }) {
    buildNaCl(stored);
    // "74" is Imma, which has six settings: not a single Hall number
    for (const char* symbol : { "", "garbage", "74", "P 99 99", "C 1" }) {
      QVariantMap options;
      options["spaceGroup"] = QString(symbol);
      expectFailure("fillUnitCell", options, "spaceGroup");
    }
    QVariantMap options;
    options["spaceGroup"] = 225;
    expectFailure("fillUnitCell", options, "spaceGroup");
    EXPECT_EQ(atomCount(), 2u);
  }
}

TEST_F(SpaceGroupCommandTest, bothParametersFail)
{
  buildNaCl();
  QVariantMap options;
  options["hallNumber"] = NaClHall;
  options["spaceGroup"] = QString("F m -3 m");
  expectFailure("fillUnitCell", options, "not both");
}

TEST_F(SpaceGroupCommandTest, noUnitCellFails)
{
  m_harness.buildMethanol();
  QVariantMap options;
  options["hallNumber"] = NaClHall;
  expectFailure("fillUnitCell", options, "unit cell");
}

TEST_F(SpaceGroupCommandTest, primitiveCellDoesNotAskFromCommand)
{
  ASSERT_EQ(SpaceGroups::hallSymbol(ZincBlendeHall)[0], 'F');
  // fcc primitive cell (60 degree angles) with a centered space group

  // The menu action asks whether to conventionalize first (here the watcher
  // cancels it): that is the dialog a command must not show.
  buildPrimitiveFcc(ZincBlendeHall);
  QAction* action = actionWithPriority(185); // Fill Unit Cell...
  ASSERT_NE(action, nullptr);
  action->setEnabled(true);
  {
    DialogWatcher watcher;
    action->trigger();
    EXPECT_TRUE(watcher.dialogSeen());
  }
  EXPECT_EQ(atomCount(), 1u);

  buildPrimitiveFcc(ZincBlendeHall);
  bool dialogSeen = false;
  const CommandOutcome out =
    runWatched("fillUnitCell", QVariantMap(), &dialogSeen);
  EXPECT_FALSE(dialogSeen);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  // it filled, and the cell was not touched
  EXPECT_GT(atomCount(), 1u);
  EXPECT_NEAR(m_harness.molecule()->unitCell()->alpha(), M_PI / 3.0, 1e-9);
}

TEST_F(SpaceGroupCommandTest, noPromptWhenDialogsAreSkipped)
{
  SkipDialogs skipDialogs(true);

  // Loading a crystal whose space group is unknown used to open the
  // "Select Space Group" dialog: with dialogs skipped it only does not fill.
  buildNaCl();
  bool dialogSeen = false;
  {
    DialogWatcher watcher;
    m_harness.setPluginMolecule(nullptr);
    m_harness.setPluginMolecule(m_harness.molecule());
    dialogSeen = watcher.dialogSeen();
  }
  EXPECT_FALSE(dialogSeen);
  EXPECT_EQ(atomCount(), 2u);

  // With a known space group it still fills automatically
  buildNaCl(NaClHall);
  m_harness.setPluginMolecule(nullptr);
  m_harness.setPluginMolecule(m_harness.molecule());
  EXPECT_EQ(atomCount(), 27u);

  // A centered space group on what looks like a primitive cell would ask
  // whether to conventionalize: with dialogs skipped, nothing is filled.
  buildPrimitiveFcc(ZincBlendeHall);
  {
    DialogWatcher watcher;
    m_harness.setPluginMolecule(nullptr);
    m_harness.setPluginMolecule(m_harness.molecule());
    dialogSeen = watcher.dialogSeen();
  }
  EXPECT_FALSE(dialogSeen);
  EXPECT_EQ(atomCount(), 1u);
}

TEST_F(SpaceGroupCommandTest, noAutomaticFillWhenCubePresent)
{
  SkipDialogs skipDialogs(true);

  // A known space group would fill without asking, but the fill discards
  // computed data, so a molecule carrying a cube is left as it was read.
  buildNaCl(NaClHall);
  auto* mol = m_harness.molecule();
  Cube* cube = mol->addCube();
  ASSERT_NE(cube, nullptr);
  ASSERT_TRUE(cube->setLimits(Vector3(0.0, 0.0, 0.0), Vector3i(2, 2, 2), 1.0f));
  ASSERT_TRUE(cube->setData(std::vector<float>(8, 1.0f)));

  m_harness.setPluginMolecule(nullptr);
  m_harness.setPluginMolecule(mol);
  EXPECT_EQ(atomCount(), 2u);
  EXPECT_EQ(mol->cubeCount(), 1u);
}

namespace {

// While the "Select Space Group" dialog is open, record the first column of
// the rows it lists, once as opened and once after text is typed.
class SelectDialogWatcher : public DialogWatcher
{
public:
  std::vector<int> initialRows;
  std::vector<int> typedRows;
  QString initialText;

protected:
  void check() override
  {
    QWidget* modal = QApplication::activeModalWidget();
    auto* dialog = qobject_cast<QDialog*>(modal);
    if (dialog == nullptr)
      return;
    m_seen = true;
    auto* view = dialog->findChild<QTableView*>();
    auto* search = dialog->findChild<QLineEdit*>();
    if (view == nullptr || search == nullptr) {
      dialog->reject();
      return;
    }
    auto rowsOf = [view]() {
      std::vector<int> rows;
      QAbstractItemModel* model = view->model();
      for (int i = 0; i < model->rowCount(); ++i)
        rows.push_back(model->index(i, 0).data().toInt());
      return rows;
    };
    initialText = search->text();
    initialRows = rowsOf();
    // typing resumes the normal search over all columns
    search->setText("17");
    typedRows = rowsOf();
    dialog->reject();
  }
};

} // namespace

TEST_F(SpaceGroupCommandTest, selectDialogListsOnlyTheKnownNumber)
{
  buildNaCl();
  QAction* action = actionWithPriority(185); // Fill Unit Cell...
  ASSERT_NE(action, nullptr);
  action->setEnabled(true);

  // Imma (74) has six settings
  m_harness.molecule()->setData(SpaceGroups::internationalNumberKey(), 74);
  {
    SelectDialogWatcher watcher;
    action->trigger();
    EXPECT_TRUE(watcher.dialogSeen());
    EXPECT_EQ(watcher.initialText, QString("74"));
    EXPECT_EQ(watcher.initialRows, std::vector<int>(6, 74));
    // "17" is found anywhere (174, 17, 117, hall symbols...), not only as 74
    EXPECT_GT(watcher.typedRows.size(), 6u);
    EXPECT_NE(watcher.typedRows, watcher.initialRows);
  }
  // canceled: nothing was filled
  EXPECT_EQ(atomCount(), 2u);
  EXPECT_EQ(m_harness.molecule()->hallNumber(), 0);

  // Without a known number, the crystal system search of the cell is used
  buildNaCl();
  action->setEnabled(true);
  {
    SelectDialogWatcher watcher;
    action->trigger();
    EXPECT_TRUE(watcher.dialogSeen());
    // the set of rows is a few dozen cubic groups
    EXPECT_GT(watcher.initialRows.size(), 6u);
  }
  EXPECT_EQ(atomCount(), 2u);
}

TEST_F(SpaceGroupCommandTest, registersDocumentedCommandsAndDescriptions)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(),
            QStringList({ "fillTranslationalCell", "fillUnitCell" }));
  EXPECT_TRUE(registered.value("fillUnitCell").contains("boundary images"));
  EXPECT_TRUE(
    registered.value("fillTranslationalCell").contains("minimal repeat unit"));
}

TEST_F(SpaceGroupCommandTest, rejectsUnknownOptionsAndReturnsAtomCount)
{
  buildNaCl();
  const CommandOutcome badExtra = m_harness.run(
    "fillUnitCell", { { "hallNumber", NaClHall }, { "extra", 1 } });
  EXPECT_TRUE(badExtra.claimed);
  EXPECT_EQ(badExtra.status, CommandStatus::Failed) << describe(badExtra);
  EXPECT_TRUE(badExtra.message.contains("unknown option"))
    << describe(badExtra);
  EXPECT_TRUE(badExtra.clean()) << describe(badExtra);

  const CommandOutcome ok =
    m_harness.run("fillTranslationalCell", { { "hallNumber", NaClHall } });
  EXPECT_TRUE(ok.claimed);
  EXPECT_EQ(ok.status, CommandStatus::Finished) << describe(ok);
  EXPECT_TRUE(ok.clean()) << describe(ok);
  EXPECT_EQ(ok.result.value("atomCount").toInt(), 8);
  EXPECT_FALSE(ok.result.contains("warning"));
}

TEST_F(SpaceGroupCommandTest, reportsWarningForCenteredGroupOnPrimitiveCell)
{
  m_harness.buildEmpty();
  constexpr double sixtyDeg = 60.0 * 3.14159265358979323846 / 180.0;
  m_harness.molecule()->setUnitCell(
    new UnitCell(5.0, 5.0, 5.0, sixtyDeg, sixtyDeg, sixtyDeg));
  m_harness.molecule()->addAtom(30);
  m_harness.molecule()->setAtomPosition3d(0, Vector3(0.0, 0.0, 0.0));

  const CommandOutcome out =
    m_harness.run("fillUnitCell", { { "hallNumber", ZincBlendeHall } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_TRUE(out.result.value("warning").toString().contains("primitive"));
  EXPECT_GT(out.result.value("atomCount").toInt(), 0);
}
