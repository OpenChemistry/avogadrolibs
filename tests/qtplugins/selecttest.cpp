/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "select.h"

#include <avogadro/core/layer.h>
#include <avogadro/core/moleculeinfo.h>
#include <avogadro/qtgui/molecule.h>

#include <gtest/gtest.h>

#include <QtCore/QJsonObject>

#include <vector>

using Avogadro::Index;
using Avogadro::QtPlugins::Select;
using Avogadro::QtPluginsTests::atomList;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;
using Avogadro::QtPluginsTests::MoleculeSnapshot;
using Avogadro::QtPluginsTests::NoMoleculeMessage;

namespace {

// Methanol from CommandTestHarness::buildMethanol(): C0 O1 H2 H3 H4 H5.
class SelectCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_harness.buildMethanol();
    m_harness.attach(&m_select);
    m_harness.registerCommands();
  }

  Select m_select;
  CommandTestHarness m_harness;
};

} // namespace

TEST_F(SelectCommandTest, registersDocumentedCommands)
{
  const QStringList expected = { "selectAll",       "selectNone",
                                 "invertSelection", "selectElement",
                                 "selectBackbone",  "selectSidechains",
                                 "selectWater",     "enlargeSelection",
                                 "shrinkSelection", "createLayerFromSelection",
                                 "selectAtoms" };

  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys().size(), expected.size());
  for (const QString& name : expected)
    EXPECT_TRUE(registered.contains(name)) << name.toStdString();
}

TEST_F(SelectCommandTest, selectElementBySymbol)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  ASSERT_TRUE(before.selectedIndices().empty());

  const CommandOutcome out =
    m_harness.run("selectElement", { { "element", "O" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_FALSE(out.async);
  EXPECT_TRUE(out.clean()) << describe(out);

  const MoleculeSnapshot after = m_harness.snapshot();
  EXPECT_EQ(after.selectedIndices(), std::vector<Index>({ 1 }));
  // Only the selection (and its undo entries) changed.
  const QStringList changed = before.differences(after, false);
  EXPECT_EQ(changed, QStringList({ "selection" }));
  EXPECT_GT(after.undoIndex, before.undoIndex);
}

TEST_F(SelectCommandTest, selectElementByAtomicNumber)
{
  // A JSON number arrives as a qlonglong or double, never an int.
  const CommandOutcome out =
    m_harness.run("selectElement", { { "element", qlonglong(1) } });
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(),
            std::vector<Index>({ 2, 3, 4, 5 }));
}

TEST_F(SelectCommandTest, unknownCommandIsNotClaimed)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  // Nonsense, a case variant, and another plugin's command.
  for (const char* name : { "notACommand", "SelectAll", "measureDistance" }) {
    const CommandOutcome out = m_harness.run(name);
    EXPECT_FALSE(out.claimed) << name;
    EXPECT_EQ(out.status, CommandStatus::NotHandled) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

// Contract: a recognized command with invalid options returns true and
// emits commandFailed(), leaving the molecule untouched.
TEST_F(SelectCommandTest, invalidElementFails)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  // Not "Xx": that is the dummy-atom symbol (Z = 0), which Select accepts
  // by symbol although it rejects 0 as a number.
  const std::vector<QVariantMap> invalid = {
    {},                                // missing key
    { { "element", "Qq" } },           // unknown symbol
    { { "element", qlonglong(0) } },   // atomic number out of range
    { { "element", qlonglong(-6) } },  // negative
    { { "element", qlonglong(999) } }, // past the last element
    { { "element", QVariantList() } }, // wrong type
  };
  for (const QVariantMap& options : invalid) {
    const CommandOutcome out = m_harness.run("selectElement", options);
    const std::string key = options.value("element").toString().toStdString();
    EXPECT_TRUE(out.claimed) << key;
    EXPECT_EQ(out.status, CommandStatus::Failed) << key;
    EXPECT_EQ(out.failedCount, 1) << key;
    EXPECT_FALSE(out.message.isEmpty()) << key;
    EXPECT_TRUE(out.clean()) << key << ": " << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

// Contract (decision 1): with no molecule a recognized command returns true
// and emits commandFailed("No molecule").
TEST_F(SelectCommandTest, noMoleculeFails)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  m_harness.setPluginMolecule(nullptr);
  for (const char* name :
       { "selectAll", "selectElement", "createLayerFromSelection" }) {
    const CommandOutcome out = m_harness.run(name, { { "element", "O" } });
    EXPECT_TRUE(out.claimed) << name;
    EXPECT_EQ(out.status, CommandStatus::Failed) << name;
    EXPECT_EQ(out.message, QString(NoMoleculeMessage)) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

// Every Select command reports the resulting selection as
// commandFinished(result) with result["indices"] (#3077).
TEST_F(SelectCommandTest, resultReportsSelectedIndices)
{
  CommandOutcome out = m_harness.run("selectElement", { { "element", "H" } });
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(out.finishedCount, 1);
  EXPECT_EQ(out.result.value("indices").toList(), QVariantList({ 2, 3, 4, 5 }));

  out = m_harness.run("invertSelection");
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(out.result.value("indices").toList(), QVariantList({ 0, 1 }));

  out = m_harness.run("selectNone");
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.result.contains("indices"));
  EXPECT_TRUE(out.result.value("indices").toList().isEmpty());
}

TEST_F(SelectCommandTest, createLayerFromSelectionUndoRedo)
{
  ASSERT_EQ(m_harness.run("selectElement", { { "element", "O" } }).status,
            CommandStatus::Finished);
  const MoleculeSnapshot selected = m_harness.snapshot();
  ASSERT_EQ(selected.maxLayer, 0u);

  const CommandOutcome out = m_harness.run("createLayerFromSelection");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  const MoleculeSnapshot layered = m_harness.snapshot();
  EXPECT_EQ(layered.maxLayer, 1u);
  EXPECT_EQ(layered.layerIds, std::vector<size_t>({ 0, 1, 0, 0, 0, 0 }));
  // The selection itself is left alone.
  EXPECT_EQ(layered.selectedIndices(), std::vector<Index>({ 1 }));

  QStringList violations = m_harness.undo();
  EXPECT_TRUE(violations.isEmpty()) << violations.join("; ").toStdString();
  EXPECT_EQ(m_harness.snapshot().differences(selected, false), QStringList())
    << "undo should restore the pre-layer molecule";

  violations = m_harness.redo();
  EXPECT_TRUE(violations.isEmpty()) << violations.join("; ").toStdString();
  EXPECT_EQ(m_harness.snapshot().differences(layered), QStringList())
    << "redo should restore the layered molecule, undo position included";
}

// Release plan section 4.2 sequence. Consecutive selection changes merge into
// one undo step (RWMolecule's ModifySelectionCommand), so the three commands
// leave a single step whose undo returns to "nothing selected".
TEST_F(SelectCommandTest, selectAllInvertInvertSequence)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  ASSERT_TRUE(before.selectedIndices().empty());
  const std::vector<Index> all = { 0, 1, 2, 3, 4, 5 };

  CommandOutcome out = m_harness.run("selectAll");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(), all);

  out = m_harness.run("invertSelection");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_TRUE(m_harness.snapshot().selectedIndices().empty());

  out = m_harness.run("invertSelection");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  const MoleculeSnapshot after = m_harness.snapshot();
  EXPECT_EQ(after.selectedIndices(), all);
  EXPECT_EQ(before.differences(after, false), QStringList({ "selection" }));
  EXPECT_EQ(after.undoCount, before.undoCount + 1);

  QStringList violations = m_harness.undo();
  EXPECT_TRUE(violations.isEmpty()) << violations.join("; ").toStdString();
  EXPECT_EQ(m_harness.snapshot().differences(before, false), QStringList());

  violations = m_harness.redo();
  EXPECT_TRUE(violations.isEmpty()) << violations.join("; ").toStdString();
  EXPECT_EQ(m_harness.snapshot().differences(after), QStringList());
}

// Contract (decision 2): a command that changes nothing must not push an
// undo entry. Each case starts from a fresh molecule, so the empty undo stack
// gives a no-op entry nothing to merge into.
TEST_F(SelectCommandTest, noOpSelectionPushesNoUndoEntry)
{
  const std::vector<std::pair<const char*, QVariantMap>> noOps = {
    { "selectNone", {} },                        // nothing selected
    { "selectElement", { { "element", "U" } } }, // valid, no uranium
    { "selectElement", { { "element", qlonglong(92) } } },
  };
  for (const auto& [name, options] : noOps) {
    m_harness.buildMethanol();
    const MoleculeSnapshot before = m_harness.snapshot();
    ASSERT_EQ(before.undoCount, 0);

    const CommandOutcome out = m_harness.run(name, options);
    EXPECT_EQ(out.status, CommandStatus::Finished) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
    EXPECT_EQ(m_harness.snapshot(), before) << name;
  }
}

// createLayerFromSelection puts the layer on the plugin's own molecule,
// making it the active one first if it is not.
TEST_F(SelectCommandTest, createLayerOnInactiveMoleculeActivatesIt)
{
  ASSERT_EQ(m_harness.run("selectElement", { { "element", "O" } }).status,
            CommandStatus::Finished);
  const MoleculeSnapshot selected = m_harness.snapshot();

  // Another window's molecule is active; the plugin still has ours.
  Avogadro::QtGui::Molecule other;
  other.addAtom(6);
  other.addAtom(6);
  m_harness.setActiveLayerMolecule(&other);
  ASSERT_FALSE(m_harness.harnessMoleculeIsActive());

  const CommandOutcome out = m_harness.run("createLayerFromSelection");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  EXPECT_TRUE(m_harness.harnessMoleculeIsActive());
  const MoleculeSnapshot after = m_harness.snapshot();
  EXPECT_EQ(after.maxLayer, 1u);
  EXPECT_EQ(after.layerIds, std::vector<size_t>({ 0, 1, 0, 0, 0, 0 }));
  EXPECT_EQ(other.layer().maxLayer(), 0u);

  // The layer is undone on our molecule, not the other one.
  const QStringList violations = m_harness.undo();
  EXPECT_TRUE(violations.isEmpty()) << violations.join("; ").toStdString();
  EXPECT_EQ(m_harness.snapshot().differences(selected, false), QStringList());
  EXPECT_EQ(other.layer().maxLayer(), 0u);

  m_harness.setActiveLayerMolecule(nullptr);
}

TEST_F(SelectCommandTest, selectAtomsReplaceIsDefault)
{
  ASSERT_EQ(m_harness.run("selectElement", { { "element", "O" } }).status,
            CommandStatus::Finished);
  const CommandOutcome out =
    m_harness.run("selectAtoms", { { "indices", atomList({ 0, 3 }) } });
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(out.result.value("indices").toList(), atomList({ 0, 3 }));
  EXPECT_EQ(m_harness.snapshot().selectedIndices(),
            std::vector<Index>({ 0, 3 }));

  // An empty list under replace clears the selection.
  const CommandOutcome cleared = m_harness.run(
    "selectAtoms", { { "indices", QVariantList() }, { "mode", "replace" } });
  EXPECT_EQ(cleared.status, CommandStatus::Finished) << describe(cleared);
  EXPECT_TRUE(m_harness.snapshot().selectedIndices().empty());
}

TEST_F(SelectCommandTest, selectAtomsAddAndRemove)
{
  ASSERT_EQ(
    m_harness
      .run("selectAtoms", { { "indices", atomList({ 1 }) }, { "mode", "add" } })
      .status,
    CommandStatus::Finished);
  // Adding a duplicate and a new atom; doubles are whole numbers too.
  QVariantList indices = atomList({ 1, 2 });
  indices << 4.0;
  CommandOutcome out =
    m_harness.run("selectAtoms", { { "indices", indices }, { "mode", "add" } });
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(),
            std::vector<Index>({ 1, 2, 4 }));

  out = m_harness.run(
    "selectAtoms", { { "indices", atomList({ 2, 5 }) }, { "mode", "remove" } });
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(out.result.value("indices").toList(), atomList({ 1, 4 }));
  EXPECT_EQ(m_harness.snapshot().selectedIndices(),
            std::vector<Index>({ 1, 4 }));
}

TEST_F(SelectCommandTest, selectAtomsUndoRedo)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  ASSERT_EQ(
    m_harness.run("selectAtoms", { { "indices", atomList({ 0, 1 }) } }).status,
    CommandStatus::Finished);
  const MoleculeSnapshot after = m_harness.snapshot();
  EXPECT_EQ(before.differences(after, false), QStringList({ "selection" }));

  EXPECT_TRUE(m_harness.undo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(before, false), QStringList());
  EXPECT_TRUE(m_harness.redo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(after), QStringList());
}

TEST_F(SelectCommandTest, selectAtomsNoOpPushesNoUndoEntry)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const char* mode : { "replace", "remove" }) {
    const CommandOutcome out = m_harness.run(
      "selectAtoms", { { "indices", QVariantList() }, { "mode", mode } });
    EXPECT_EQ(out.status, CommandStatus::Finished) << mode;
    EXPECT_EQ(m_harness.snapshot(), before) << mode;
  }
}

TEST_F(SelectCommandTest, selectAtomsInvalidOptionsFail)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  const std::vector<QVariantMap> invalid = {
    {},                                                     // missing
    { { "indices", "0,1" } },                               // not a list
    { { "indices", 3 } },                                   // not a list
    { { "indices", QVariantList{ "a" } } },                 // non-numeric entry
    { { "indices", QVariantList{ 1.5 } } },                 // non-integer entry
    { { "indices", QVariantList{ QVariant() } } },          // null entry
    { { "indices", atomList({ -1 }) } },                    // negative
    { { "indices", atomList({ 6 }) } },                     // out of range
    { { "indices", atomList({ 0, 1000000000000LL }) } },    // far out of range
    { { "indices", atomList({ 0, 1 }) }, { "mode", "x" } }, // bad mode
    { { "indices", atomList({ 0, 1 }) }, { "mode", 1 } },   // bad mode type
  };
  for (const QVariantMap& options : invalid) {
    const CommandOutcome out = m_harness.run("selectAtoms", options);
    EXPECT_TRUE(out.claimed);
    EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
    EXPECT_FALSE(out.message.isEmpty());
    EXPECT_TRUE(out.clean()) << describe(out);
  }
  // A bad entry after good ones must not leave a partial selection.
  const CommandOutcome partial =
    m_harness.run("selectAtoms", { { "indices", atomList({ 0, 1, 99 }) } });
  EXPECT_EQ(partial.status, CommandStatus::Failed);
  EXPECT_EQ(m_harness.snapshot(), before);
}

TEST_F(SelectCommandTest, selectAtomsNoMoleculeFails)
{
  m_harness.setPluginMolecule(nullptr);
  const CommandOutcome out =
    m_harness.run("selectAtoms", { { "indices", atomList({ 0 }) } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed);
  EXPECT_EQ(out.message, QString(NoMoleculeMessage));
}

// ---- CommandRegistry integration -----------------------------------------

TEST_F(SelectCommandTest, unknownOptionIsRejected)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  const CommandOutcome out = m_harness.run(
    "selectAtoms", { { "atoms", atomList({ 0 }) }, { "mod", "add" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_EQ(out.failedCount, 1);
  EXPECT_NE(out.message.indexOf("mod"), -1) << out.message.toStdString();
  EXPECT_TRUE(out.clean()) << describe(out);

  const CommandOutcome all = m_harness.run("selectAll", { { "foo", 1 } });
  EXPECT_EQ(all.status, CommandStatus::Failed) << describe(all);
  EXPECT_EQ(m_harness.snapshot(), before);
}

TEST_F(SelectCommandTest, atomsAndIndicesAlias)
{
  CommandOutcome out =
    m_harness.run("selectAtoms", { { "atoms", atomList({ 0, 3 }) } });
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(),
            std::vector<Index>({ 0, 3 }));
  // The result carries the same data under both keys.
  EXPECT_EQ(out.result.value("atoms").toList(), atomList({ 0, 3 }));
  EXPECT_EQ(out.result.value("indices").toList(), atomList({ 0, 3 }));

  out = m_harness.run("selectAtoms", { { "indices", atomList({ 2 }) } });
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(), std::vector<Index>({ 2 }));

  const MoleculeSnapshot before = m_harness.snapshot();
  out = m_harness.run("selectAtoms", { { "atoms", atomList({ 0 }) },
                                       { "indices", atomList({ 1 }) } });
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_EQ(m_harness.snapshot(), before);
}

TEST_F(SelectCommandTest, commandSchema)
{
  const QJsonObject schema = m_select.commandSchema("selectAtoms");
  ASSERT_FALSE(schema.isEmpty());
  const QJsonObject props = schema["properties"].toObject();
  EXPECT_TRUE(props.contains("atoms"));
  EXPECT_TRUE(props.contains("mode"));
  EXPECT_TRUE(props["indices"].toObject()["deprecated"].toBool());
  EXPECT_FALSE(schema["additionalProperties"].toBool(true));
  EXPECT_FALSE(schema["x-avogadro-async"].toBool(true));
  EXPECT_TRUE(schema["x-avogadro-needs-molecule"].toBool(false));

  EXPECT_TRUE(m_select.commandSchema("notACommand").isEmpty());
  EXPECT_TRUE(m_select.commandSchema("").isEmpty());
}

TEST_F(SelectCommandTest, defaultRegisterCommandsEmitsEveryCommand)
{
  QStringList seen;
  QObject::connect(&m_select, &Select::registerCommand,
                   [&seen](QString name, QString description) {
                     EXPECT_FALSE(description.isEmpty());
                     seen << name;
                   });
  m_select.registerCommands();
  // In registration order.
  EXPECT_EQ(seen,
            QStringList({ "selectAll", "selectNone", "invertSelection",
                          "selectElement", "selectBackbone", "selectSidechains",
                          "selectWater", "enlargeSelection", "shrinkSelection",
                          "createLayerFromSelection", "selectAtoms" }));
}

TEST_F(SelectCommandTest, noMoleculeFailsCleanlyForAtoms)
{
  m_harness.setPluginMolecule(nullptr);
  for (const char* name : { "selectAtoms", "selectNone", "selectWater" }) {
    const CommandOutcome out = m_harness.run(name, {});
    EXPECT_TRUE(out.claimed) << name;
    EXPECT_EQ(out.status, CommandStatus::Failed) << name;
    EXPECT_EQ(out.failedCount, 1) << name;
    EXPECT_TRUE(out.clean()) << describe(out);
  }
}

TEST_F(SelectCommandTest, selectElementAccepts)
{
  for (const QVariant& value :
       { QVariant("C"), QVariant(6), QVariant("6"), QVariant(6.0) }) {
    m_harness.buildMethanol();
    const CommandOutcome out =
      m_harness.run("selectElement", { { "element", value } });
    EXPECT_EQ(out.status, CommandStatus::Finished)
      << value.toString().toStdString() << ": " << describe(out);
    EXPECT_EQ(m_harness.snapshot().selectedIndices(),
              std::vector<Index>({ 0 }));
  }
}

TEST_F(SelectCommandTest, selectElementRejects)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const QVariant& value :
       { QVariant("nan"), QVariant(0), QVariant(200), QVariant(true) }) {
    const CommandOutcome out =
      m_harness.run("selectElement", { { "element", value } });
    EXPECT_EQ(out.status, CommandStatus::Failed)
      << value.toString().toStdString() << ": " << describe(out);
    EXPECT_EQ(out.failedCount, 1);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

// Atoms on a hidden layer are not picked up by selection commands, and an atom
// that was already selected when its layer was hidden keeps its state.
TEST_F(SelectCommandTest, hiddenLayerIsSkipped)
{
  // Hide the two hydrogens 4 and 5 (layer 1).
  auto* mol = m_harness.molecule();
  mol->setLayer(4, 1);
  mol->setLayer(5, 1);
  mol->layerInfo()->visible = { true, false };
  const std::vector<Index> visible = { 0, 1, 2, 3 };

  CommandOutcome out = m_harness.run("selectAll");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(), visible);

  out = m_harness.run("invertSelection");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(m_harness.snapshot().selectedIndices().empty());

  out = m_harness.run("selectElement", { { "element", "H" } });
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(),
            std::vector<Index>({ 2, 3 }));

  out = m_harness.run("selectAtoms", { { "indices", atomList({ 0, 4, 5 }) } });
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(), std::vector<Index>({ 0 }));

  // Hiding a layer does not change what is selected in it: atom 5 stays
  // selected through select-all and invert.
  mol->layerInfo()->visible = { true, true };
  ASSERT_EQ(
    m_harness.run("selectAtoms", { { "indices", atomList({ 5 }) } }).status,
    CommandStatus::Finished);
  mol->layerInfo()->visible = { true, false };
  out = m_harness.run("selectAll");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(m_harness.snapshot().selectedIndices(),
            std::vector<Index>({ 0, 1, 2, 3, 5 }));
  out = m_harness.run("invertSelection");
  EXPECT_EQ(m_harness.snapshot().selectedIndices(), std::vector<Index>({ 5 }));
}
