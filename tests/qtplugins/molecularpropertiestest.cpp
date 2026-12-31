/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "molecularproperties.h"

#include <gtest/gtest.h>

#include <QtWidgets/QDialog>
#include <QtWidgets/QWidget>

using Avogadro::QtPlugins::MolecularProperties;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;
using Avogadro::QtPluginsTests::MoleculeSnapshot;
using Avogadro::QtPluginsTests::NoMoleculeMessage;

namespace {

class MolecularPropertiesCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_plugin = new MolecularProperties(&m_parent);
    // An empty molecule exercises showDialog() and MolecularModel without
    // triggering a PubChem network lookup in updateName().
    m_harness.buildEmpty();
    m_harness.attach(m_plugin);
    m_harness.registerCommands();
  }

  QWidget m_parent;
  MolecularProperties* m_plugin = nullptr;
  CommandTestHarness m_harness;
};

} // namespace

TEST_F(MolecularPropertiesCommandTest, registersDocumentedCommands)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(), QStringList({ "showMolecularProperties" }));
  EXPECT_TRUE(registered.value("showMolecularProperties").contains("PubChem"));
}

TEST_F(MolecularPropertiesCommandTest, noMoleculeFails)
{
  m_harness.setPluginMolecule(nullptr);
  const CommandOutcome out = m_harness.run("showMolecularProperties");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_EQ(out.message, QString(NoMoleculeMessage));
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(m_parent.findChild<QDialog*>(), nullptr);
}

TEST_F(MolecularPropertiesCommandTest, rejectsUnknownOption)
{
  const CommandOutcome out =
    m_harness.run("showMolecularProperties", { { "unexpected", true } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("unknown option")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(m_parent.findChild<QDialog*>(), nullptr);
}

TEST_F(MolecularPropertiesCommandTest, unknownCommandIsNotClaimed)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const char* name : { "notACommand", "ShowMolecularProperties" }) {
    const CommandOutcome out = m_harness.run(name);
    EXPECT_FALSE(out.claimed) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

TEST_F(MolecularPropertiesCommandTest, showMolecularPropertiesOpensDialog)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  const CommandOutcome out = m_harness.run("showMolecularProperties");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  QDialog* dialog = m_parent.findChild<QDialog*>();
  ASSERT_NE(dialog, nullptr);
  EXPECT_TRUE(dialog->isVisible());
  EXPECT_EQ(m_harness.snapshot(), before);
}
