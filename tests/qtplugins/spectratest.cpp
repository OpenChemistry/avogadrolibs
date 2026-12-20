/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "spectra.h"

#include <avogadro/core/array.h>
#include <avogadro/core/matrix.h>

#include <QtWidgets/QDialog>
#include <QtWidgets/QWidget>

#include <gtest/gtest.h>

using Avogadro::MatrixX;
using Avogadro::Core::Array;
using Avogadro::QtPlugins::Spectra;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;

namespace {

class SpectraCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_harness.buildEmpty();
    m_harness.attach(&m_spectra);
    m_harness.registerCommands();
  }

  void hideDialog()
  {
    if (auto* dlg = m_parent.findChild<QDialog*>())
      dlg->hide();
  }

  QWidget m_parent;
  Spectra m_spectra{ &m_parent };
  CommandTestHarness m_harness;
};

} // namespace

TEST_F(SpectraCommandTest, registersDocumentedCommands)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(), QStringList({ "showSpectra" }));
  EXPECT_EQ(registered.value("showSpectra"),
            QStringLiteral("Open spectra dialog."));
}

TEST_F(SpectraCommandTest, unknownCommandIsNotClaimed)
{
  for (const char* name : { "notACommand", "SHOWSPECTRA" }) {
    const CommandOutcome out = m_harness.run(name);
    EXPECT_FALSE(out.claimed) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
}

TEST_F(SpectraCommandTest, rejectsUnknownOptions)
{
  const CommandOutcome out = m_harness.run("showSpectra", { { "extra", 1 } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("unknown option")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(SpectraCommandTest, noMoleculeFails)
{
  m_harness.setPluginMolecule(nullptr);
  const CommandOutcome out = m_harness.run("showSpectra");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(SpectraCommandTest, failsWithoutSpectraData)
{
  const CommandOutcome out = m_harness.run("showSpectra");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("no spectra data")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(SpectraCommandTest, opensDialogWithVibrationalSpectra)
{
  auto* mol = m_harness.molecule();
  mol->addAtom(6);
  mol->addAtom(8);

  Array<double> freqs;
  freqs.push_back(1200.0);
  freqs.push_back(2100.0);
  Array<double> ir;
  ir.push_back(50.0);
  ir.push_back(100.0);
  mol->setVibrationFrequencies(freqs);
  mol->setVibrationIRIntensities(ir);

  const CommandOutcome out = m_harness.run("showSpectra");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  auto* dlg = m_parent.findChild<QDialog*>();
  ASSERT_NE(dlg, nullptr);
  EXPECT_TRUE(dlg->isVisible());
  hideDialog();
}

TEST_F(SpectraCommandTest, opensDialogWithNamedSpectra)
{
  auto* mol = m_harness.molecule();
  mol->addAtom(6);

  MatrixX data(2, 2);
  data(0, 0) = 250.0;
  data(0, 1) = 0.5;
  data(1, 0) = 320.0;
  data(1, 1) = 1.0;
  mol->setSpectra("Electronic", data);

  const CommandOutcome out = m_harness.run("showSpectra");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  auto* dlg = m_parent.findChild<QDialog*>();
  ASSERT_NE(dlg, nullptr);
  EXPECT_TRUE(dlg->isVisible());
  hideDialog();
}
