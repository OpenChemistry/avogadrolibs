/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "plotxrd.h"

#include <avogadro/core/unitcell.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <gtest/gtest.h>

#include <QtCore/QTimer>
#include <QtWidgets/QApplication>
#include <QtWidgets/QDialog>

using Avogadro::Vector3;
using Avogadro::Core::UnitCell;
using Avogadro::QtPlugins::PlotXrd;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;
using Avogadro::QtPluginsTests::MoleculeSnapshot;
using Avogadro::QtPluginsTests::NoMoleculeMessage;

namespace {

class PlotXrdCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    buildCubicCrystal();
    m_harness.attach(&m_plotXrd);
    m_harness.registerCommands();
  }

  void buildCubicCrystal()
  {
    m_harness.buildEmpty();
    auto* mol = m_harness.molecule();
    auto* cell = new UnitCell(Vector3(5.0, 0.0, 0.0), Vector3(0.0, 5.0, 0.0),
                              Vector3(0.0, 0.0, 5.0));
    mol->setUnitCell(cell);
    auto& rw = *mol->undoMolecule();
    rw.addAtom(6).setPosition3d(Vector3(0.0, 0.0, 0.0));
  }

  PlotXrd m_plotXrd;
  CommandTestHarness m_harness;
};

} // namespace

TEST_F(PlotXrdCommandTest, registersDocumentedCommands)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(), QStringList({ "showXrdPlot" }));
  EXPECT_TRUE(registered.value("showXrdPlot")
                .contains("options dialog", Qt::CaseInsensitive));
}

TEST_F(PlotXrdCommandTest, noMoleculeFails)
{
  m_harness.setPluginMolecule(nullptr);
  const CommandOutcome out = m_harness.run("showXrdPlot");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_EQ(out.message, QString(NoMoleculeMessage));
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(PlotXrdCommandTest, noUnitCellFails)
{
  m_harness.buildEmpty();
  const CommandOutcome out = m_harness.run("showXrdPlot");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_EQ(out.message, QStringLiteral("The molecule has no unit cell."));
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(PlotXrdCommandTest, rejectsUnknownOption)
{
  const CommandOutcome out =
    m_harness.run("showXrdPlot", { { "unexpected", true } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("unknown option")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(PlotXrdCommandTest, unknownCommandIsNotClaimed)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const char* name : { "notACommand", "ShowXrdPlot" }) {
    const CommandOutcome out = m_harness.run(name);
    EXPECT_FALSE(out.claimed) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

TEST_F(PlotXrdCommandTest, showXrdPlotOpensOptionsDialog)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  bool sawModalDialog = false;

  QTimer dismissTimer;
  dismissTimer.setInterval(10);
  QObject::connect(&dismissTimer, &QTimer::timeout, [&]() {
    if (auto* dlg = qobject_cast<QDialog*>(QApplication::activeModalWidget())) {
      sawModalDialog = true;
      dismissTimer.stop();
      dlg->reject();
    }
  });
  dismissTimer.start();

  const CommandOutcome out = m_harness.run("showXrdPlot");
  dismissTimer.stop();

  EXPECT_TRUE(sawModalDialog);
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(m_harness.snapshot(), before);
}
