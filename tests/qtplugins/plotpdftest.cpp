/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "plotpdf.h"

#include <avogadro/core/unitcell.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <gtest/gtest.h>

#include <QtCore/QTimer>
#include <QtWidgets/QApplication>
#include <QtWidgets/QDialog>

using Avogadro::Vector3;
using Avogadro::Core::UnitCell;
using Avogadro::QtPlugins::PlotPdf;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;
using Avogadro::QtPluginsTests::MoleculeSnapshot;
using Avogadro::QtPluginsTests::NoMoleculeMessage;

namespace {

class PlotPdfCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    buildCubicCrystal();
    m_harness.attach(&m_plotPdf);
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

  PlotPdf m_plotPdf;
  CommandTestHarness m_harness;
};

} // namespace

TEST_F(PlotPdfCommandTest, registersDocumentedCommands)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(), QStringList({ "showPdfPlot" }));
  EXPECT_TRUE(registered.value("showPdfPlot")
                .contains("options dialog", Qt::CaseInsensitive));
}

TEST_F(PlotPdfCommandTest, noMoleculeFails)
{
  m_harness.setPluginMolecule(nullptr);
  const CommandOutcome out = m_harness.run("showPdfPlot");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_EQ(out.message, QString(NoMoleculeMessage));
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(PlotPdfCommandTest, noUnitCellFails)
{
  m_harness.buildEmpty();
  const CommandOutcome out = m_harness.run("showPdfPlot");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_EQ(out.message, QStringLiteral("The molecule has no unit cell."));
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(PlotPdfCommandTest, rejectsUnknownOption)
{
  const CommandOutcome out =
    m_harness.run("showPdfPlot", { { "unexpected", true } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("unknown option")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(PlotPdfCommandTest, unknownCommandIsNotClaimed)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const char* name : { "notACommand", "ShowPdfPlot" }) {
    const CommandOutcome out = m_harness.run(name);
    EXPECT_FALSE(out.claimed) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

TEST_F(PlotPdfCommandTest, showPdfPlotOpensOptionsDialog)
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

  const CommandOutcome out = m_harness.run("showPdfPlot");
  dismissTimer.stop();

  EXPECT_TRUE(sawModalDialog);
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(m_harness.snapshot(), before);
}
