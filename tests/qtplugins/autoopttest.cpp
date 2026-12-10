/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "autoopt.h"
#include "csvrthermostat.h"

#include <avogadro/calc/energymanager.h>
#include <avogadro/calc/lennardjones.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <atomic>

#include <QComboBox>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QPushButton>
#include <QSignalSpy>
#include <QUndoStack>

#include <gtest/gtest.h>

using Avogadro::Vector3;
using Avogadro::QtGui::Molecule;
using Avogadro::QtPlugins::AutoOpt;

namespace {
std::atomic<int> liveCalculators{ 0 };

class TrackedCalculator : public Avogadro::Calc::LennardJones
{
public:
  TrackedCalculator() { ++liveCalculators; }
  ~TrackedCalculator() override { --liveCalculators; }
  TrackedCalculator* newInstance() const override
  {
    return new TrackedCalculator;
  }
  std::string identifier() const override { return "AutoOptLifetimeTest"; }
};

class AutoOptCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    molecule.addAtom(6).setPosition3d(Vector3::Zero());
    tool.setMolecule(&molecule);
  }

  Molecule molecule;
  AutoOpt tool;
};

// A slightly distorted ethane that UFF can type, so a run keeps moving atoms.
class AutoOptEthaneTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    molecule.addAtom(6).setPosition3d(Vector3(0.0, 0.0, 0.0));
    molecule.addAtom(6).setPosition3d(Vector3(1.7, 0.0, 0.0));
    const double h[6][3] = { { -0.4, 1.0, 0.1 },  { -0.4, -0.5, 0.9 },
                             { -0.3, -0.5, -1.0 }, { 2.1, 1.0, 0.2 },
                             { 2.1, -0.6, 0.9 },   { 2.0, -0.4, -1.0 } };
    for (int i = 0; i < 6; ++i) {
      molecule.addAtom(1).setPosition3d(Vector3(h[i][0], h[i][1], h[i][2]));
      molecule.addBond(i < 3 ? 0 : 1, 2 + i, 1);
    }
    molecule.addBond(0, 1, 1);
    tool.setMolecule(&molecule);
  }

  // Pump the event loop until @p steps position updates have landed.
  bool waitForSteps(int steps)
  {
    int seen = 0;
    auto connection = QObject::connect(
      &molecule, &Molecule::changed, [&seen](unsigned int changes) {
        if (changes & Molecule::Moved)
          ++seen;
      });
    QElapsedTimer timer;
    timer.start();
    while (seen < steps && timer.elapsed() < 5000)
      QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    QObject::disconnect(connection);
    return seen >= steps;
  }

  Molecule molecule;
  AutoOpt tool;
};
} // namespace

TEST_F(AutoOptEthaneTest, registersCommands)
{
  QSignalSpy spy(&tool, &AutoOpt::registerCommand);
  tool.registerCommands();
  QStringList names;
  for (const auto& args : spy)
    names << args.at(0).toString();
  EXPECT_TRUE(names.contains("startAutoOptimize"));
  EXPECT_TRUE(names.contains("stopAutoOptimize"));
}

TEST_F(AutoOptEthaneTest, runKeepsMergingAfterInteractiveCleared)
{
  auto* undoMol = molecule.undoMolecule();
  ASSERT_TRUE(tool.handleCommand("startAutoOptimize", { { "method", "UFF" } }));
  ASSERT_TRUE(waitForSteps(3));
  // What a mouse release on an atom does while the run is going.
  undoMol->setInteractive(false);
  ASSERT_TRUE(waitForSteps(15));
  tool.stop();

  ASSERT_EQ(undoMol->undoStack().count(), 1);
  // Opening step plus the merged updates; it must not grow per step.
  EXPECT_LT(undoMol->undoStack().command(0)->childCount(), 5);
}

TEST_F(AutoOptEthaneTest, positionOnlyChangeDoesNotRestartRun)
{
  ASSERT_TRUE(tool.handleCommand("startAutoOptimize", { { "method", "UFF" } }));
  ASSERT_TRUE(waitForSteps(2));
  QSignalSpy spy(&tool, &AutoOpt::runningChanged);
  // A drag while running reports Atoms | Moved; that must not stop/start.
  molecule.emitChanged(Molecule::Atoms | Molecule::Moved);
  EXPECT_EQ(spy.count(), 0);
  EXPECT_TRUE(tool.running());
  // A topology change still restarts it.
  molecule.emitChanged(Molecule::Atoms | Molecule::Modified);
  EXPECT_GT(spy.count(), 0);
  tool.stop();
}

TEST_F(AutoOptCommandTest, buttonTracksRunningState)
{
  auto* button = tool.toolWidget()->findChild<QPushButton*>("startStopButton");
  ASSERT_NE(button, nullptr);
  EXPECT_EQ(button->text(), "Start");
  ASSERT_TRUE(tool.handleCommand("startAutoOptimize", { { "method", "UFF" } }));
  EXPECT_EQ(button->text(), "Stop");
  EXPECT_TRUE(tool.handleCommand("stopAutoOptimize", {}));
  EXPECT_EQ(button->text(), "Start");
}

TEST_F(AutoOptCommandTest, widgetCreatedWhileRunningShowsStop)
{
  ASSERT_TRUE(tool.handleCommand("startAutoOptimize", { { "method", "UFF" } }));
  auto* button = tool.toolWidget()->findChild<QPushButton*>("startStopButton");
  ASSERT_NE(button, nullptr);
  EXPECT_EQ(button->text(), "Stop");
  tool.stop();
  EXPECT_EQ(button->text(), "Start");
}

TEST_F(AutoOptCommandTest, commandMethodIsNotOverwrittenByWidget)
{
  auto* methods = tool.toolWidget()->findChild<QComboBox*>("methodComboBox");
  ASSERT_NE(methods, nullptr);
  // An empty menu selection must not replace the valid command method.
  methods->setCurrentIndex(-1);
  ASSERT_TRUE(tool.handleCommand("startAutoOptimize", { { "method", "UFF" } }));
  EXPECT_TRUE(tool.running());
  tool.stop();
}

TEST_F(AutoOptCommandTest, rejectedStartLeavesButtonStopped)
{
  auto* button = tool.toolWidget()->findChild<QPushButton*>("startStopButton");
  ASSERT_NE(button, nullptr);
  molecule.clearAtoms();
  tool.start();
  EXPECT_FALSE(tool.running());
  EXPECT_EQ(button->text(), "Start");
}

TEST_F(AutoOptCommandTest, immediateStopReleasesCalculator)
{
  ASSERT_TRUE(
    Avogadro::Calc::EnergyManager::registerModel(new TrackedCalculator));
  for (int i = 0; i < 50; ++i) {
    EXPECT_TRUE(tool.handleCommand("startAutoOptimize",
                                   { { "method", "AutoOptLifetimeTest" } }));
    // Do not wait for the worker's initialization event before stopping it.
    tool.stop();
    EXPECT_EQ(liveCalculators.load(), 1) << "restart " << i;
  }
  EXPECT_TRUE(
    Avogadro::Calc::EnergyManager::unregisterModel("AutoOptLifetimeTest"));
  EXPECT_EQ(liveCalculators.load(), 0);
}

TEST(AutoOptVelocityTest, MaskedCoordinatesAreExactlyZero)
{
  using Avogadro::QtPlugins::CSVRThermostat;
  constexpr int atoms = 40;
  Eigen::VectorXd masses = Eigen::VectorXd::Constant(3 * atoms, 12.0);
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(3 * atoms);
  int active = 0;
  for (int i = 0; i < atoms; ++i) {
    if (i % 4 == 0)
      mask.segment<3>(3 * i).setZero();
    else
      ++active;
  }
  CSVRThermostat thermostat(300.0);
  thermostat.setDegreesOfFreedom(3 * active - 3);

  Eigen::VectorXd velocities;
  Avogadro::QtPlugins::initializeActiveVelocities(thermostat, mask, masses,
                                                  velocities);
  ASSERT_EQ(velocities.size(), 3 * atoms);
  for (int i = 0; i < atoms; ++i) {
    if (i % 4 == 0)
      EXPECT_EQ(velocities.segment<3>(3 * i).squaredNorm(), 0.0);
  }
  // The masked atoms are zero, so the whole vector holds the active kinetic
  // energy and sits at the target.
  EXPECT_NEAR(thermostat.compute_temperature(velocities, masses), 300.0, 1e-6);
}

TEST(AutoOptVelocityTest, EmptyAndFullyMaskedGiveZeroVelocities)
{
  using Avogadro::QtPlugins::CSVRThermostat;
  CSVRThermostat thermostat(300.0);
  Eigen::VectorXd velocities = Eigen::VectorXd::Ones(3);
  Avogadro::QtPlugins::initializeActiveVelocities(
    thermostat, Eigen::VectorXd(), Eigen::VectorXd(), velocities);
  EXPECT_EQ(velocities.size(), 0);

  Eigen::VectorXd masses = Eigen::VectorXd::Constant(6, 12.0);
  Avogadro::QtPlugins::initializeActiveVelocities(
    thermostat, Eigen::VectorXd::Zero(6), masses, velocities);
  EXPECT_EQ(velocities.size(), 6);
  EXPECT_EQ(velocities.squaredNorm(), 0.0);
}
