/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "autoopt.h"
#include "csvrthermostat.h"

#include <avogadro/calc/energymanager.h>
#include <avogadro/calc/lennardjones.h>
#include <avogadro/qtgui/molecule.h>

#include <atomic>

#include <QComboBox>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QKeyEvent>
#include <QPushButton>
#include <QThread>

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

// Put @p atoms on a locked layer.
void lockAtoms(Molecule& mol, const std::vector<Avogadro::Index>& atoms)
{
  for (Avogadro::Index atom : atoms)
    mol.setLayer(atom, 1);
  mol.layerInfo()->visible = { true, true };
  mol.layerInfo()->locked = { false, true };
}
} // namespace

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

// Locked-layer atoms are frozen: the optimizer moves the rest and leaves
// them at exactly their starting coordinates.
TEST(AutoOptLockedTest, LockedAtomsStayExactlyFixedWhileOthersMove)
{
  Molecule mol;
  mol.addAtom(8).setPosition3d(Vector3(0.0, 0.0, 0.0));
  mol.addAtom(1).setPosition3d(Vector3(1.3, 0.0, 0.0));
  mol.addAtom(1).setPosition3d(Vector3(-0.3, 1.2, 0.2));
  mol.addBond(0, 1, 1);
  mol.addBond(0, 2, 1);
  lockAtoms(mol, { 0, 1 });
  const Vector3 oxygen = mol.atomPosition3d(0);
  const Vector3 lockedH = mol.atomPosition3d(1);
  const Vector3 freeH = mol.atomPosition3d(2);

  AutoOpt tool;
  tool.setMolecule(&mol);
  ASSERT_TRUE(tool.handleCommand("startAutoOptimize", { { "method", "UFF" } }));

  QElapsedTimer timer;
  timer.start();
  while (mol.atomPosition3d(2) == freeH && timer.elapsed() < 20000) {
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    QThread::msleep(5);
  }
  // Let a few more steps through so a late write to a locked atom shows up.
  for (int i = 0; i < 20; ++i) {
    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    QThread::msleep(5);
  }
  tool.stop();

  EXPECT_NE(mol.atomPosition3d(2), freeH);
  EXPECT_EQ(mol.atomPosition3d(0), oxygen);
  EXPECT_EQ(mol.atomPosition3d(1), lockedH);
}

// The arrow keys translate the selected atoms. When every one is locked
// nothing moves, so no Modified change goes out, but the key is still
// handled.
TEST(AutoOptLockedTest, KeyTranslateEmitsModifiedOnlyWhenSomethingMoved)
{
  Molecule mol;
  mol.addAtom(6).setPosition3d(Vector3(0.0, 0.0, 0.0));
  mol.addAtom(6).setPosition3d(Vector3(1.5, 0.0, 0.0));
  mol.addAtom(6).setPosition3d(Vector3(3.0, 0.0, 0.0));
  lockAtoms(mol, { 0, 1 });
  mol.setAtomSelected(0, true);
  mol.setAtomSelected(1, true);

  unsigned int modified = 0;
  QObject::connect(&mol, &Molecule::changed, [&modified](unsigned int c) {
    if (c & Molecule::Modified)
      ++modified;
  });

  AutoOpt tool;
  tool.setMolecule(&mol);

  QKeyEvent locked(QEvent::KeyPress, Qt::Key_Right, Qt::NoModifier);
  locked.ignore();
  tool.keyPressEvent(&locked);
  EXPECT_TRUE(locked.isAccepted());
  EXPECT_EQ(modified, 0u);
  EXPECT_EQ(mol.atomPosition3d(0), Vector3(0.0, 0.0, 0.0));
  EXPECT_EQ(mol.atomPosition3d(1), Vector3(1.5, 0.0, 0.0));

  // With an unlocked atom selected it moves and the change is announced.
  mol.setAtomSelected(2, true);
  QKeyEvent unlocked(QEvent::KeyPress, Qt::Key_Right, Qt::NoModifier);
  unlocked.ignore();
  tool.keyPressEvent(&unlocked);
  EXPECT_TRUE(unlocked.isAccepted());
  EXPECT_EQ(modified, 1u);
  EXPECT_GT(mol.atomPosition3d(2).x(), 3.0);
  EXPECT_EQ(mol.atomPosition3d(1), Vector3(1.5, 0.0, 0.0));

  // An unhandled key is ignored and announces nothing.
  QKeyEvent other(QEvent::KeyPress, Qt::Key_Q, Qt::NoModifier);
  other.accept();
  tool.keyPressEvent(&other);
  EXPECT_FALSE(other.isAccepted());
  EXPECT_EQ(modified, 1u);
}
