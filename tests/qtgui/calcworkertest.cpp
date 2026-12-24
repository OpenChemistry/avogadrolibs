/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/calc/energymanager.h>
#include <avogadro/calc/energyoptimizer.h>
#include <avogadro/calc/internalpreconditioner.h>
#include <avogadro/calc/lennardjones.h>
#include <avogadro/calc/uff.h>
#include <avogadro/core/constraint.h>
#include <avogadro/core/molecule.h>
#include <avogadro/qtgui/calcworker.h>

#include <QCoreApplication>
#include <QSignalSpy>
#include <QThread>
#include <QTimer>

using Avogadro::Real;
using Avogadro::Calc::EnergyCalculator;
using Avogadro::Calc::LennardJones;
using Avogadro::Calc::OptimizationOptions;
using Avogadro::Core::Molecule;
using Avogadro::QtGui::CalcWorker;

namespace {

// Build a simple H2 molecule for testing
Molecule buildH2()
{
  Molecule mol;
  mol.addAtom(1);
  mol.addAtom(1);
  mol.setAtomPosition3d(0, Avogadro::Vector3(0.0, 0.0, 0.0));
  mol.setAtomPosition3d(1, Avogadro::Vector3(0.0, 0.0, 1.5));
  mol.addBond(0, 1);
  return mol;
}

// Helper: spin the Qt event loop until a QSignalSpy has at least one signal
// or a timeout is reached. Returns true if signal was received.
bool waitForSignal(QSignalSpy& spy, int timeoutMs = 5000)
{
  if (spy.count() > 0)
    return true;
  return spy.wait(timeoutMs);
}

// An energy model with a constant energy and a constant, non-zero gradient:
// the line search can never lower the energy, so the optimizer reports a stall
// after a few iterations, as it does at the noise floor of a real model.
class FlatEnergy : public EnergyCalculator
{
public:
  EnergyCalculator* newInstance() const override { return new FlatEnergy; }
  std::string identifier() const override { return "FlatEnergy"; }
  std::string name() const override { return "FlatEnergy"; }
  std::string description() const override { return "Test energy"; }
  Molecule::ElementMask elements() const override
  {
    return Molecule::ElementMask();
  }
  void setMolecule(Molecule*) override {}
  Real value(const Eigen::VectorXd&) override { return 1.0; }
  void gradient(const Eigen::VectorXd& x, Eigen::VectorXd& grad) override
  {
    grad = Eigen::VectorXd::Ones(x.size());
  }
};

} // namespace

TEST(CalcWorkerTest, evaluateEnergy)
{
  Molecule mol = buildH2();

  auto* calc = new LennardJones();
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(6);

  auto* thread = new QThread;
  auto* worker = new CalcWorker;
  worker->moveToThread(thread);
  QObject::connect(thread, &QThread::finished, worker, &QObject::deleteLater);
  QObject::connect(thread, &QThread::finished, thread, &QObject::deleteLater);
  thread->start();

  QSignalSpy readySpy(worker, &CalcWorker::calculatorReady);
  QSignalSpy evalSpy(worker, &CalcWorker::evaluateFinished);

  QMetaObject::invokeMethod(worker, "initCalculator", Qt::QueuedConnection,
                            Q_ARG(Avogadro::Calc::EnergyCalculator*, calc),
                            Q_ARG(Avogadro::Core::Molecule, mol),
                            Q_ARG(Eigen::VectorXd, mask),
                            Q_ARG(std::vector<Avogadro::Core::Constraint>,
                                  std::vector<Avogadro::Core::Constraint>()));

  ASSERT_TRUE(waitForSignal(readySpy));

  // Get positions as a flat vector
  Eigen::VectorXd positions(6);
  positions << 0.0, 0.0, 0.0, 0.0, 0.0, 1.5;

  QMetaObject::invokeMethod(worker, "runEvaluate", Qt::QueuedConnection,
                            Q_ARG(Eigen::VectorXd, positions),
                            Q_ARG(bool, false));

  ASSERT_TRUE(waitForSignal(evalSpy));

  // Check we got a finite energy
  QList<QVariant> args = evalSpy.takeFirst();
  double energy = args.at(1).toDouble();
  EXPECT_TRUE(std::isfinite(energy));

  thread->quit();
  thread->wait(2000);
}

TEST(CalcWorkerTest, evaluateGradient)
{
  Molecule mol = buildH2();

  auto* calc = new LennardJones();
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(6);

  auto* thread = new QThread;
  auto* worker = new CalcWorker;
  worker->moveToThread(thread);
  QObject::connect(thread, &QThread::finished, worker, &QObject::deleteLater);
  QObject::connect(thread, &QThread::finished, thread, &QObject::deleteLater);
  thread->start();

  QSignalSpy readySpy(worker, &CalcWorker::calculatorReady);
  QSignalSpy evalSpy(worker, &CalcWorker::evaluateFinished);

  QMetaObject::invokeMethod(worker, "initCalculator", Qt::QueuedConnection,
                            Q_ARG(Avogadro::Calc::EnergyCalculator*, calc),
                            Q_ARG(Avogadro::Core::Molecule, mol),
                            Q_ARG(Eigen::VectorXd, mask),
                            Q_ARG(std::vector<Avogadro::Core::Constraint>,
                                  std::vector<Avogadro::Core::Constraint>()));

  ASSERT_TRUE(waitForSignal(readySpy));

  Eigen::VectorXd positions(6);
  positions << 0.0, 0.0, 0.0, 0.0, 0.0, 1.5;

  QMetaObject::invokeMethod(worker, "runGradient", Qt::QueuedConnection,
                            Q_ARG(Eigen::VectorXd, positions));

  ASSERT_TRUE(waitForSignal(evalSpy));

  QList<QVariant> args = evalSpy.takeFirst();
  auto gradient = args.at(0).value<Eigen::VectorXd>();
  double energy = args.at(1).toDouble();

  EXPECT_TRUE(std::isfinite(energy));
  EXPECT_EQ(gradient.size(), 6);
  EXPECT_TRUE(gradient.allFinite());
  // Gradient should be non-zero for a non-equilibrium geometry
  EXPECT_GT(gradient.norm(), 0.0);

  thread->quit();
  thread->wait(2000);
}

TEST(CalcWorkerTest, optimizeChunk)
{
  Molecule mol = buildH2();

  auto* calc = new LennardJones();
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(6);

  auto* thread = new QThread;
  auto* worker = new CalcWorker;
  worker->moveToThread(thread);
  QObject::connect(thread, &QThread::finished, worker, &QObject::deleteLater);
  QObject::connect(thread, &QThread::finished, thread, &QObject::deleteLater);
  thread->start();

  QSignalSpy readySpy(worker, &CalcWorker::calculatorReady);
  QSignalSpy optSpy(worker, &CalcWorker::optimizeFinished);

  QMetaObject::invokeMethod(worker, "initCalculator", Qt::QueuedConnection,
                            Q_ARG(Avogadro::Calc::EnergyCalculator*, calc),
                            Q_ARG(Avogadro::Core::Molecule, mol),
                            Q_ARG(Eigen::VectorXd, mask),
                            Q_ARG(std::vector<Avogadro::Core::Constraint>,
                                  std::vector<Avogadro::Core::Constraint>()));

  ASSERT_TRUE(waitForSignal(readySpy));

  Eigen::VectorXd positions(6);
  positions << 0.0, 0.0, 0.0, 0.0, 0.0, 1.5;

  // Compute initial energy for comparison
  LennardJones lj;
  lj.setMolecule(&mol);
  double initialEnergy = lj.value(positions);

  OptimizationOptions options;
  options.chunkIterations = 5;

  QMetaObject::invokeMethod(
    worker, "runOptimizeChunk", Qt::QueuedConnection,
    Q_ARG(Eigen::VectorXd, positions),
    Q_ARG(Avogadro::Calc::OptimizationOptions, options));

  ASSERT_TRUE(waitForSignal(optSpy));

  QList<QVariant> args = optSpy.takeFirst();
  auto newPositions = args.at(0).value<Eigen::VectorXd>();
  auto gradient = args.at(1).value<Eigen::VectorXd>();
  double energy = args.at(2).toDouble();
  // The chunk reports the iterations it really ran and whether it stalled.
  const int iterationsRun = args.at(4).toInt();
  const bool stalled = args.at(5).toBool();
  // A 5-iteration L-BFGS chunk from a stretched H2 does not stall (a stall
  // needs three consecutive steps below 1e-10 Angstrom), so it runs them all.
  EXPECT_EQ(iterationsRun, 5);
  EXPECT_FALSE(stalled);

  EXPECT_TRUE(std::isfinite(energy));
  EXPECT_EQ(newPositions.size(), 6);
  EXPECT_TRUE(newPositions.allFinite());
  // Energy should decrease after optimization
  EXPECT_LT(energy, initialEnergy);

  thread->quit();
  thread->wait(2000);
}

// Optimizer state is only valid where the last chunk ended. After the caller
// moves an atom (a user drag), the next chunk must match a fresh worker.
TEST(CalcWorkerTest, optimizeChunkResetsStateWhenPositionsChange)
{
  Molecule mol = buildH2();
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(6);

  auto runChunks = [&](const std::vector<Eigen::VectorXd>& starts,
                       Eigen::VectorXd& finalPositions, double& finalEnergy) {
    auto* thread = new QThread;
    auto* worker = new CalcWorker;
    worker->moveToThread(thread);
    QObject::connect(thread, &QThread::finished, worker, &QObject::deleteLater);
    QObject::connect(thread, &QThread::finished, thread, &QObject::deleteLater);
    thread->start();

    QSignalSpy readySpy(worker, &CalcWorker::calculatorReady);
    QSignalSpy optSpy(worker, &CalcWorker::optimizeFinished);
    QMetaObject::invokeMethod(
      worker, "initCalculator", Qt::QueuedConnection,
      Q_ARG(Avogadro::Calc::EnergyCalculator*, new LennardJones()),
      Q_ARG(Avogadro::Core::Molecule, mol), Q_ARG(Eigen::VectorXd, mask),
      Q_ARG(std::vector<Avogadro::Core::Constraint>,
            std::vector<Avogadro::Core::Constraint>()));
    bool ok = waitForSignal(readySpy);

    OptimizationOptions options;
    options.chunkIterations = 3;
    for (size_t i = 0; ok && i < starts.size(); ++i) {
      const Eigen::VectorXd& start = starts[i];
      optSpy.clear();
      QMetaObject::invokeMethod(
        worker, "runOptimizeChunk", Qt::QueuedConnection,
        Q_ARG(Eigen::VectorXd, start),
        Q_ARG(Avogadro::Calc::OptimizationOptions, options));
      ok = waitForSignal(optSpy);
      if (ok) {
        finalPositions = optSpy.first().at(0).value<Eigen::VectorXd>();
        finalEnergy = optSpy.first().at(2).toDouble();
      }
    }
    thread->quit();
    thread->wait(2000);
    return ok;
  };

  Eigen::VectorXd start(6);
  start << 0.0, 0.0, 0.0, 0.0, 0.0, 1.5;

  // Worker A: one chunk, then the same result with atom 1 moved by hand.
  Eigen::VectorXd positionsA;
  double energyA = 0.0;
  ASSERT_TRUE(runChunks({ start }, positionsA, energyA));
  Eigen::VectorXd displaced = positionsA;
  displaced[5] += 0.4;
  Eigen::VectorXd continuedA;
  ASSERT_TRUE(runChunks({ start, displaced }, continuedA, energyA));

  // Worker B: fresh, started directly from the displaced positions.
  Eigen::VectorXd positionsB;
  double energyB = 0.0;
  ASSERT_TRUE(runChunks({ displaced }, positionsB, energyB));

  EXPECT_NEAR(energyA, energyB, 1e-10);
  EXPECT_NEAR((continuedA - positionsB).norm(), 0.0, 1e-10);
}

TEST(CalcWorkerTest, optimizeChunkReportsStall)
{
  Molecule mol = buildH2();

  auto* calc = new FlatEnergy();
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(6);

  auto* thread = new QThread;
  auto* worker = new CalcWorker;
  worker->moveToThread(thread);
  QObject::connect(thread, &QThread::finished, worker, &QObject::deleteLater);
  QObject::connect(thread, &QThread::finished, thread, &QObject::deleteLater);
  thread->start();

  QSignalSpy readySpy(worker, &CalcWorker::calculatorReady);
  QSignalSpy optSpy(worker, &CalcWorker::optimizeFinished);

  QMetaObject::invokeMethod(worker, "initCalculator", Qt::QueuedConnection,
                            Q_ARG(Avogadro::Calc::EnergyCalculator*, calc),
                            Q_ARG(Avogadro::Core::Molecule, mol),
                            Q_ARG(Eigen::VectorXd, mask),
                            Q_ARG(std::vector<Avogadro::Core::Constraint>,
                                  std::vector<Avogadro::Core::Constraint>()));
  ASSERT_TRUE(waitForSignal(readySpy));

  Eigen::VectorXd positions(6);
  positions << 0.0, 0.0, 0.0, 0.0, 0.0, 1.5;

  OptimizationOptions options;
  options.chunkIterations = 50;

  QMetaObject::invokeMethod(
    worker, "runOptimizeChunk", Qt::QueuedConnection,
    Q_ARG(Eigen::VectorXd, positions),
    Q_ARG(Avogadro::Calc::OptimizationOptions, options));
  ASSERT_TRUE(waitForSignal(optSpy));

  QList<QVariant> args = optSpy.takeFirst();
  EXPECT_FALSE(args.at(3).toBool()); // ok
  const int iterationsRun = args.at(4).toInt();
  EXPECT_GT(iterationsRun, 0);
  EXPECT_LE(iterationsRun, 50);
  EXPECT_TRUE(args.at(5).toBool()); // stalled

  thread->quit();
  thread->wait(2000);
}

TEST(CalcWorkerTest, cancel)
{
  Molecule mol = buildH2();

  auto* calc = new LennardJones();
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(6);

  auto* thread = new QThread;
  auto* worker = new CalcWorker;
  worker->moveToThread(thread);
  QObject::connect(thread, &QThread::finished, worker, &QObject::deleteLater);
  QObject::connect(thread, &QThread::finished, thread, &QObject::deleteLater);
  thread->start();

  QSignalSpy readySpy(worker, &CalcWorker::calculatorReady);

  QMetaObject::invokeMethod(worker, "initCalculator", Qt::QueuedConnection,
                            Q_ARG(Avogadro::Calc::EnergyCalculator*, calc),
                            Q_ARG(Avogadro::Core::Molecule, mol),
                            Q_ARG(Eigen::VectorXd, mask),
                            Q_ARG(std::vector<Avogadro::Core::Constraint>,
                                  std::vector<Avogadro::Core::Constraint>()));

  ASSERT_TRUE(waitForSignal(readySpy));

  // Cancel before requesting work
  worker->cancel();

  QSignalSpy optSpy(worker, &CalcWorker::optimizeFinished);

  Eigen::VectorXd positions(6);
  positions << 0.0, 0.0, 0.0, 0.0, 0.0, 1.5;

  OptimizationOptions options;
  options.chunkIterations = 5;

  QMetaObject::invokeMethod(
    worker, "runOptimizeChunk", Qt::QueuedConnection,
    Q_ARG(Eigen::VectorXd, positions),
    Q_ARG(Avogadro::Calc::OptimizationOptions, options));

  ASSERT_TRUE(waitForSignal(optSpy));

  // Should report converged=true due to cancellation
  QList<QVariant> args = optSpy.takeFirst();
  bool converged = args.at(3).toBool();
  EXPECT_TRUE(converged);
  EXPECT_EQ(args.at(4).toInt(), 0);
  EXPECT_FALSE(args.at(5).toBool());

  thread->quit();
  thread->wait(2000);
}

namespace {

// Methane, then (optionally) an extra H that sits 0.4 A from the first
// hydrogen and is not bonded to anything. Atom 5 is on layer 1, which is
// hidden when @p hideExtra is set.
Molecule buildMethaneWithClash(bool withExtra, bool hideExtra)
{
  Molecule mol;
  mol.addAtom(6);
  const double d = 0.63;
  const double signs[4][3] = {
    { 1, 1, 1 }, { -1, -1, 1 }, { -1, 1, -1 }, { 1, -1, -1 }
  };
  mol.setAtomPosition3d(0, Avogadro::Vector3(0.0, 0.0, 0.0));
  for (int i = 0; i < 4; ++i) {
    mol.addAtom(1);
    mol.setAtomPosition3d(
      i + 1,
      Avogadro::Vector3(signs[i][0] * d, signs[i][1] * d, signs[i][2] * d));
    mol.addBond(0, i + 1, 1);
  }
  if (withExtra) {
    mol.addAtom(1);
    mol.setAtomPosition3d(5, Avogadro::Vector3(d + 0.4, d, d));
    if (hideExtra) {
      mol.setLayer(5, 1);
      mol.layerInfo()->visible = { true, false };
    }
  }
  return mol;
}

Eigen::VectorXd positionsOf(const Molecule& mol)
{
  Eigen::VectorXd x(3 * mol.atomCount());
  for (Avogadro::Index i = 0; i < mol.atomCount(); ++i)
    x.segment<3>(3 * i) = mol.atomPosition3d(i);
  return x;
}

struct WorkerRun;
void stop(WorkerRun& run);

// Owns the readiness spy and shuts the thread down when it goes out of scope,
// so a test that returns early on a failed ASSERT_* does not leak a running
// thread. The thread and the worker delete themselves once it has finished.
struct WorkerRun
{
  QSignalSpy* ready = nullptr;
  CalcWorker* worker = nullptr;
  QThread* thread = nullptr;

  WorkerRun() = default;
  WorkerRun(const WorkerRun&) = delete;
  WorkerRun& operator=(const WorkerRun&) = delete;
  WorkerRun(WorkerRun&& other) noexcept
    : ready(other.ready), worker(other.worker), thread(other.thread)
  {
    other.ready = nullptr;
    other.worker = nullptr;
    other.thread = nullptr;
  }
  WorkerRun& operator=(WorkerRun&&) = delete;
  ~WorkerRun() { stop(*this); }
};

// Start a worker with a fresh UFF calculator for @p mol.
WorkerRun startUff(const Molecule& mol, const Eigen::VectorXd& mask,
                   const std::vector<Avogadro::Core::Constraint>& constraints)
{
  WorkerRun run;
  run.thread = new QThread;
  run.worker = new CalcWorker;
  run.worker->moveToThread(run.thread);
  QObject::connect(run.thread, &QThread::finished, run.worker,
                   &QObject::deleteLater);
  QObject::connect(run.thread, &QThread::finished, run.thread,
                   &QObject::deleteLater);
  run.thread->start();
  run.ready = new QSignalSpy(run.worker, &CalcWorker::calculatorReady);
  QMetaObject::invokeMethod(
    run.worker, "initCalculator", Qt::QueuedConnection,
    Q_ARG(Avogadro::Calc::EnergyCalculator*, new Avogadro::Calc::UFF),
    Q_ARG(Avogadro::Core::Molecule, mol), Q_ARG(Eigen::VectorXd, mask),
    Q_ARG(std::vector<Avogadro::Core::Constraint>, constraints));
  return run;
}

// Safe to call more than once.
void stop(WorkerRun& run)
{
  if (run.thread != nullptr) {
    run.thread->quit();
    run.thread->wait(2000);
    run.thread = nullptr;
    run.worker = nullptr;
  }
  delete run.ready;
  run.ready = nullptr;
}

// Run one chunk with UFF in a worker and return the final positions (empty if
// it did not finish).
Eigen::VectorXd optimizeInWorker(
  const Molecule& mol, const Eigen::VectorXd& start,
  const OptimizationOptions& options, const Eigen::VectorXd& mask,
  const std::vector<Avogadro::Core::Constraint>& constraints = {})
{
  auto run = startUff(mol, mask, constraints);
  EXPECT_TRUE(waitForSignal(*run.ready));
  QSignalSpy spy(run.worker, &CalcWorker::optimizeFinished);
  QMetaObject::invokeMethod(
    run.worker, "runOptimizeChunk", Qt::QueuedConnection,
    Q_ARG(Eigen::VectorXd, start),
    Q_ARG(Avogadro::Calc::OptimizationOptions, options));
  if (!waitForSignal(spy)) {
    ADD_FAILURE() << "the worker did not finish";
    return Eigen::VectorXd();
  }
  return spy.takeFirst().at(0).value<Eigen::VectorXd>();
}

// The given atoms of buildMethaneWithClash() on their own, with their bonds.
// Written out here, so it does not depend on the code that the worker uses to
// leave out hidden atoms.
Molecule keepAtoms(const Molecule& mol,
                   const std::vector<Avogadro::Index>& kept)
{
  Molecule result;
  for (Avogadro::Index i : kept) {
    result.addAtom(mol.atomicNumber(i));
    result.setAtomPosition3d(result.atomCount() - 1, mol.atomPosition3d(i));
  }
  for (size_t i = 0; i < kept.size(); ++i)
    for (size_t j = i + 1; j < kept.size(); ++j)
      if (mol.bond(kept[i], kept[j]).isValid())
        result.addBond(i, j, 1);
  return result;
}

} // namespace

// A hidden atom takes no part in the calculation: the energy and the gradient
// of the visible atoms are those of the molecule without it, and the hidden
// atom's own gradient is zero.
TEST(CalcWorkerTest, hiddenAtomIsLeftOutOfEnergyAndGradient)
{
  const Molecule plain = buildMethaneWithClash(false, false);
  const Molecule hidden = buildMethaneWithClash(true, true);
  const Molecule shown = buildMethaneWithClash(true, false);

  auto evaluate = [](const Molecule& mol, double& energy,
                     Eigen::VectorXd& gradient) {
    auto run = startUff(mol, Eigen::VectorXd::Ones(3 * mol.atomCount()),
                        std::vector<Avogadro::Core::Constraint>());
    ASSERT_TRUE(waitForSignal(*run.ready));
    QSignalSpy spy(run.worker, &CalcWorker::evaluateFinished);
    QMetaObject::invokeMethod(run.worker, "runEvaluate", Qt::QueuedConnection,
                              Q_ARG(Eigen::VectorXd, positionsOf(mol)),
                              Q_ARG(bool, true));
    ASSERT_TRUE(waitForSignal(spy));
    auto args = spy.takeFirst();
    gradient = args.at(0).value<Eigen::VectorXd>();
    energy = args.at(1).toDouble();
    stop(run);
  };

  double plainEnergy = 0.0, hiddenEnergy = 0.0, shownEnergy = 0.0;
  Eigen::VectorXd plainGrad, hiddenGrad, shownGrad;
  evaluate(plain, plainEnergy, plainGrad);
  evaluate(hidden, hiddenEnergy, hiddenGrad);
  evaluate(shown, shownEnergy, shownGrad);

  ASSERT_TRUE(std::isfinite(plainEnergy));
  // Sanity check on the setup: shown, the clashing H changes the energy.
  EXPECT_GT(std::abs(shownEnergy - plainEnergy), 1.0);

  EXPECT_NEAR(hiddenEnergy, plainEnergy, 1e-9);
  ASSERT_EQ(hiddenGrad.size(), 18);
  ASSERT_EQ(plainGrad.size(), 15);
  EXPECT_NEAR((hiddenGrad.head(15) - plainGrad).norm(), 0.0, 1e-9);
  EXPECT_EQ(hiddenGrad.tail(3).norm(), 0.0);
}

// Optimizing leaves a hidden atom exactly where it was, while the visible
// atoms relax as they do without it.
TEST(CalcWorkerTest, hiddenAtomDoesNotMoveOrAffectOptimization)
{
  const Molecule plain = buildMethaneWithClash(false, false);
  const Molecule hidden = buildMethaneWithClash(true, true);

  auto optimize = [](const Molecule& mol, const Eigen::VectorXd& start) {
    OptimizationOptions options;
    options.chunkIterations = 25;
    return optimizeInWorker(mol, start, options,
                            Eigen::VectorXd::Ones(start.size()));
  };

  // Distort the visible atoms so there is something to relax.
  Eigen::VectorXd plainStart = positionsOf(plain);
  plainStart[3] += 0.15;
  Eigen::VectorXd hiddenStart = positionsOf(hidden);
  hiddenStart[3] += 0.15;

  const Eigen::VectorXd plainEnd = optimize(plain, plainStart);
  const Eigen::VectorXd hiddenEnd = optimize(hidden, hiddenStart);

  ASSERT_EQ(plainEnd.size(), 15);
  ASSERT_EQ(hiddenEnd.size(), 18);
  EXPECT_GT((plainEnd - plainStart).norm(), 1e-3); // it did move
  EXPECT_NEAR((hiddenEnd.head(15) - plainEnd).norm(), 0.0, 1e-9);
  // Untouched: bit for bit.
  EXPECT_EQ(hiddenEnd.tail(3), hiddenStart.tail(3));
}

// The worker optimizes with a preconditioner made for the visible atoms, their
// mask and their constraints. Here a hidden atom shifts the indices.
TEST(CalcWorkerTest, optimizesWithPreconditioner)
{
  using Avogadro::MaxIndex;
  using Avogadro::Calc::InternalPreconditioner;
  using Avogadro::Core::Constraint;

  // atom 1 hidden; atom 2 frozen; C-H(3) restrained
  Molecule hidden = buildMethaneWithClash(true, true);
  hidden.setLayer(5, 0);
  hidden.setLayer(1, 1);
  Eigen::VectorXd start = positionsOf(hidden);
  start[9] += 0.05;
  start[15] += 1.0;
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(18);
  mask.segment<3>(6).setZero();

  OptimizationOptions options;
  options.algorithm = Avogadro::Calc::OptimizationAlgorithm::Hybrid;
  options.chunkIterations = 10;
  const Eigen::VectorXd end =
    optimizeInWorker(hidden, start, options, mask,
                     { Constraint(0, 3, MaxIndex, MaxIndex, 1.15) });
  ASSERT_EQ(end.size(), 18);

  // The same on the visible atoms, without the worker
  const std::vector<Avogadro::Index> kept = { 0, 2, 3, 4, 5 };
  Molecule visible = keepAtoms(hidden, kept);
  Eigen::VectorXd x(15);
  Eigen::VectorXd visibleMask(15);
  for (size_t i = 0; i < kept.size(); ++i) {
    x.segment<3>(3 * i) = start.segment<3>(3 * kept[i]);
    visibleMask.segment<3>(3 * i) = mask.segment<3>(3 * kept[i]);
  }
  const std::vector<Constraint> constraints = { Constraint(0, 2, MaxIndex,
                                                           MaxIndex, 1.15) };
  auto direct = [&](bool preconditioned) {
    Avogadro::Calc::UFF uff;
    uff.setMolecule(&visible);
    uff.setMask(visibleMask);
    uff.setConstraints(constraints);
    InternalPreconditioner preconditioner(visible, visibleMask, constraints);
    Eigen::VectorXd result = x;
    EXPECT_TRUE(Avogadro::Calc::optimizeSteps(uff, result, options, nullptr,
                                              preconditioned ? &preconditioner
                                                             : nullptr));
    return result;
  };
  const Eigen::VectorXd expected = direct(true);
  for (size_t i = 0; i < kept.size(); ++i)
    EXPECT_LT((end.segment<3>(3 * kept[i]) - expected.segment<3>(3 * i)).norm(),
              1e-9);
  EXPECT_EQ(end.segment<3>(3), start.segment<3>(3));
  EXPECT_EQ(end.segment<3>(6), start.segment<3>(6));
  if (InternalPreconditioner::isAvailable())
    EXPECT_GT((expected - direct(false)).norm(), 1e-3);
}

// A constraint that names a hidden atom is dropped for the run, and one that
// names only visible atoms is renumbered onto the visible copy.
TEST(CalcWorkerTest, constraintsFollowTheVisibleAtoms)
{
  Molecule hidden = buildMethaneWithClash(true, true);
  // Hide an atom in the middle so the indices after it shift.
  hidden.setLayer(1, 1);
  hidden.layerInfo()->visible = { true, false };

  std::vector<Avogadro::Core::Constraint> constraints;
  constraints.emplace_back(0, 1, Avogadro::MaxIndex, Avogadro::MaxIndex, 1.5);
  constraints.emplace_back(0, 3, Avogadro::MaxIndex, Avogadro::MaxIndex, 1.0);

  auto run = startUff(hidden, Eigen::VectorXd::Ones(3 * hidden.atomCount()),
                      constraints);
  ASSERT_TRUE(waitForSignal(*run.ready));
  QSignalSpy spy(run.worker, &CalcWorker::evaluateFinished);
  QMetaObject::invokeMethod(run.worker, "runEvaluate", Qt::QueuedConnection,
                            Q_ARG(Eigen::VectorXd, positionsOf(hidden)),
                            Q_ARG(bool, true));
  ASSERT_TRUE(waitForSignal(spy));
  auto args = spy.takeFirst();
  const auto gradient = args.at(0).value<Eigen::VectorXd>();
  EXPECT_TRUE(std::isfinite(args.at(1).toDouble()));
  ASSERT_EQ(gradient.size(), 18);
  EXPECT_EQ(gradient.segment<3>(3).norm(), 0.0); // atom 1 is hidden
  EXPECT_EQ(gradient.segment<3>(15).norm(), 0.0);
  EXPECT_GT(gradient.segment<3>(9).norm(), 0.0); // atom 3 took part
  stop(run);

  // Reference: the visible atoms 0, 2, 3, 4 on their own, with the surviving
  // constraint renumbered to reduced indices 0 and 2.
  const std::vector<Avogadro::Index> kept = { 0, 2, 3, 4 };
  const Molecule visible = keepAtoms(hidden, kept);
  std::vector<Avogadro::Core::Constraint> reduced;
  reduced.emplace_back(0, 2, Avogadro::MaxIndex, Avogadro::MaxIndex, 1.0);

  auto reference =
    startUff(visible, Eigen::VectorXd::Ones(3 * visible.atomCount()), reduced);
  ASSERT_TRUE(waitForSignal(*reference.ready));
  QSignalSpy referenceSpy(reference.worker, &CalcWorker::evaluateFinished);
  QMetaObject::invokeMethod(
    reference.worker, "runEvaluate", Qt::QueuedConnection,
    Q_ARG(Eigen::VectorXd, positionsOf(visible)), Q_ARG(bool, true));
  ASSERT_TRUE(waitForSignal(referenceSpy));
  auto referenceArgs = referenceSpy.takeFirst();
  const auto referenceGradient = referenceArgs.at(0).value<Eigen::VectorXd>();
  ASSERT_EQ(referenceGradient.size(), 12);
  EXPECT_NEAR(args.at(1).toDouble(), referenceArgs.at(1).toDouble(), 1e-9);
  for (size_t i = 0; i < kept.size(); ++i) {
    const Eigen::Index r = static_cast<Eigen::Index>(3 * i);
    const Eigen::Index f = static_cast<Eigen::Index>(3 * kept[i]);
    EXPECT_NEAR(
      (gradient.segment<3>(f) - referenceGradient.segment<3>(r)).norm(), 0.0,
      1e-9);
  }
  stop(reference);
}
