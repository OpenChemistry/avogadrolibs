/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTGUI_CALCWORKER_H
#define AVOGADRO_QTGUI_CALCWORKER_H

#include "avogadroqtguiexport.h"

#include <avogadro/calc/energycalculator.h>
#include <avogadro/calc/energyoptimizer.h>
#include <avogadro/core/constraint.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/vector.h>

#include <QObject>
#include <QThread>

#include <Eigen/Core>

#include <atomic>
#include <memory>
#include <vector>

Q_DECLARE_METATYPE(Eigen::VectorXd)
Q_DECLARE_METATYPE(Avogadro::Core::Molecule)
Q_DECLARE_METATYPE(Avogadro::Calc::OptimizationOptions)
Q_DECLARE_METATYPE(std::vector<Avogadro::Core::Constraint>)
Q_DECLARE_METATYPE(Avogadro::Calc::EnergyCalculator*)
Q_DECLARE_METATYPE(std::vector<Eigen::VectorXd>)
Q_DECLARE_METATYPE(std::vector<double>)

namespace Avogadro::Calc {
class InternalPreconditioner;
}

namespace Avogadro::QtGui {

/**
 * @class CalcWorker calcworker.h <avogadro/qtgui/calcworker.h>
 * @brief Worker object that runs EnergyCalculator computations on a
 *        dedicated QThread.
 *
 * The worker owns a cloned EnergyCalculator and a Core::Molecule snapshot.
 * All heavy computation (energy, gradient, optimization steps) happens on
 * the worker thread; results are delivered back to the main thread via
 * queued signal/slot connections.
 *
 * Typical usage:
 * @code
 *   auto* thread = new QThread;
 *   auto* worker = new CalcWorker;
 *   worker->moveToThread(thread);
 *   connect(thread, &QThread::finished, worker, &QObject::deleteLater);
 *   connect(thread, &QThread::finished, thread, &QObject::deleteLater);
 *   thread->start();
 *
 *   // Initialize calculator on the worker thread (important for QProcess)
 *   QMetaObject::invokeMethod(worker, "initCalculator",
 *     Qt::QueuedConnection,
 *     Q_ARG(Avogadro::Calc::EnergyCalculator*, calc),
 *     Q_ARG(Avogadro::Core::Molecule, molSnapshot),
 *     Q_ARG(Eigen::VectorXd, mask),
 *     Q_ARG(std::vector<Avogadro::Core::Constraint>, constraints));
 * @endcode
 */
class AVOGADROQTGUI_EXPORT CalcWorker : public QObject
{
  Q_OBJECT

public:
  explicit CalcWorker(QObject* parent = nullptr);
  ~CalcWorker() override;

signals:
  /**
   * Emitted after each optimization chunk completes.
   * @param positions The updated coordinate vector.
   * @param gradient The gradient at the new positions.
   * @param energy The energy at the new positions.
   * @param converged True if optimization could not continue.
   * @param iterationsRun Iterations the optimizer actually performed in this
   * chunk (may be fewer than requested; 0 if the chunk did not run).
   * @param stalled True if the optimizer ended the chunk early because it
   * could no longer make progress (see Calc::OptimizerStopReason::Stalled).
   */
  void optimizeFinished(Eigen::VectorXd positions, Eigen::VectorXd gradient,
                        double energy, bool converged, int iterationsRun,
                        bool stalled);

  /**
   * Emitted after a one-shot energy/gradient evaluation.
   * @param gradient The gradient vector (empty if not requested).
   * @param energy The computed energy.
   */
  void evaluateFinished(Eigen::VectorXd gradient, double energy);

  /**
   * Emitted after each chunk of a batch evaluation completes.
   * @param done Number of coordinate sets evaluated so far.
   * @param total Total number of coordinate sets in the batch.
   */
  void batchProgress(int done, int total);

  /**
   * Emitted after a batch energy/gradient evaluation completes (or is
   * canceled, in which case the vectors hold the partial results computed
   * before cancellation).
   * @param energies One energy per coordinate set.
   * @param gradients One gradient per coordinate set (empty if not requested).
   */
  void evaluateBatchFinished(std::vector<double> energies,
                             std::vector<Eigen::VectorXd> gradients);

  /**
   * Emitted when the calculator has been initialized on the worker thread.
   */
  void calculatorReady();

public slots:
  /**
   * Initialize the calculator on the worker thread.
   * This MUST be called via queued connection so that setMolecule()
   * runs on the worker thread (required for QProcess affinity in
   * ScriptEnergy/OBMMEnergy).
   *
   * Takes ownership of @p calculator.
   */
  void initCalculator(Avogadro::Calc::EnergyCalculator* calculator,
                      Avogadro::Core::Molecule molSnapshot,
                      Eigen::VectorXd mask,
                      std::vector<Avogadro::Core::Constraint> constraints);

  /**
   * Run a chunk of optimization iterations.
   */
  void runOptimizeChunk(Eigen::VectorXd positions,
                        Avogadro::Calc::OptimizationOptions options);

  /**
   * Run a one-shot energy and optionally gradient evaluation.
   */
  void runEvaluate(Eigen::VectorXd positions, bool computeGradient);

  /**
   * Run a one-shot gradient evaluation.
   */
  void runGradient(Eigen::VectorXd positions);

  /**
   * Evaluate energy (and optionally gradient) for many coordinate sets.
   *
   * The batch is split into chunks of @p chunkSize frames so a large
   * trajectory never builds one giant wire buffer / model batch and so
   * progress can be reported and cancellation honored between chunks.
   *
   * @param coordsList One coordinate vector per set (each 3 * atomCount long).
   * @param computeGradient Request gradients in addition to energies.
   * @param chunkSize Frames per chunk; <= 0 selects a memory-bounded default.
   */
  void runEvaluateBatch(std::vector<Eigen::VectorXd> coordsList,
                        bool computeGradient, int chunkSize);

  /**
   * Request cancellation of the current computation.
   * Thread-safe: can be called from any thread.
   */
  void cancel();

private:
  // Hidden atoms take no part in a calculation. When the snapshot has any,
  // the calculator is given a copy without them and every vector crossing the
  // signal/slot boundary is full length (3 * the snapshot's atom count): it is
  // gathered through m_indexMap on the way in, and positions and gradients are
  // scattered back on the way out. Hidden atoms keep their input position and
  // get a zero gradient.
  Eigen::VectorXd gather(const Eigen::VectorXd& full) const;
  Eigen::VectorXd scatterPositions(const Eigen::VectorXd& reduced,
                                   Eigen::VectorXd full) const;
  Eigen::VectorXd scatterGradient(const Eigen::VectorXd& reduced,
                                  Eigen::Index fullSize) const;

  // True if hidden atoms were dropped (m_fullSize is only set then).
  bool reduced() const { return m_fullSize != 0; }

  std::unique_ptr<Calc::EnergyCalculator> m_calc;
  Core::Molecule m_molSnapshot;
  std::vector<Index> m_indexMap; // reduced atom -> full atom
  Eigen::Index m_fullSize = 0;   // 3 * full atom count when reduced
  std::atomic<bool> m_canceled{ false };
  // Persistent across optimizeSteps chunks within one optimization run.
  // Reset by initCalculator. Carries FIRE integrator state, the L-BFGS
  // correction history, the Hybrid sticky-switch flag, and the (energy,
  // gradient) cache that lets us skip the per-chunk convergence-probe evaluate.
  Calc::OptimizerState m_optState;
  // Full-length positions last returned by runOptimizeChunk; the state above
  // is only valid when the next chunk starts from exactly these.
  Eigen::VectorXd m_lastOptimized;
  // Model Hessian for the optimizer, for the same (reduced) atoms, mask and
  // constraints as m_calc. Built by the first runOptimizeChunk, since other
  // calculations have no use for it.
  std::unique_ptr<Calc::InternalPreconditioner> m_preconditioner;
};

} // namespace Avogadro::QtGui

#endif // AVOGADRO_QTGUI_CALCWORKER_H
