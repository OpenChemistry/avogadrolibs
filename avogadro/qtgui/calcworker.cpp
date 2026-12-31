/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "calcworker.h"

#include <avogadro/calc/energycalculator.h>
#include <avogadro/calc/energyoptimizer.h>
#include <avogadro/calc/internalpreconditioner.h>
#include <avogadro/core/hiddenatoms.h>

#include <algorithm>
#include <iterator>

namespace Avogadro::QtGui {

CalcWorker::CalcWorker(QObject* parent) : QObject(parent)
{
  qRegisterMetaType<Eigen::VectorXd>("Eigen::VectorXd");
  qRegisterMetaType<Core::Molecule>("Avogadro::Core::Molecule");
  qRegisterMetaType<Calc::OptimizationOptions>(
    "Avogadro::Calc::OptimizationOptions");
  qRegisterMetaType<std::vector<Core::Constraint>>(
    "std::vector<Avogadro::Core::Constraint>");
  qRegisterMetaType<Calc::EnergyCalculator*>(
    "Avogadro::Calc::EnergyCalculator*");
  qRegisterMetaType<std::vector<Eigen::VectorXd>>(
    "std::vector<Eigen::VectorXd>");
  qRegisterMetaType<std::vector<double>>("std::vector<double>");
}

CalcWorker::~CalcWorker() = default;

void CalcWorker::initCalculator(Calc::EnergyCalculator* calculator,
                                Core::Molecule molSnapshot,
                                Eigen::VectorXd mask,
                                std::vector<Core::Constraint> constraints)
{
  m_canceled = false;
  m_calc.reset(calculator);
  m_optState.reset();
  m_lastOptimized.resize(0);
  m_preconditioner.reset();

  // Hidden atoms are left out entirely: no energy terms, no forces, and no
  // movement. (Frozen would not do -- a frozen minor disorder site would
  // still clash with its alternative.)
  m_indexMap.clear();
  m_fullSize = 0;
  const Eigen::VectorXd* activeMask = &mask;
  const std::vector<Core::Constraint>* activeConstraints = &constraints;
  Eigen::VectorXd reducedMask;
  std::vector<Core::Constraint> reducedConstraints;
  if (Core::hasHiddenAtoms(molSnapshot)) {
    const Index fullCount = molSnapshot.atomCount();
    m_molSnapshot = Core::moleculeWithoutHiddenAtoms(molSnapshot, &m_indexMap);
    m_fullSize = static_cast<Eigen::Index>(3 * fullCount);

    std::vector<Index> newIndex(fullCount, MaxIndex);
    for (Index i = 0; i < m_indexMap.size(); ++i) {
      if (m_indexMap[i] < fullCount)
        newIndex[m_indexMap[i]] = i;
    }

    // The mask follows the atoms that stay.
    if (mask.size() == m_fullSize)
      reducedMask = gather(mask);
    else
      reducedMask =
        Eigen::VectorXd::Ones(static_cast<Eigen::Index>(3 * m_indexMap.size()));
    activeMask = &reducedMask;

    // A constraint that names a hidden atom is dropped for this run; the
    // others are renumbered.
    auto remap = [&newIndex](Index atom, Index& out) {
      if (atom == MaxIndex) {
        out = MaxIndex;
        return true;
      }
      if (atom >= newIndex.size() || newIndex[atom] == MaxIndex)
        return false;
      out = newIndex[atom];
      return true;
    };
    for (const auto& constraint : constraints) {
      Index a, b, c, d;
      if (!remap(constraint.aIndex(), a) || !remap(constraint.bIndex(), b) ||
          !remap(constraint.cIndex(), c) || !remap(constraint.dIndex(), d))
        continue;
      Core::Constraint renumbered(constraint);
      renumbered.set(a, b, c, d, constraint.value());
      reducedConstraints.push_back(renumbered);
    }
    activeConstraints = &reducedConstraints;
  } else {
    // Copy, not move: molSnapshot arrived over a queued connection still
    // sharing containers with a molecule on the sending thread. A move would
    // hand those shared containers to this long-lived snapshot; copy
    // assignment deep-copies the data, giving it its own containers.
    // NOLINTNEXTLINE(performance-unnecessary-value-param)
    m_molSnapshot = molSnapshot;
  }

  // setMolecule on this thread so QProcess gets correct affinity
  m_calc->setMolecule(&m_molSnapshot);
  m_calc->setMask(*activeMask);
  m_calc->setConstraints(*activeConstraints);

  emit calculatorReady();
}

Eigen::VectorXd CalcWorker::gather(const Eigen::VectorXd& full) const
{
  if (full.size() != m_fullSize)
    return full;
  return Core::gatherCoordinates(full, m_indexMap);
}

Eigen::VectorXd CalcWorker::scatterPositions(const Eigen::VectorXd& reduced,
                                             Eigen::VectorXd full) const
{
  if (full.size() != m_fullSize ||
      reduced.size() != static_cast<Eigen::Index>(3 * m_indexMap.size()))
    return reduced;
  return Core::scatterCoordinates(reduced, std::move(full), m_indexMap);
}

Eigen::VectorXd CalcWorker::scatterGradient(const Eigen::VectorXd& reduced,
                                            Eigen::Index fullSize) const
{
  if (fullSize != m_fullSize || reduced.size() == 0 ||
      reduced.size() != static_cast<Eigen::Index>(3 * m_indexMap.size()))
    return reduced;
  return Core::scatterCoordinates(reduced, Eigen::VectorXd::Zero(fullSize),
                                  m_indexMap);
}

void CalcWorker::runOptimizeChunk(Eigen::VectorXd positions,
                                  Calc::OptimizationOptions options)
{
  if (!m_calc || m_canceled) {
    emit optimizeFinished(positions, Eigen::VectorXd(), 0.0, true, 0, false);
    return;
  }

  // Every atom is hidden: nothing to optimize, nothing moves.
  if (reduced() && m_indexMap.empty()) {
    emit optimizeFinished(positions, Eigen::VectorXd::Zero(positions.size()),
                          0.0, true, 0, false);
    return;
  }

  // The optimizer state (cached energy and gradient, L-BFGS history) is only
  // valid at the positions the last chunk ended at, and the optimizer cannot
  // tell otherwise. If the caller moved anything since (e.g., a user drag),
  // start afresh. Exact equality is intended: callers feed our result back
  // unchanged when nothing else moved, and a needless reset only costs speed.
  if (m_lastOptimized.size() != positions.size() ||
      m_lastOptimized != positions)
    m_optState.reset();

  // Only a reduced run needs the full vector back to scatter into.
  const bool reduce = reduced();
  Eigen::VectorXd fullPositions;
  if (reduce) {
    fullPositions = positions;
    positions = gather(positions);
  }

  if (!m_preconditioner)
    m_preconditioner = std::make_unique<Calc::InternalPreconditioner>(
      m_molSnapshot, m_calc->mask(), m_calc->constraints());

  bool ok = Calc::optimizeSteps(*m_calc, positions, options, &m_optState,
                                m_preconditioner.get());

  if (m_canceled) {
    // The iterations did run before the cancellation arrived.
    const int ran = ok ? static_cast<int>(m_optState.iterationsRun) : 0;
    m_lastOptimized =
      reduce ? scatterPositions(positions, fullPositions) : positions;
    emit optimizeFinished(m_lastOptimized, Eigen::VectorXd(), 0.0, true, ran,
                          false);
    return;
  }

  // Read (energy, gradient) from optimizer state. The optimizer already
  // computed them at the final positions of this chunk; no extra
  // evaluate() needed.
  Eigen::VectorXd gradient = m_optState.gradient;
  double energy = m_optState.energy;
  if (gradient.size() != positions.size()) {
    // Fallback for algorithms that don't populate state (shouldn't happen
    // with the current dispatch; defensive only).
    gradient = Eigen::VectorXd::Zero(positions.size());
    energy = m_calc->evaluate(positions, &gradient);
  }

  const int iterationsRun = ok ? static_cast<int>(m_optState.iterationsRun) : 0;
  const bool stalled =
    ok && m_optState.stopReason == Calc::OptimizerStopReason::Stalled;
  m_lastOptimized =
    reduce ? scatterPositions(positions, fullPositions) : positions;
  emit optimizeFinished(m_lastOptimized,
                        reduce ? scatterGradient(gradient, fullPositions.size())
                               : gradient,
                        energy, !ok, iterationsRun, stalled);
}

void CalcWorker::runEvaluate(Eigen::VectorXd positions, bool computeGradient)
{
  if (!m_calc || m_canceled) {
    emit evaluateFinished(Eigen::VectorXd(), 0.0);
    return;
  }

  if (reduced() && m_indexMap.empty()) {
    emit evaluateFinished(computeGradient
                            ? Eigen::VectorXd::Zero(positions.size())
                            : Eigen::VectorXd(),
                          0.0);
    return;
  }

  const Eigen::Index fullSize = positions.size();
  if (reduced())
    positions = gather(positions);

  Eigen::VectorXd gradient;
  Eigen::VectorXd* gradPtr = nullptr;
  if (computeGradient) {
    gradient = Eigen::VectorXd::Zero(positions.size());
    gradPtr = &gradient;
  }

  double energy = m_calc->evaluate(positions, gradPtr);

  emit evaluateFinished(
    reduced() ? scatterGradient(gradient, fullSize) : gradient, energy);
}

void CalcWorker::runGradient(Eigen::VectorXd positions)
{
  if (!m_calc || m_canceled) {
    emit evaluateFinished(Eigen::VectorXd(), 0.0);
    return;
  }

  if (reduced() && m_indexMap.empty()) {
    emit evaluateFinished(Eigen::VectorXd::Zero(positions.size()), 0.0);
    return;
  }

  const Eigen::Index fullSize = positions.size();
  if (reduced())
    positions = gather(positions);

  Eigen::VectorXd gradient = Eigen::VectorXd::Zero(positions.size());
  double energy = m_calc->evaluate(positions, &gradient);
  emit evaluateFinished(
    reduced() ? scatterGradient(gradient, fullSize) : gradient, energy);
}

void CalcWorker::runEvaluateBatch(std::vector<Eigen::VectorXd> coordsList,
                                  bool computeGradient, int chunkSize)
{
  std::vector<double> energies;
  std::vector<Eigen::VectorXd> gradients;

  if (!m_calc || coordsList.empty() || m_canceled) {
    emit evaluateBatchFinished(energies, gradients);
    return;
  }

  const int total = static_cast<int>(coordsList.size());

  // Every atom is hidden: zero energy and zero gradient for each frame.
  if (reduced() && m_indexMap.empty()) {
    energies.assign(coordsList.size(), 0.0);
    if (computeGradient) {
      for (const auto& coords : coordsList)
        gradients.push_back(Eigen::VectorXd::Zero(coords.size()));
    }
    emit evaluateBatchFinished(energies, gradients);
    return;
  }

  // Frames arrive full length; the calculator only sees the visible atoms.
  std::vector<Eigen::Index> fullSizes;
  if (reduced()) {
    fullSizes.reserve(coordsList.size());
    for (auto& coords : coordsList) {
      fullSizes.push_back(coords.size());
      coords = gather(coords);
    }
  }

  // Memory-bounded auto chunk size: cap the per-chunk payload (which also
  // bounds the equally-sized gradient response) to a sane budget.
  if (chunkSize <= 0) {
    constexpr std::size_t byteBudget = 32 * 1024 * 1024; // ~32 MB
    constexpr std::size_t maxFramesCap = 256;
    const std::size_t frameDoubles =
      static_cast<std::size_t>(coordsList.front().size());
    const std::size_t frameBytes =
      std::max<std::size_t>(1, frameDoubles * sizeof(double));
    std::size_t frames = byteBudget / frameBytes;
    frames = std::clamp<std::size_t>(frames, 1, maxFramesCap);
    chunkSize = static_cast<int>(frames);
  }

  energies.reserve(coordsList.size());
  if (computeGradient)
    gradients.reserve(coordsList.size());

  for (std::size_t start = 0; start < coordsList.size();
       start += static_cast<std::size_t>(chunkSize)) {
    if (m_canceled)
      break;

    const std::size_t end =
      std::min(coordsList.size(), start + static_cast<std::size_t>(chunkSize));
    std::vector<Eigen::VectorXd> chunk(coordsList.begin() + start,
                                       coordsList.begin() + end);

    if (computeGradient) {
      std::vector<Eigen::VectorXd> chunkGrads;
      m_calc->gradientBatch(chunk, chunkGrads);
      // Energy alongside the gradient so callers always get both.
      std::vector<double> chunkEnergies = m_calc->valueBatch(chunk);
      energies.insert(energies.end(), chunkEnergies.begin(),
                      chunkEnergies.end());
      for (std::size_t g = 0; g < chunkGrads.size(); ++g) {
        const std::size_t frame = start + g;
        gradients.push_back(reduced() && frame < fullSizes.size()
                              ? scatterGradient(chunkGrads[g], fullSizes[frame])
                              : std::move(chunkGrads[g]));
      }
    } else {
      std::vector<double> chunkEnergies = m_calc->valueBatch(chunk);
      energies.insert(energies.end(), chunkEnergies.begin(),
                      chunkEnergies.end());
    }

    emit batchProgress(static_cast<int>(end), total);
  }

  emit evaluateBatchFinished(energies, gradients);
}

void CalcWorker::cancel()
{
  m_canceled = true;
}

} // namespace Avogadro::QtGui
