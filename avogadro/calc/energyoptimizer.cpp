/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "energyoptimizer.h"

#include "energycalculator.h"
#include "internalpreconditioner.h"

#include <cppoptlib/function.h>
#include <cppoptlib/solver/lbfgs.h>
#include <cppoptlib/solver/progress.h>

#include <algorithm>
#include <cmath>

namespace Avogadro::Calc {

namespace {
class EnergyObjective : public cppoptlib::function::FunctionCRTP<
                          EnergyObjective, double,
                          cppoptlib::function::DifferentiabilityMode::First>
{
public:
  explicit EnergyObjective(EnergyCalculator& method_) : method(method_) {}

  ScalarType operator()(const VectorType& x, VectorType* grad) const
  {
    return method.evaluate(x, grad);
  }

private:
  EnergyCalculator& method;
};

// L-BFGS iterations between updates of the preconditioner. An update costs
// about as much as one to three UFF evaluations.
constexpr int PRECONDITIONER_INTERVAL = 10;

bool optimizeLbfgs(EnergyCalculator& method, Eigen::VectorXd& positions,
                   size_t chunkIterations, const LbfgsParameters& params,
                   OptimizerState* state,
                   InternalPreconditioner* preconditioner)
{
  EnergyObjective objective(method);
  using Solver = cppoptlib::solver::Lbfgs<EnergyObjective>;
  using StateType = cppoptlib::function::FunctionState<double>;
  using Status = cppoptlib::solver::Status;

  // Without a caller state everything below still runs on a local one.
  OptimizerState scratch;
  OptimizerState& st = state ? *state : scratch;

  // Reuse the cached (energy, gradient) from a prior chunk to skip the
  // bootstrap evaluation cppoptlib would otherwise do at the start of
  // Minimize. Valid when the gradient size matches positions and the
  // cached energy is finite. Everything else carried in the state (L-BFGS
  // history, stall counters) describes the same trajectory as that cache and
  // is only trusted together with it.
  if (!(st.gradient.size() == positions.size() && std::isfinite(st.energy))) {
    st.clearLbfgsHistory();
  }

  Eigen::VectorXd x = positions;
  size_t remaining = chunkIterations;
  size_t iterationsRun = 0;
  OptimizerStopReason reason = OptimizerStopReason::IterationLimit;

  // One pass per Minimize() call. A pass normally uses the whole budget; it
  // is cut short only by a stall, after which the history may be discarded
  // and the pass repeated from steepest descent within what is left.
  while (remaining > 0) {
    Solver solver;
    if (params.maxStep > 0.0)
      solver.SetMaxStep(params.maxStep);
    if (params.maxAtomStep > 0.0)
      solver.SetMaxAtomStep(params.maxAtomStep);
    if (params.wolfeGtol > 0.0)
      solver.SetWolfeGtol(params.wolfeGtol);
    if (preconditioner) {
      solver.SetPreconditioner([preconditioner, &st](const Eigen::VectorXd& at,
                                                     Eigen::VectorXd& vector) {
        if (st.preconditionerAge < 0 ||
            st.preconditionerAge >= PRECONDITIONER_INTERVAL) {
          preconditioner->update(at);
          st.preconditionerAge = 0;
        }
        return preconditioner->applyInverse(vector);
      });
    }

    const bool haveCache =
      st.gradient.size() == x.size() && std::isfinite(st.energy);
    StateType initialState =
      haveCache ? StateType(x, st.energy, st.gradient) : StateType(x);
    // Resume the correction history from the previous chunk; without it
    // every short chunk restarts as steepest descent. The solver also
    // ignores history whose shape does not match.
    if (haveCache && st.lbfgsCount > 0 && st.lbfgsS.rows() == x.size() &&
        st.lbfgsY.rows() == x.size()) {
      solver.SetWarmStartHistory(st.lbfgsS, st.lbfgsY, st.lbfgsCount,
                                 st.lbfgsPos, st.lbfgsScaling);
    }
    if (haveCache) {
      solver.SetInitialDeltaViolations(st.stallXViolations,
                                       st.stallFViolations);
    } else {
      st.stallXViolations = 0;
      st.stallFViolations = 0;
    }

    auto stopProgress =
      cppoptlib::solver::DefaultStoppingSolverProgress<EnergyObjective,
                                                       StateType>();
    stopProgress.num_iterations = remaining;
    // Stall detection. When the energy model's noise floor is reached the
    // More-Thuente search can no longer find a decrease: it burns its full
    // evaluation budget (maxfev = 20) each iteration and returns a step of
    // ~1e-12 Angstrom or less (typically exactly 0) with |f| unchanged to
    // within a few ulp, while |g| stays well above zero. Several
    // consecutive iterations like that mean more iterations from here are
    // wasted, so end the pass (see the restart below).
    //
    // The thresholds sit orders of magnitude below any step of real
    // progress: a step moving no coordinate by more than 1e-10 Angstrom
    // (|g|_inf ~ 1e-7 kJ/(mol*Angstrom) even for a stiff 1e3
    // kJ/(mol*Angstrom^2) mode), or lowering the energy by under 1e-14 of
    // max(|f|, 1). They also need three violations in a row, so one odd
    // iteration cannot end a chunk. The counts are carried in
    // OptimizerState, so GUI chunks of 1-2 iterations reach the same verdict
    // as one long chunk. This is not the earlier relative past-delta test
    // (1e-6 over 3 iterations), which fired while the optimizer was still
    // converging.
    stopProgress.x_delta = 1e-10;
    stopProgress.x_delta_violations = 3;
    stopProgress.f_delta = 1e-14;
    stopProgress.f_delta_relative = true;
    stopProgress.f_delta_violations = 3;
    stopProgress.gradient_norm = 0.0;
    stopProgress.condition_hessian = 0.0;
    // DefaultStoppingSolverProgress also enables a relative past-delta test
    // (since cppoptlib 2.0). Near a minimum it would end every chunk after a
    // few iterations and discard the L-BFGS memory; the caller decides when
    // to stop (other than the stall test above).
    stopProgress.past = 0;
    solver.stopping_progress = stopProgress;

    // An iteration of real progress is one that violates neither stall test,
    // i.e. leaves both counters at zero. The callback sees the counters
    // after every iteration (first call is before any).
    bool sawProgress = false;
    solver.SetCallback([&sawProgress,
                        &st](const EnergyObjective&, const StateType&,
                             const Solver::ProgressType& progress) {
      if (progress.num_iterations == 0)
        return;
      if (st.preconditionerAge >= 0)
        ++st.preconditionerAge;
      if (progress.x_delta_violations == 0 && progress.f_delta_violations == 0)
        sawProgress = true;
    });

    auto [solution, solverProgress] = solver.Minimize(objective, initialState);
    x = solution.x;
    st.energy = solution.value;
    st.gradient = std::move(solution.gradient);
    solver.GetHistory(st.lbfgsS, st.lbfgsY, st.lbfgsCount, st.lbfgsPos,
                      st.lbfgsScaling);
    st.stallXViolations = solverProgress.x_delta_violations;
    st.stallFViolations = solverProgress.f_delta_violations;
    if (sawProgress)
      st.lbfgsRestartSpent = false;

    const size_t ran = std::min(solverProgress.num_iterations, remaining);
    iterationsRun += ran;
    remaining -= ran;

    if (solverProgress.status == Status::IterationLimit) {
      reason = OptimizerStopReason::IterationLimit;
      break;
    }

    // Stalled. The usual cause is the correction history: pairs gathered
    // earlier can point the line search along a direction it cannot make
    // progress on, and every further iteration repeats the same failure.
    // The standard L-BFGS remedy is to discard them and restart from
    // steepest descent, so do that once. Report the stall only if it
    // happens again without an intervening iteration of real progress (or
    // if there was no history to discard). A stall on the very last
    // iteration of a chunk also restarts, so the verdict does not depend on
    // how the run is cut into chunks.
    const bool stallStatus = solverProgress.status == Status::XDeltaViolation ||
                             solverProgress.status == Status::FDeltaViolation;
    if (stallStatus && st.lbfgsCount > 0 && !st.lbfgsRestartSpent) {
      st.clearLbfgsHistory();
      st.lbfgsRestartSpent = true;
      ++st.lbfgsRestarts;
      reason = OptimizerStopReason::IterationLimit;
      continue;
    }
    reason = OptimizerStopReason::Stalled;
    break;
  }

  // A caller that is told about a stall may still call again. Make that a
  // fresh attempt from steepest descent: the history and counters that
  // produced the stall would otherwise end every later chunk on its first
  // iteration, however much progress a restart could make.
  if (reason == OptimizerStopReason::Stalled)
    st.clearLbfgsHistory();

  positions = x;

  if (state) {
    state->iterationsRun = iterationsRun;
    state->stopReason = reason;
    // L-BFGS moved positions; any cached FIRE velocity is stale.
    state->velocity.resize(0);
    state->dt = 0.0;
    state->alpha = 0.0;
    state->nPos = 0;
    state->initialized = false;
  }
  return true;
}

double largestComponent(const Eigen::VectorXd& vector)
{
  return vector.size() == 0 ? 0.0 : vector.cwiseAbs().maxCoeff();
}

// FIRE2 / ABC-FIRE driver. Gradient is evaluated at the *end* of each
// iteration (not the start) so the persisted state carries (energy,
// gradient) at the final positions on exit, and the next chunk can skip
// the bootstrap eval entirely. With a valid state on entry, total cost
// is N gradient evals per N-iteration chunk; the bootstrap eval only
// fires on the first call (or on size mismatch / explicit reset).
// Stops early, possibly before the first step, once |g|_inf is below
// stopGradient (zero disables).
bool optimizeFire(EnergyCalculator& method, Eigen::VectorXd& positions,
                  size_t chunkIterations, const FireParameters& p,
                  OptimizationAlgorithm algorithm, OptimizerState* state,
                  double stopGradient = 0.0)
{
  const Eigen::Index n = positions.size();
  Eigen::VectorXd v;
  Eigen::VectorXd grad;
  Eigen::VectorXd dr;
  double dt;
  double alpha;
  int nPos;
  double lastEnergy;
  const bool biasCorrect = (algorithm == OptimizationAlgorithm::AbcFire);

  const bool restore = state && state->initialized &&
                       state->velocity.size() == n &&
                       state->gradient.size() == n;
  if (restore) {
    v = std::move(state->velocity);
    grad = std::move(state->gradient);
    lastEnergy = state->energy;
    dt = state->dt;
    alpha = state->alpha;
    nPos = state->nPos;
  } else {
    v = Eigen::VectorXd::Zero(n);
    grad.resize(n);
    lastEnergy = method.evaluate(positions, &grad);
    dt = p.dt0;
    alpha = p.alphaStart;
    nPos = 0;
  }

  size_t step = 0;
  for (; step < chunkIterations; ++step) {
    if (stopGradient > 0.0 && largestComponent(grad) < stopGradient)
      break;

    // grad / lastEnergy are at the current positions on every iteration:
    // either restored from state, freshly bootstrapped, or computed at the
    // end of the previous iteration.
    const double power = -grad.dot(v);

    if (power > 0.0) {
      ++nPos;
      if (nPos > p.nDelay) {
        dt = std::min(dt * p.fInc, p.dtMax);
        alpha *= p.fAlpha;
      }
    } else if (power < 0.0) {
      // Always shrink dt on P<0 (matches ASE; gating shrink behind nDelay
      // would starve a stateless per-chunk caller that never reaches nDelay
      // within a chunk). Shrink first, then backtrack with the new dt.
      nPos = 0;
      dt *= p.fDec;
      positions.noalias() -= 0.5 * dt * v;
      alpha = p.alphaStart;
      v.setZero();
    }

    v.noalias() -= (dt / p.mass) * grad;

    const double fNorm = grad.norm();
    if (fNorm > 0.0) {
      const double k = alpha * v.norm() / fNorm;
      v *= (1.0 - alpha);
      v.noalias() -= k * grad;
    }

    // ABC-FIRE bias correction (Echeverri Restrepo et al. 2023).
    if (biasCorrect && nPos > 0) {
      const double bcDenom = 1.0 - std::pow(1.0 - alpha, nPos);
      if (bcDenom > 1e-12)
        v /= bcDenom;
    }

    dr.noalias() = dt * v;
    if (p.maxMove > 0.0 && n >= 3) {
      double scale = 1.0;
      // Whole xyz triplets only: a trailing partial one (n not a multiple of
      // 3, e.g. an analytic test function) would read past the end of dr.
      for (Eigen::Index i = 0; i + 3 <= n; i += 3) {
        const double atomNorm = dr.segment<3>(i).norm();
        if (atomNorm > p.maxMove)
          scale = std::min(scale, p.maxMove / atomNorm);
      }
      if (scale < 1.0) {
        dr *= scale;
        v *= scale; // keep v consistent with the move we actually took
      }
    }

    positions += dr;
    lastEnergy = method.evaluate(positions, &grad);
  }

  if (state) {
    // FIRE moved the positions, so the L-BFGS pairs no longer describe them.
    // Clear them even if it took no step: the energy and gradient set below
    // would make pairs left from another problem look current.
    state->clearLbfgsHistory();
    state->iterationsRun = step;
    state->stopReason = OptimizerStopReason::IterationLimit;
    state->velocity = std::move(v);
    state->gradient = std::move(grad);
    state->energy = lastEnergy;
    state->dt = dt;
    state->alpha = alpha;
    state->nPos = nPos;
    state->initialized = true;
  }
  return true;
}

// ABC-FIRE until |g|_inf falls below the threshold, then L-BFGS with whatever
// is left of the chunk and from then on.
bool optimizeHybrid(EnergyCalculator& method, Eigen::VectorXd& positions,
                    const OptimizationOptions& options, OptimizerState* state,
                    InternalPreconditioner* preconditioner)
{
  // The handoff needs the gradient FIRE ended with.
  OptimizerState scratch;
  OptimizerState& st = state ? *state : scratch;

  size_t iterations = 0;
  // Continue FIRE until |g|_inf is below the threshold (true) or the chunk is
  // used up.
  auto fireUntil = [&](double threshold) {
    optimizeFire(method, positions, options.chunkIterations - iterations,
                 options.fire, OptimizationAlgorithm::AbcFire, &st, threshold);
    iterations += st.iterationsRun;
    return largestComponent(st.gradient) < threshold;
  };

  if (!st.hybridSwitched) {
    const double low = options.hybrid.switchGradient;
    const double high =
      preconditioner
        ? std::max(low, options.hybrid.preconditionedSwitchGradient)
        : low;
    st.hybridSwitched = fireUntil(high);

    // The higher threshold is only safe with a preconditioner that works,
    // which is not known until it has been updated once. Ask only here, where
    // it matters: before FIRE, the geometry is about to change anyway.
    if (st.hybridSwitched && largestComponent(st.gradient) >= low &&
        !preconditioner->isValid()) {
      if (preconditioner->update(positions))
        st.preconditionerAge = 0; // L-BFGS starts from this geometry
      else
        st.hybridSwitched = fireUntil(low);
    }
  }

  if (iterations < options.chunkIterations) {
    optimizeLbfgs(method, positions, options.chunkIterations - iterations,
                  options.lbfgs, &st, preconditioner);
    iterations += st.iterationsRun;
  }
  st.iterationsRun = iterations;
  return true;
}
} // namespace

size_t adaptChunkIterations(size_t currentChunk, double measuredMs,
                            double targetMs, double smoothing, size_t minChunk,
                            size_t maxChunk)
{
  if (minChunk < 1)
    minChunk = 1;
  if (maxChunk < minChunk)
    maxChunk = minChunk;

  const size_t fallback =
    (currentChunk < minChunk)
      ? minChunk
      : (currentChunk > maxChunk ? maxChunk : currentChunk);

  if (!(measuredMs > 0.0) || !(targetMs > 0.0) || currentChunk == 0 ||
      smoothing <= 0.0)
    return fallback;

  const double ratio = targetMs / measuredMs;
  const double scale = std::pow(ratio, std::min(smoothing, 1.0));
  double proposed = static_cast<double>(currentChunk) * scale;
  const double lo = static_cast<double>(minChunk);
  const double hi = static_cast<double>(maxChunk);
  if (!(proposed > lo))
    proposed = lo;
  if (proposed > hi)
    proposed = hi;
  return static_cast<size_t>(std::lround(proposed));
}

bool optimizeSteps(EnergyCalculator& method, Eigen::VectorXd& positions,
                   const OptimizationOptions& options, OptimizerState* state,
                   InternalPreconditioner* preconditioner)
{
  if (options.chunkIterations == 0)
    return false;

  if (!InternalPreconditioner::isAvailable())
    preconditioner = nullptr;

  switch (options.algorithm) {
    case OptimizationAlgorithm::Lbfgs:
      return optimizeLbfgs(method, positions, options.chunkIterations,
                           options.lbfgs, state, preconditioner);
    case OptimizationAlgorithm::Fire2:
    case OptimizationAlgorithm::AbcFire:
      return optimizeFire(method, positions, options.chunkIterations,
                          options.fire, options.algorithm, state);
    case OptimizationAlgorithm::Hybrid:
      return optimizeHybrid(method, positions, options, state, preconditioner);
    default:
      return false;
  }
}

} // namespace Avogadro::Calc
