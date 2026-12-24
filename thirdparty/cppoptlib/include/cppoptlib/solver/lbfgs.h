// CPPNumericalSolvers - A lightweight C++ numerical optimization library
// Copyright (c) 2014    Patrick Wieschollek + Contributors
// Licensed under the MIT License (see below).
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// Author: Patrick Wieschollek
//
// More details can be found in the project documentation:
// https://github.com/PatWie/CppNumericalSolvers
#ifndef INCLUDE_CPPOPTLIB_SOLVER_LBFGS_H_
#define INCLUDE_CPPOPTLIB_SOLVER_LBFGS_H_

#include <algorithm>
#include <cmath>
#include <functional>
#include <limits>
#include <utility>

#include "../linesearch/more_thuente.h"
#include "Eigen/Core"
#include "solver.h"  // NOLINT

namespace cppoptlib::solver {

template <typename FunctionType, int m = 10,
          template <class, int> class LineSearch = linesearch::MoreThuente>
class Lbfgs
    : public Solver<FunctionType, typename cppoptlib::function::FunctionState<
                                      typename FunctionType::ScalarType,
                                      FunctionType::Dimension>> {
  static_assert(
      FunctionType::Differentiability ==
              cppoptlib::function::DifferentiabilityMode::First ||
          FunctionType::Differentiability ==
              cppoptlib::function::DifferentiabilityMode::Second,
      "L-BFGS only supports first- or second-order differentiable functions");

 public:
  using StateType = typename cppoptlib::function::FunctionState<
      typename FunctionType::ScalarType, FunctionType::Dimension>;
  using Superclass = Solver<FunctionType, StateType>;
  using ProgressType = typename Superclass::ProgressType;

  using ScalarType = typename FunctionType::ScalarType;
  using VectorType = typename FunctionType::VectorType;
  using MatrixType = typename FunctionType::MatrixType;

 private:
  // Storage for the correction pairs using Eigen matrices.
  using memory_MatrixType = Eigen::Matrix<ScalarType, Eigen::Dynamic, m>;
  using memory_VectorType = Eigen::Matrix<ScalarType, 1, m>;

 public:
  EIGEN_MAKE_ALIGNED_OPERATOR_NEW
  using Superclass::Superclass;

  // Avogadro patch: trust-radius cap on the line-search step length, in the
  // same units as |x|. Zero (default) disables the cap.
  void SetMaxStep(ScalarType max_step) { max_step_ = max_step; }
  ScalarType MaxStep() const { return max_step_; }

  // Avogadro patch: cap on the largest displacement of any xyz triplet (atom)
  // in one step, in the same units as x. Zero (default) disables the cap. It
  // only applies when the dimension is a positive multiple of three.
  void SetMaxAtomStep(ScalarType max_step) { max_atom_step_ = max_step; }
  ScalarType MaxAtomStep() const { return max_atom_step_; }

  // Avogadro patch: strong Wolfe curvature tolerance for the line search.
  // Default mirrors upstream cppoptlib (0.9, "loose Wolfe"). Tighter values
  // (e.g. 0.1, 0.01) buy fewer outer iterations at the cost of many more
  // gradient evaluations per iteration.
  void SetWolfeGtol(ScalarType gtol) { wolfe_gtol_ = gtol; }
  ScalarType WolfeGtol() const { return wolfe_gtol_; }

  // Avogadro patch: an initial inverse Hessian H_0^-1, used in place of the
  // scalar scaling at the center of the two-loop recursion. It is called with
  // the current x and a vector to replace by H_0^-1 times itself, and must be
  // symmetric positive definite. If it returns false (leaving the vector
  // alone), that iteration uses the scalar scaling. It may change between
  // iterations: the correction pairs do not depend on it.
  using PreconditionerType = std::function<bool(const VectorType&, VectorType&)>;
  void SetPreconditioner(PreconditionerType preconditioner)
  {
    preconditioner_ = std::move(preconditioner);
  }

  // Avogadro patch: carry the correction history across separate Minimize()
  // calls. A caller that runs L-BFGS in short chunks would otherwise restart
  // from steepest descent every chunk. The history is plain Eigen data
  // (dim x m columns of s and y, the number of stored pairs, the ring
  // position of the oldest pair, and the H_0 scaling) so it can live in a
  // caller's state struct. InitializeSolver consumes it instead of zeroing
  // if the shapes match; otherwise it is ignored and the solver starts cold.
  using HistoryMatrixType =
    Eigen::Matrix<ScalarType, Eigen::Dynamic, Eigen::Dynamic>;

  void SetWarmStartHistory(const HistoryMatrixType& x_diffs,
                           const HistoryMatrixType& grad_diffs, size_t count,
                           size_t pos, ScalarType scaling)
  {
    warm_x_diff_ = x_diffs;
    warm_grad_diff_ = grad_diffs;
    warm_count_ = count;
    warm_pos_ = pos;
    warm_scaling_ = scaling;
    has_warm_start_ = true;
  }

  // Export the history as it stands now (after Minimize()), including any
  // reset done by the steepest-descent fallback in OptimizationStep.
  void GetHistory(HistoryMatrixType& x_diffs, HistoryMatrixType& grad_diffs,
                  size_t& count, size_t& pos, ScalarType& scaling) const
  {
    x_diffs = x_diff_memory_;
    grad_diffs = grad_diff_memory_;
    count = mem_count_;
    pos = mem_pos_;
    scaling = scaling_factor_;
  }

  void InitializeSolver(const FunctionType& /*function*/,
                        const StateType& initial_state) override {
    const size_t dim = initial_state.x.rows();
    x_diff_memory_ = memory_MatrixType::Zero(dim, m);
    grad_diff_memory_ = memory_MatrixType::Zero(dim, m);
    alpha.resize(m);
    // Scratch buffers used every outer iteration.  Pre-sizing them
    // once here avoids a malloc/free pair per OptimizationStep call.
    x_diff_scratch_.resize(dim);
    grad_diff_scratch_.resize(dim);
    search_direction_scratch_.resize(dim);
    // Reset the circular buffer:
    mem_count_ = 0;
    mem_pos_ = 0;
    scaling_factor_ = 1;

    // Avogadro patch: restore a caller-supplied history (single use).
    if (has_warm_start_) {
      has_warm_start_ = false;
      const Eigen::Index d = static_cast<Eigen::Index>(dim);
      if (warm_x_diff_.rows() == d && warm_x_diff_.cols() == m &&
          warm_grad_diff_.rows() == d && warm_grad_diff_.cols() == m &&
          warm_count_ <= static_cast<size_t>(m) &&
          warm_pos_ < static_cast<size_t>(m) &&
          // A ring position only exists once the buffer is full.
          (warm_count_ == static_cast<size_t>(m) || warm_pos_ == 0) &&
          std::isfinite(warm_scaling_) && warm_scaling_ > ScalarType(0) &&
          warm_x_diff_.allFinite() && warm_grad_diff_.allFinite()) {
        x_diff_memory_ = warm_x_diff_;
        grad_diff_memory_ = warm_grad_diff_;
        mem_count_ = warm_count_;
        mem_pos_ = warm_pos_;
        scaling_factor_ = warm_scaling_;
      }
      warm_x_diff_.resize(0, 0);
      warm_grad_diff_.resize(0, 0);
    }
  }

  StateType OptimizationStep(const FunctionType& function,
                             const StateType& current,
                             const ProgressType& /*progress*/) override {
    constexpr ScalarType eps = std::numeric_limits<ScalarType>::epsilon();
    const ScalarType relative_eps =
        static_cast<ScalarType>(eps) *
        std::max<ScalarType>(ScalarType(1.0), current.x.norm());

    // --- Preconditioner for the two-loop recursion ---
    // If second-order information is available, build a diagonal
    // preconditioner `M^{-1} = diag(|H|)^{-1}` that will be applied to the
    // *center* of the two-loop recursion (Morales & Nocedal 2000,
    // "Automatic preconditioning by limited memory quasi-Newton updating").
    // Crucially, do NOT precondition the starting vector of the recursion:
    // the stored `(s_k, y_k)` pairs live in the unpreconditioned space, so
    // mixing a preconditioned `q_0` with unpreconditioned `s, y` corrupts
    // the recursion.  When no Hessian is available the preconditioner is
    // the identity and the usual Cholesky-style scalar `scaling_factor_` is
    // used as `H_0` instead.
    //
    // Performance: `preconditioner_diagonal` is only consumed inside the
    // `if constexpr` second-order branch.  For first-order problems --
    // the common case on this benchmark's 83-problem suite -- allocating
    // a fresh dynamic-sized vector every outer iteration costs ~5 percent
    // of total run time at small problem sizes.  We hoist the allocation
    // into the second-order branch so first-order paths pay nothing for a
    // preconditioner they do not use.
    constexpr bool has_diagonal_preconditioner =
        FunctionType::Differentiability ==
        cppoptlib::function::DifferentiabilityMode::Second;
    // Read the cached (value, gradient) from the populated FunctionState.
    // For second-order mode we still need the Hessian diagonal, which is
    // not stored on the state, so evaluate once to get it alongside a
    // fresh gradient.  For first-order the gradient is read from the
    // cache and no evaluation happens here -- we take a const reference
    // to avoid the per-iteration vector copy the previous `VectorType
    // current_gradient = current.gradient;` incurred.
    const VectorType* current_gradient_ptr;
    VectorType current_gradient_second_order;
    VectorType preconditioner_diagonal;
    if constexpr (has_diagonal_preconditioner) {
      MatrixType current_hessian;
      function(current.x, &current_gradient_second_order, &current_hessian);
      preconditioner_diagonal =
          current_hessian.diagonal().cwiseAbs().array() + eps;
      preconditioner_diagonal = preconditioner_diagonal.cwiseInverse();
      current_gradient_ptr = &current_gradient_second_order;
    } else {
      current_gradient_ptr = &current.gradient;
    }
    const VectorType& current_gradient = *current_gradient_ptr;

    // --- Two-Loop Recursion ---
    // Start from the raw gradient (unpreconditioned); the Morales-Nocedal
    // preconditioner, if any, is applied below at the center of the loop.
    // Reuse a scratch vector to avoid a per-iteration heap allocation.
    search_direction_scratch_ = current_gradient;
    VectorType& search_direction = search_direction_scratch_;

    // Number of corrections available for the two-loop recursion.  Use every
    // stored pair -- including the newest pair added at the end of the
    // previous step -- because it carries the most recent curvature
    // information and is exactly the pair that Nocedal & Wright Algorithm 7.4
    // consumes first in the backward pass.
    const int k = static_cast<int>(mem_count_);

    // --- First Loop (Backward Pass) ---
    // Iterate over stored corrections in reverse chronological order.
    for (int i = k - 1; i >= 0; i--) {
      // Compute the index in chronological order.
      // When mem_count_ < m, corrections are stored in order [0 ...
      // mem_count_-1]. When full, they are stored cyclically starting at
      // mem_pos_ (oldest) up to (mem_pos_ + m - 1) mod m.
      int idx = static_cast<int>(mem_count_ < m ? i : ((mem_pos_ + i) % m));
      const ScalarType denom =
          x_diff_memory_.col(idx).dot(grad_diff_memory_.col(idx));
      if (std::abs(denom) < eps) {
        continue;
      }
      const ScalarType rho = ScalarType(1) / denom;
      alpha(i) = rho * x_diff_memory_.col(idx).dot(search_direction);
      search_direction -= alpha(i) * grad_diff_memory_.col(idx);
    }

    // Apply the initial Hessian approximation.  With a diagonal
    // preconditioner we use `H_0 = M^{-1}` (element-wise scaling).
    // Without one we fall back to the scalar Cholesky estimate
    // `gamma = s_{k-1}^T y_{k-1} / y_{k-1}^T y_{k-1}`.
    // Avogadro patch: a caller's preconditioner replaces either one.
    const bool preconditioned =
        preconditioner_ && preconditioner_(current.x, search_direction);
    if (preconditioned) {
      // search_direction is now H_0^-1 q. Scale it as gamma above does for the
      // identity, so that H_0^-1 matches the newest pair:
      // s^T y / y^T H_0^-1 y. Without this, a model that is too soft makes
      // the line search reject the first trial step in most iterations. Never
      // scale up, and limit the reduction, since noise in y near convergence
      // would otherwise shrink the step to nothing.
      if (k > 0) {
        // mem_pos_ is 0 until the buffer is full
        const int newest = static_cast<int>((mem_pos_ + k - 1) % m);
        const auto y = grad_diff_memory_.col(newest);
        VectorType& inverse_y = grad_diff_scratch_;
        inverse_y = y;
        if (preconditioner_(current.x, inverse_y)) {
          const ScalarType curvature = y.dot(inverse_y);
          const ScalarType scale =
              y.dot(x_diff_memory_.col(newest)) / curvature;
          if (curvature > ScalarType(0) && std::isfinite(scale)) {
            search_direction *=
                std::clamp(scale, ScalarType(0.1), ScalarType(1));
          }
        }
      }
    } else if (has_diagonal_preconditioner) {
      search_direction =
          preconditioner_diagonal.asDiagonal() * search_direction;
    } else {
      search_direction *= scaling_factor_;
    }

    // --- Second Loop (Forward Pass) ---
    for (int i = 0; i < k; i++) {
      int idx = static_cast<int>(mem_count_ < m ? i : ((mem_pos_ + i) % m));
      const ScalarType denom =
          x_diff_memory_.col(idx).dot(grad_diff_memory_.col(idx));
      if (std::abs(denom) < eps) {
        continue;
      }
      const ScalarType rho = ScalarType(1) / denom;
      const ScalarType beta =
          rho * grad_diff_memory_.col(idx).dot(search_direction);
      search_direction += x_diff_memory_.col(idx) * (alpha(i) - beta);
    }

    // Check descent direction validity.
    ScalarType descent_direction = -current_gradient.dot(search_direction);
    // Initial line-search step.  When no curvature information exists yet
    // (iteration zero, or right after a fallback-to-steepest reset), the
    // raw gradient direction has unknown scale so normalize the first trial
    // step as `1 / ||d||`.  Once we have at least one correction pair, the
    // two-loop direction already carries the Hessian scaling, so the
    // standard choice `alpha_init = 1` gives full Newton-like steps that
    // are accepted in one function evaluation for well-conditioned problems.
    // Avogadro patch: a preconditioned direction is already scaled, too.
    ScalarType alpha_init = ScalarType(1);
    if (mem_count_ == 0 && !preconditioned) {
      const ScalarType search_direction_norm = search_direction.norm();
      alpha_init = (search_direction_norm > eps)
                       ? ScalarType(1) / search_direction_norm
                       : ScalarType(1);
    }
    if (!std::isfinite(descent_direction) ||
        descent_direction > -eps * relative_eps) {
      // Fall back to steepest descent if necessary.
      // Avogadro patch: search_direction is the ascent vector (+H g), negated
      // in the Search call below, so steepest descent is +g here.
      search_direction = current_gradient;
      // Reset the correction history if the descent is invalid.
      mem_count_ = 0;
      mem_pos_ = 0;
      const ScalarType gradient_norm = current_gradient.norm();
      alpha_init =
          (gradient_norm > eps) ? ScalarType(1) / gradient_norm : ScalarType(1);
      // Avogadro patch: if the correction pairs were at fault, the
      // preconditioned gradient is still a good direction.
      if (preconditioned && mem_count_ > 0 &&
          preconditioner_(current.x, search_direction)) {
        const ScalarType slope = -current_gradient.dot(search_direction);
        if (std::isfinite(slope) && slope <= -eps * relative_eps)
          alpha_init = ScalarType(1);
        else
          search_direction = current_gradient;
      }
      // Reset the correction history if the descent is invalid.
      mem_count_ = 0;
      mem_pos_ = 0;
    }

    // Avogadro patch: optional trust-radius cap. If max_step_ > 0, bound
    // |rate * search_direction| <= max_step_ by converting to a per-step
    // stpmax for the line search. Also clamp alpha_init so the line search
    // starts inside the trust region. wolfe_gtol_ is threaded through as
    // the strong Wolfe curvature tolerance.
    ScalarType stpmax_arg = std::numeric_limits<ScalarType>::infinity();
    if (max_step_ > ScalarType(0)) {
      const ScalarType dir_norm = search_direction.norm();
      if (dir_norm > eps) {
        stpmax_arg = max_step_ / dir_norm;
      }
    }
    // Avogadro patch: per-atom cap, so the limit does not depend on the
    // number of atoms.
    const Eigen::Index dim = search_direction.size();
    if (max_atom_step_ > ScalarType(0) && dim >= 3 && dim % 3 == 0) {
      ScalarType largest = ScalarType(0);
      for (Eigen::Index i = 0; i < dim; i += 3) {
        largest = std::max<ScalarType>(largest,
                                       search_direction.segment(i, 3).norm());
      }
      if (largest > eps) {
        stpmax_arg =
            std::min<ScalarType>(stpmax_arg, max_atom_step_ / largest);
      }
    }
    if (alpha_init > stpmax_arg) alpha_init = stpmax_arg;

    // Perform a line search.  The incoming `current` already carries
    // `(value, gradient)` at `current.x`, and the `State`-returning
    // overload of `Search` produces a `next` whose `(value, gradient)` are
    // captured from the line search's last internal evaluation.  No
    // redundant evaluations in either direction.
    const StateType next = LineSearch<FunctionType, 1>::Search(
        current, -search_direction, function, alpha_init,
        /*alpha_out=*/nullptr, stpmax_arg, wolfe_gtol_);

    // Guard: if the line search landed on a non-finite objective
    // (NaN or Inf), the iterate is irrecoverable.  Return the last
    // finite state so the outer stopping criterion fires on the
    // zero x-delta and the caller gets a usable result rather than
    // grinding through thousands of NaN iterations.
    if (!std::isfinite(next.value)) {
      return current;
    }

    // Compute the differences for the new correction pair.  Use
    // scratch buffers stored on the solver so we do not allocate a
    // fresh vector per outer iteration; at small problem sizes
    // (2-50 D) those per-iteration allocations accounted for ~10
    // percent of total run time on the trigonometric-10D benchmark.
    x_diff_scratch_.noalias() = next.x - current.x;
    grad_diff_scratch_.noalias() = next.gradient - current_gradient;
    const VectorType& x_diff = x_diff_scratch_;
    const VectorType& grad_diff = grad_diff_scratch_;

    // --- Curvature Condition Check ---
    // L-BFGS requires `s^T y > 0` for every stored `(s, y)` pair so the
    // implicit inverse-Hessian approximation stays positive definite
    // (Nocedal & Wright 7.4).  The More-Thuente line search enforces this
    // analytically via its curvature condition, but finite-precision noise
    // can still produce a tiny negative or zero `s^T y` near convergence;
    // accept the pair iff `s^T y > eps_machine * ||s|| * ||y||`.  This
    // matches the (unconditional in exact arithmetic) update used by
    // Nocedal's Fortran L-BFGS and libLBFGS.  The earlier cautious update
    // `s^T y > ||s||^2 * ||g|| * 1e-6` was too aggressive on badly-scaled
    // problems with large `||g||` (e.g. MGH 10 Meyer rejected 76% of
    // otherwise-valid pairs, crippling the history buffer).
    const ScalarType sy = x_diff.dot(grad_diff);
    const ScalarType sy_threshold = eps * x_diff.norm() * grad_diff.norm();
    if (sy > sy_threshold) {
      // Add the new correction pair into the circular buffer.
      if (mem_count_ < static_cast<size_t>(m)) {
        // Still have free space.
        x_diff_memory_.col(mem_count_) = x_diff;
        grad_diff_memory_.col(mem_count_) = grad_diff;
        mem_count_++;
      } else {
        // Buffer full; overwrite the oldest correction.
        x_diff_memory_.col(mem_pos_) = x_diff;
        grad_diff_memory_.col(mem_pos_) = grad_diff;
        mem_pos_ = (mem_pos_ + 1) % m;
      }

      // Update the scaling factor (initial Hessian approximation `H_0`).  The
      // standard L-BFGS choice is `gamma_k = s_k^T y_k / y_k^T y_k` (Nocedal &
      // Wright 7.20).  We keep the previous scaling when the new estimate is
      // non-finite or wildly large.
      // Avogadro patch: only for an accepted pair.  A rejected one (a zero
      // step, or negative curvature where a capped step stops short) has
      // `s^T y <= 0`, which would collapse the scaling to eps and freeze the
      // optimizer.
      constexpr ScalarType fallback_value = ScalarType(1e7);
      const ScalarType grad_diff_norm_sq = grad_diff.dot(grad_diff);
      if (grad_diff_norm_sq > eps) {
        const ScalarType temp_scaling =
            grad_diff.dot(x_diff) / grad_diff_norm_sq;
        if (std::isfinite(temp_scaling) &&
            std::abs(temp_scaling) <= fallback_value) {
          scaling_factor_ = std::max(temp_scaling, eps);
        }
        // else: keep previous scaling_factor_.
      }
      // else: grad_diff is effectively zero -- no new curvature info, keep
      // previous scaling_factor_.
    }

    return next;
  }

 private:
  memory_MatrixType x_diff_memory_;
  memory_MatrixType grad_diff_memory_;
  // Circular buffer state:
  size_t mem_count_ = 0;  // Number of corrections stored so far (max m).
  size_t mem_pos_ = 0;    // Index of the oldest correction in the buffer.

  memory_VectorType
      alpha;  // Storage for the coefficients in the two-loop recursion.
  ScalarType scaling_factor_ = 1;

  // Scratch vectors reused across every `OptimizationStep` call.
  // Allocated once in `InitializeSolver`, resized to the problem
  // dimension; their contents are fully overwritten on each entry
  // so no cross-iteration state is stored here.  At small problem
  // sizes these save a `malloc + free` per outer iteration.
  VectorType x_diff_scratch_;
  VectorType grad_diff_scratch_;
  VectorType search_direction_scratch_;

  // Avogadro patch: trust-radius cap (zero disables) and Wolfe curvature
  // tolerance for the line search.
  ScalarType max_step_ = ScalarType(0);
  // Avogadro patch: per-atom trust-radius cap (zero disables).
  ScalarType max_atom_step_ = ScalarType(0);
  ScalarType wolfe_gtol_ = ScalarType(0.9);

  // Avogadro patch: caller's H_0^-1, if any (see SetPreconditioner).
  PreconditionerType preconditioner_;

  // Avogadro patch: pending warm-start history (see SetWarmStartHistory).
  HistoryMatrixType warm_x_diff_;
  HistoryMatrixType warm_grad_diff_;
  size_t warm_count_ = 0;
  size_t warm_pos_ = 0;
  ScalarType warm_scaling_ = ScalarType(1);
  bool has_warm_start_ = false;
};

}  // namespace cppoptlib::solver

#endif  // INCLUDE_CPPOPTLIB_SOLVER_LBFGS_H_
