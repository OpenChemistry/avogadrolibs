/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "calctests.h"

#include <gtest/gtest.h>

#include <avogadro/core/avogadrocore.h>
#include <avogadro/calc/energycalculator.h>
#include <avogadro/calc/energyoptimizer.h>
#include <avogadro/core/angletools.h>
#include <avogadro/core/constraint.h>
#include <avogadro/core/molecule.h>

using namespace Avogadro::Calc;
using namespace Avogadro::Core;
using Avogadro::MaxIndex;
using Avogadro::Real;

// Mock EnergyCalculator implementation for testing
class TestEnergyCalculator : public EnergyCalculator
{
public:
  TestEnergyCalculator(const std::string& id = "test_calc",
                       const std::string& modelName = "Test Calculator")
    : m_identifier(id), m_name(modelName), m_acceptsUnitCell(false),
      m_acceptsIons(false), m_acceptsRadicals(false), m_configCalled(false)
  {
  }

  EnergyCalculator* newInstance() const override
  {
    return new TestEnergyCalculator(m_identifier, m_name);
  }

  std::string identifier() const override { return m_identifier; }

  std::string name() const override { return m_name; }

  std::string description() const override
  {
    return "Test calculator for unit testing";
  }

  Molecule::ElementMask elements() const override
  {
    // Support all elements by default
    Molecule::ElementMask mask;
    mask.set();
    return mask;
  }

  bool acceptsUnitCell() const override { return m_acceptsUnitCell; }
  bool acceptsIons() const override { return m_acceptsIons; }
  bool acceptsRadicals() const override { return m_acceptsRadicals; }

  // Simple quadratic energy function for testing
  Real value(const Eigen::VectorXd& x) override { return x.squaredNorm(); }

  void setMolecule(Molecule* mol) override { m_molecule = mol; }

  // Test helpers
  void setAcceptsUnitCell(bool val) { m_acceptsUnitCell = val; }
  void setAcceptsIons(bool val) { m_acceptsIons = val; }
  void setAcceptsRadicals(bool val) { m_acceptsRadicals = val; }
  bool wasConfigCalled() const { return m_configCalled; }
  const VariantMap& getConfig() const { return m_config; }

private:
  std::string m_identifier;
  std::string m_name;
  Molecule* m_molecule = nullptr;
  bool m_acceptsUnitCell;
  bool m_acceptsIons;
  bool m_acceptsRadicals;
  bool m_configCalled;
  VariantMap m_config;
};

class FusedEnergyCalculator : public EnergyCalculator
{
public:
  EnergyCalculator* newInstance() const override
  {
    return new FusedEnergyCalculator();
  }
  std::string identifier() const override { return "fused_test"; }
  std::string name() const override { return "Fused Test"; }
  std::string description() const override { return "Fused evaluate test"; }
  Molecule::ElementMask elements() const override
  {
    Molecule::ElementMask mask;
    mask.set();
    return mask;
  }
  void setMolecule(Molecule* /*mol*/) override {}

  Real value(const Eigen::VectorXd& x) override
  {
    ++m_valueCalls;
    return x.squaredNorm();
  }

  void gradient(const Eigen::VectorXd& x, Eigen::VectorXd& grad) override
  {
    ++m_gradientCalls;
    grad = 2.0 * x;
  }

  Real evaluate(const Eigen::VectorXd& x, Eigen::VectorXd* grad) override
  {
    ++m_evaluateCalls;
    if (grad != nullptr)
      *grad = 2.0 * x;
    return x.squaredNorm();
  }

  int evaluateCalls() const { return m_evaluateCalls; }
  int valueCalls() const { return m_valueCalls; }
  int gradientCalls() const { return m_gradientCalls; }

private:
  int m_evaluateCalls = 0;
  int m_valueCalls = 0;
  int m_gradientCalls = 0;
};

class SizedGradientCalculator : public EnergyCalculator
{
public:
  EnergyCalculator* newInstance() const override
  {
    return new SizedGradientCalculator();
  }
  std::string identifier() const override { return "sized_grad_test"; }
  std::string name() const override { return "Sized Gradient Test"; }
  std::string description() const override
  {
    return "Checks evaluate() pre-sizes gradients";
  }
  Molecule::ElementMask elements() const override
  {
    Molecule::ElementMask mask;
    mask.set();
    return mask;
  }
  void setMolecule(Molecule* /*mol*/) override {}

  Real value(const Eigen::VectorXd& x) override { return x.squaredNorm(); }

  void gradient(const Eigen::VectorXd& x, Eigen::VectorXd& grad) override
  {
    m_sawExpectedSize = (grad.size() == x.size());
    for (Eigen::Index i = 0; i < x.size(); ++i)
      grad[i] = 2.0 * x[i];
  }

  bool sawExpectedSize() const { return m_sawExpectedSize; }

private:
  bool m_sawExpectedSize = false;
};

// Test fixture for EnergyCalculator
class EnergyCalculatorTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    calculator = new TestEnergyCalculator();
    molecule = new Molecule();
  }

  void TearDown() override
  {
    delete calculator;
    delete molecule;
  }

  TestEnergyCalculator* calculator;
  Molecule* molecule;
};

// Basic Property Tests

TEST_F(EnergyCalculatorTest, Identifier)
{
  EXPECT_EQ(calculator->identifier(), "test_calc");
}

TEST_F(EnergyCalculatorTest, Name)
{
  EXPECT_EQ(calculator->name(), "Test Calculator");
}

TEST_F(EnergyCalculatorTest, Description)
{
  std::string desc = calculator->description();
  EXPECT_FALSE(desc.empty());
  EXPECT_EQ(desc, "Test calculator for unit testing");
}

TEST_F(EnergyCalculatorTest, NewInstance)
{
  EnergyCalculator* newCalc = calculator->newInstance();
  ASSERT_NE(newCalc, nullptr);
  EXPECT_EQ(newCalc->identifier(), "test_calc");
  EXPECT_EQ(newCalc->name(), "Test Calculator");
  EXPECT_NE(newCalc, calculator); // Should be a different instance
  delete newCalc;
}

TEST_F(EnergyCalculatorTest, NewInstanceIsIndependent)
{
  EnergyCalculator* calc1 = calculator->newInstance();
  EnergyCalculator* calc2 = calculator->newInstance();

  ASSERT_NE(calc1, nullptr);
  ASSERT_NE(calc2, nullptr);
  EXPECT_NE(calc1, calc2);

  delete calc1;
  delete calc2;
}

// Molecule Tests

TEST_F(EnergyCalculatorTest, SetMolecule)
{
  EXPECT_NO_THROW(calculator->setMolecule(molecule));
}

TEST_F(EnergyCalculatorTest, SetMoleculeNull)
{
  EXPECT_NO_THROW(calculator->setMolecule(nullptr));
}

// Energy Calculation Tests

TEST_F(EnergyCalculatorTest, ValueFunction)
{
  Eigen::VectorXd x(3);
  x << 1.0, 2.0, 3.0;

  Real value = calculator->value(x);
  Real expected = 1.0 + 4.0 + 9.0; // Sum of squares
  EXPECT_DOUBLE_EQ(value, expected);
}

TEST_F(EnergyCalculatorTest, ValueFunctionZeroVector)
{
  Eigen::VectorXd x(3);
  x << 0.0, 0.0, 0.0;

  Real value = calculator->value(x);
  EXPECT_DOUBLE_EQ(value, 0.0);
}

TEST_F(EnergyCalculatorTest, ValueFunctionNegativeValues)
{
  Eigen::VectorXd x(2);
  x << -3.0, 4.0;

  Real value = calculator->value(x);
  Real expected = 9.0 + 16.0; // (-3)^2 + 4^2
  EXPECT_DOUBLE_EQ(value, expected);
}

// Gradient Tests

TEST_F(EnergyCalculatorTest, GradientFunction)
{
  Eigen::VectorXd x(3);
  x << 1.0, 2.0, 3.0;

  Eigen::VectorXd grad(3);
  calculator->gradient(x, grad);

  EXPECT_EQ(grad.size(), 3);
  // Gradient values depend on the numerical differentiation
  // Just verify it runs without crashing
}

TEST_F(EnergyCalculatorTest, GradientFunctionAtZero)
{
  Eigen::VectorXd x(2);
  x << 0.0, 0.0;

  Eigen::VectorXd grad(2);
  calculator->gradient(x, grad);

  EXPECT_EQ(grad.size(), 2);
  // At zero, gradient should be close to zero
  EXPECT_NEAR(grad(0), 0.0, 1e-5);
  EXPECT_NEAR(grad(1), 0.0, 1e-5);
}

TEST_F(EnergyCalculatorTest, FiniteGradientFunction)
{
  Eigen::VectorXd x(3);
  x << 1.0, -2.0, 3.0;

  Eigen::VectorXd grad(3);
  calculator->finiteGradient(x, grad);

  EXPECT_EQ(grad.size(), 3);
  EXPECT_NEAR(grad(0), 2.0, 1e-4);
  EXPECT_NEAR(grad(1), -4.0, 1e-4);
  EXPECT_NEAR(grad(2), 6.0, 1e-4);
}

TEST_F(EnergyCalculatorTest, EvaluateWithoutGradient)
{
  Eigen::VectorXd x(3);
  x << 1.0, 2.0, 3.0;

  Real evaluated = calculator->evaluate(x, nullptr);
  EXPECT_DOUBLE_EQ(evaluated, calculator->value(x));
}

TEST_F(EnergyCalculatorTest, EvaluateWithGradient)
{
  Eigen::VectorXd x(2);
  x << 1.5, -0.5;

  Eigen::VectorXd grad(2);
  Real evaluated = calculator->evaluate(x, &grad);

  EXPECT_DOUBLE_EQ(evaluated, calculator->value(x));
  EXPECT_EQ(grad.size(), 2);
  EXPECT_NEAR(grad(0), 3.0, 1e-4);
  EXPECT_NEAR(grad(1), -1.0, 1e-4);
}

TEST(EnergyCalculatorFusedTest, EvaluateOverrideIsUsed)
{
  FusedEnergyCalculator calculator;
  Eigen::VectorXd x(2);
  x << 2.0, -3.0;

  Eigen::VectorXd grad(2);
  Real energy = calculator.evaluate(x, &grad);

  EXPECT_DOUBLE_EQ(energy, 13.0);
  EXPECT_EQ(calculator.evaluateCalls(), 1);
  EXPECT_EQ(calculator.valueCalls(), 0);
  EXPECT_EQ(calculator.gradientCalls(), 0);
  EXPECT_DOUBLE_EQ(grad(0), 4.0);
  EXPECT_DOUBLE_EQ(grad(1), -6.0);
}

TEST(EnergyCalculatorBatchTest, SupportsBatchDefaultsFalse)
{
  FusedEnergyCalculator calculator;
  EXPECT_FALSE(calculator.supportsBatch());
}

TEST(EnergyCalculatorBatchTest, ValueBatchLoopsValue)
{
  FusedEnergyCalculator calculator;

  std::vector<Eigen::VectorXd> coords;
  Eigen::VectorXd a(2);
  a << 1.0, 2.0; // |a|^2 = 5
  Eigen::VectorXd b(2);
  b << 3.0, 4.0; // |b|^2 = 25
  Eigen::VectorXd c(2);
  c << 0.0, 0.0; // 0
  coords.push_back(a);
  coords.push_back(b);
  coords.push_back(c);

  std::vector<Real> energies = calculator.valueBatch(coords);

  ASSERT_EQ(energies.size(), 3u);
  EXPECT_DOUBLE_EQ(energies[0], 5.0);
  EXPECT_DOUBLE_EQ(energies[1], 25.0);
  EXPECT_DOUBLE_EQ(energies[2], 0.0);
  // Default fallback evaluates one set at a time.
  EXPECT_EQ(calculator.valueCalls(), 3);
}

TEST(EnergyCalculatorBatchTest, GradientBatchLoopsGradient)
{
  FusedEnergyCalculator calculator;

  std::vector<Eigen::VectorXd> coords;
  Eigen::VectorXd a(2);
  a << 1.0, 2.0;
  Eigen::VectorXd b(3);
  b << 3.0, -4.0, 5.0; // differently-sized set is fine
  coords.push_back(a);
  coords.push_back(b);

  std::vector<Eigen::VectorXd> grads;
  calculator.gradientBatch(coords, grads);

  ASSERT_EQ(grads.size(), 2u);
  ASSERT_EQ(grads[0].size(), 2);
  ASSERT_EQ(grads[1].size(), 3);
  // grad = 2x for the quadratic test calculator.
  EXPECT_TRUE(grads[0].isApprox(2.0 * a));
  EXPECT_TRUE(grads[1].isApprox(2.0 * b));
  EXPECT_EQ(calculator.gradientCalls(), 2);
}

TEST(EnergyCalculatorBatchTest, EmptyBatchReturnsEmpty)
{
  FusedEnergyCalculator calculator;
  std::vector<Eigen::VectorXd> coords;

  std::vector<Real> energies = calculator.valueBatch(coords);
  EXPECT_TRUE(energies.empty());

  std::vector<Eigen::VectorXd> grads;
  calculator.gradientBatch(coords, grads);
  EXPECT_TRUE(grads.empty());
}

TEST(EnergyCalculatorEvaluateTest, DefaultEvaluatePreSizesGradient)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(3);
  x << 1.0, -2.0, 0.5;

  Eigen::VectorXd grad; // intentionally uninitialized size
  Real energy = calculator.evaluate(x, &grad);

  EXPECT_TRUE(calculator.sawExpectedSize());
  EXPECT_EQ(grad.size(), x.size());
  EXPECT_DOUBLE_EQ(energy, x.squaredNorm());
}

TEST(EnergyOptimizerTest, OptimizeStepsLbfgsReducesEnergy)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(3);
  x << 3.0, -2.0, 1.0;

  const Real initial = calculator.value(x);
  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::Lbfgs;
  options.chunkIterations = 5;

  EXPECT_TRUE(optimizeSteps(calculator, x, options));

  const Real final = calculator.value(x);
  EXPECT_LT(final, initial);
}

TEST(EnergyOptimizerTest, OptimizeStepsRejectsZeroIterations)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(3);
  x << 3.0, -2.0, 1.0;
  const Eigen::VectorXd original = x;

  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::Lbfgs;
  options.chunkIterations = 0;

  EXPECT_FALSE(optimizeSteps(calculator, x, options));
  EXPECT_TRUE(x.isApprox(original));
}

TEST(EnergyOptimizerTest, OptimizeStepsFire2ReducesEnergy)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(3);
  x << 3.0, -2.0, 1.0;

  const Real initial = calculator.value(x);
  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::Fire2;
  options.chunkIterations = 20;

  EXPECT_TRUE(optimizeSteps(calculator, x, options));

  const Real final = calculator.value(x);
  EXPECT_LT(final, initial);
}

TEST(EnergyOptimizerTest, OptimizeStepsAbcFireReducesEnergy)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(3);
  x << 3.0, -2.0, 1.0;

  const Real initial = calculator.value(x);
  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::AbcFire;
  options.chunkIterations = 20;

  EXPECT_TRUE(optimizeSteps(calculator, x, options));

  const Real final = calculator.value(x);
  EXPECT_LT(final, initial);
}

TEST(EnergyOptimizerTest, OptimizeStepsFireAtMinimumStaysPut)
{
  // Gradient is zero at x = 0; FIRE should leave the position alone instead
  // of dividing by zero in the bias-correction term or the force normalizer.
  SizedGradientCalculator calculator;
  Eigen::VectorXd x = Eigen::VectorXd::Zero(3);

  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::AbcFire;
  options.chunkIterations = 5;

  EXPECT_TRUE(optimizeSteps(calculator, x, options));
  EXPECT_TRUE(x.isZero());
}

TEST(EnergyOptimizerTest, OptimizerStatePersistsAcrossChunks)
{
  // With chunkIterations < nDelay (default 5), the adaptive timestep can
  // never ramp up inside a single chunk. Persistent state across calls
  // accumulates the positive-power counter and lets dt grow past the
  // nDelay threshold; verify by driving multiple short chunks on a
  // quadratic where every step has positive power.
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(6);
  x << 3.0, -2.0, 1.0, 0.5, -1.5, 2.0;

  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::Fire2;
  options.chunkIterations = 3;

  OptimizerState state;
  // First chunk: bootstraps state, dt stays at dt0.
  EXPECT_TRUE(optimizeSteps(calculator, x, options, &state));
  EXPECT_TRUE(state.initialized);
  EXPECT_EQ(state.gradient.size(), x.size());
  EXPECT_NEAR(state.dt, options.fire.dt0, 1e-12);

  // Drive enough additional chunks to push nPos past nDelay (5).
  for (int i = 0; i < 4; ++i)
    EXPECT_TRUE(optimizeSteps(calculator, x, options, &state));

  // dt must have grown above dt0 -- proof the adaptive timestep is alive
  // across chunks.
  EXPECT_GT(state.dt, options.fire.dt0);
  // state.gradient must remain consistent with x; |grad| = 2*|x| for the
  // quadratic. As a coarse sanity check, just verify it tracks.
  EXPECT_TRUE(state.gradient.isApprox(2.0 * x, 1e-10));
}

TEST(EnergyOptimizerTest, OptimizerStateRestartOnSizeMismatch)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x6(6);
  x6 << 3.0, -2.0, 1.0, 0.5, -1.5, 2.0;

  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::Fire2;
  options.chunkIterations = 5;

  OptimizerState state;
  EXPECT_TRUE(optimizeSteps(calculator, x6, options, &state));
  ASSERT_TRUE(state.initialized);
  ASSERT_EQ(state.velocity.size(), 6);

  // Switch to a different-sized problem; state must be silently rebuilt.
  Eigen::VectorXd x3(3);
  x3 << 1.0, 1.0, 1.0;
  EXPECT_TRUE(optimizeSteps(calculator, x3, options, &state));
  EXPECT_EQ(state.velocity.size(), 3);
  EXPECT_EQ(state.gradient.size(), 3);
}

TEST(EnergyOptimizerTest, OptimizeStepsPopulatesStateForLbfgs)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(3);
  x << 3.0, -2.0, 1.0;

  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::Lbfgs;
  options.chunkIterations = 5;

  OptimizerState state;
  EXPECT_TRUE(optimizeSteps(calculator, x, options, &state));

  // L-BFGS does not populate FIRE integrator state -- only (energy, grad).
  EXPECT_EQ(state.gradient.size(), x.size());
  EXPECT_TRUE(std::isfinite(state.energy));
  EXPECT_TRUE(state.gradient.isApprox(2.0 * x, 1e-8));
}

TEST(EnergyOptimizerTest, HybridSwitchesFireToLbfgsBelowThreshold)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(6);
  x << 3.0, -2.0, 1.0, 0.5, -1.5, 2.0;

  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::Hybrid;
  options.chunkIterations = 5;
  // For the quadratic, |grad| = 2*|x|, so this start is already below the
  // threshold: the first chunk goes straight to L-BFGS.
  options.hybrid.switchGradient = 100.0;

  OptimizerState state;
  EXPECT_TRUE(optimizeSteps(calculator, x, options, &state));
  EXPECT_TRUE(state.hybridSwitched);
  EXPECT_EQ(state.iterationsRun, 5u);

  // Further calls remain L-BFGS even if gradient grew (it won't for this
  // toy problem, but the flag is sticky).
  EXPECT_TRUE(optimizeSteps(calculator, x, options, &state));
  EXPECT_TRUE(state.hybridSwitched);
}

TEST(EnergyOptimizerTest, HybridStaysInFireAboveThreshold)
{
  SizedGradientCalculator calculator;
  Eigen::VectorXd x(6);
  x << 30.0, -20.0, 10.0, 5.0, -15.0, 20.0;

  OptimizationOptions options;
  options.algorithm = OptimizationAlgorithm::Hybrid;
  options.chunkIterations = 3;
  // Tight threshold: initial |grad|_inf = 60, ABC-FIRE will not get below
  // this in just a few chunks.
  options.hybrid.switchGradient = 1.0e-3;

  OptimizerState state;
  for (int i = 0; i < 3; ++i)
    EXPECT_TRUE(optimizeSteps(calculator, x, options, &state));
  EXPECT_FALSE(state.hybridSwitched);
}

TEST(AdaptChunkIterationsTest, ScalesUpWhenChunkUnderBudget)
{
  // Chunk ran in 5ms vs 33ms budget -> propose larger chunk.
  size_t next = adaptChunkIterations(5, /*measuredMs=*/5.0, /*targetMs=*/33.0,
                                     /*smoothing=*/1.0, 1, 200);
  EXPECT_GT(next, 5u);
  // smoothing=1.0 is fully reactive: 5 * 33/5 = 33.
  EXPECT_EQ(next, 33u);
}

TEST(AdaptChunkIterationsTest, ScalesDownWhenChunkOverBudget)
{
  // Chunk took 100ms vs 33ms budget -> shrink.
  size_t next = adaptChunkIterations(10, /*measuredMs=*/100.0,
                                     /*targetMs=*/33.0,
                                     /*smoothing=*/1.0, 1, 200);
  EXPECT_LT(next, 10u);
}

TEST(AdaptChunkIterationsTest, SmoothingDampensJumps)
{
  // Same ratio as ScalesUp test but with smoothing=0.5: chunk should
  // increase, but less than the fully-reactive proposal.
  size_t reactive = adaptChunkIterations(5, 5.0, 33.0, 1.0, 1, 200);
  size_t smoothed = adaptChunkIterations(5, 5.0, 33.0, 0.5, 1, 200);
  EXPECT_LT(smoothed, reactive);
  EXPECT_GT(smoothed, 5u);
}

TEST(AdaptChunkIterationsTest, ClampsToBounds)
{
  // Huge speedup proposal -> capped at maxChunk.
  EXPECT_EQ(adaptChunkIterations(5, 1.0, 1000.0, 1.0, 1, 50), 50u);
  // Heavy slowdown -> bottoms out at minChunk.
  EXPECT_EQ(adaptChunkIterations(5, 1000.0, 1.0, 1.0, 1, 200), 1u);
}

TEST(AdaptChunkIterationsTest, SubMillisecondMeasurementsStillScale)
{
  // 0.05ms chunk vs 33ms budget -> proposal hits maxChunk.
  EXPECT_EQ(adaptChunkIterations(5, 0.05, 33.0, 1.0, 1, 200), 200u);
}

TEST(AdaptChunkIterationsTest, NonPositiveMeasurementIsNoop)
{
  // Bogus measurement leaves the chunk size unchanged (clamped only).
  EXPECT_EQ(adaptChunkIterations(7, 0.0, 33.0, 0.7, 1, 200), 7u);
  EXPECT_EQ(adaptChunkIterations(7, -1.0, 33.0, 0.7, 1, 200), 7u);
  EXPECT_EQ(adaptChunkIterations(0, 5.0, 33.0, 0.7, 1, 200), 1u);
}

TEST(AdaptChunkIterationsTest, ConvergesToTargetAcrossSteps)
{
  // Simulate a method whose per-iteration cost is ~1ms. Adaptation
  // should home in on chunk_size ~= targetMs within a few iterations.
  constexpr double kCostPerIter = 1.0; // ms
  constexpr double kTarget = 33.0;
  constexpr double kSmoothing = 0.7;
  size_t chunk = 5;
  for (int i = 0; i < 6; ++i) {
    double measured = chunk * kCostPerIter;
    chunk = adaptChunkIterations(chunk, measured, kTarget, kSmoothing, 1, 200);
  }
  // Should be within ±15% of the target after a handful of steps.
  EXPECT_GE(chunk, 28u);
  EXPECT_LE(chunk, 38u);
}

// Constraint Tests

TEST_F(EnergyCalculatorTest, ConstraintsInitiallyEmpty)
{
  auto constraints = calculator->constraints();
  EXPECT_TRUE(constraints.empty());
}

TEST_F(EnergyCalculatorTest, SetConstraints)
{
  std::vector<Constraint> constraints;
  // Distance Constraint
  Constraint c1(0, 1, MaxIndex, MaxIndex, 1.5);
  constraints.push_back(c1);

  EXPECT_NO_THROW(calculator->setConstraints(constraints));
}

TEST_F(EnergyCalculatorTest, SetAndGetConstraints)
{
  std::vector<Constraint> constraints;
  // Distance
  Constraint c1(0, 1, MaxIndex, MaxIndex, 1.5);
  // Angle
  Constraint c2(0, 1, 2, MaxIndex, 120.0);
  constraints.push_back(c1);
  constraints.push_back(c2);

  calculator->setConstraints(constraints);
  auto retrieved = calculator->constraints();

  EXPECT_EQ(retrieved.size(), 2);
}

TEST_F(EnergyCalculatorTest, SetMultipleConstraintTypes)
{
  std::vector<Constraint> constraints;
  constraints.emplace_back(0, 1, MaxIndex, MaxIndex, 1.5);
  constraints.emplace_back(0, 1, 2, MaxIndex, 109.5);
  constraints.emplace_back(0, 1, 2, 3, 180.0);

  calculator->setConstraints(constraints);
  auto retrieved = calculator->constraints();

  EXPECT_EQ(retrieved.size(), 3);
}

TEST_F(EnergyCalculatorTest, ClearConstraints)
{
  std::vector<Constraint> constraints;
  constraints.emplace_back(0, 1, MaxIndex, MaxIndex, 1.5);
  calculator->setConstraints(constraints);

  // Clear by setting empty vector
  std::vector<Constraint> empty;
  calculator->setConstraints(empty);

  auto retrieved = calculator->constraints();
  EXPECT_TRUE(retrieved.empty());
}

TEST_F(EnergyCalculatorTest, ConstraintEnergies)
{
  Eigen::VectorXd x(6); // 2 atoms, 3 coords each
  x << 0.0, 0.0, 0.0, 1.5, 0.0, 0.0;

  std::vector<Constraint> constraints;
  constraints.emplace_back(0, 1, MaxIndex, MaxIndex, 1.5);
  calculator->setConstraints(constraints);

  Real energy = calculator->constraintEnergies(x);
  // Should be zero or near zero when constraint is satisfied
  EXPECT_GE(energy, 0.0);
}

TEST_F(EnergyCalculatorTest, ConstraintGradients)
{
  Eigen::VectorXd x(6);
  x << 0.0, 0.0, 0.0, 1.5, 0.0, 0.0;

  Eigen::VectorXd grad(6);
  grad.setZero();

  std::vector<Constraint> constraints;
  constraints.emplace_back(0, 1, MaxIndex, MaxIndex, 1.5);
  calculator->setConstraints(constraints);

  EXPECT_NO_THROW(calculator->constraintGradients(x, grad));
}

// Restraint unit / periodicity regression tests
//
// constraintEnergies() and constraintGradients() must agree: the restraint
// values are stored in degrees but the analytic gradient helpers work in
// radians, so a missing conversion silently made the gradient ~57x too large
// and pointed it at the wrong target, which sent constrained torsions
// wind-milling with energies in the millions of kJ/mol.

// Reports only the restraint terms, so finite differences of value() can be
// compared directly against constraintGradients().
class RestraintOnlyCalculator : public EnergyCalculator
{
public:
  EnergyCalculator* newInstance() const override
  {
    return new RestraintOnlyCalculator();
  }
  std::string identifier() const override { return "restraint_test"; }
  std::string name() const override { return "Restraint Test"; }
  std::string description() const override { return "Restraint terms only"; }
  Molecule::ElementMask elements() const override
  {
    Molecule::ElementMask mask;
    mask.set();
    return mask;
  }
  void setMolecule(Molecule* /*mol*/) override {}

  Real value(const Eigen::VectorXd& x) override
  {
    return constraintEnergies(x);
  }
};

// Mirrors the convention every shipping calculator follows: value() reports a
// real energy term *plus* constraintEnergies(). The base-class gradient()
// finite-differences value(), so the restraint contribution must appear in the
// gradient exactly once. Set includeRestraints(false) to model a value()
// override that forgets constraintEnergies().
class RestrainedQuadraticCalculator : public EnergyCalculator
{
public:
  EnergyCalculator* newInstance() const override
  {
    return new RestrainedQuadraticCalculator();
  }
  std::string identifier() const override { return "restrained_quadratic"; }
  std::string name() const override { return "Restrained Quadratic"; }
  std::string description() const override
  {
    return "Quadratic energy plus restraint terms";
  }
  Molecule::ElementMask elements() const override
  {
    Molecule::ElementMask mask;
    mask.set();
    return mask;
  }
  void setMolecule(Molecule* /*mol*/) override {}

  Real value(const Eigen::VectorXd& x) override
  {
    Real energy = x.squaredNorm();
    if (m_includeRestraints)
      energy += constraintEnergies(x);
    return energy;
  }

  void includeRestraints(bool include) { m_includeRestraints = include; }

private:
  bool m_includeRestraints = true;
};

namespace {

// A gauche-ish butane skeleton, C1 C2 C3 C4.
Eigen::VectorXd butaneSkeleton()
{
  Eigen::VectorXd x(12);
  x << 1.430, -0.510, -0.240, 0.760, 0.180, 0.940, -0.760, 0.180, 0.560, -1.430,
    -0.510, -0.640;
  return x;
}

// Largest disagreement between the analytic restraint gradient and a central
// difference of the restraint energy.
Real maxGradientError(RestraintOnlyCalculator& calc, const Eigen::VectorXd& x)
{
  Eigen::VectorXd analytic = Eigen::VectorXd::Zero(x.size());
  calc.constraintGradients(x, analytic);

  const Real h = 1.0e-6;
  Real worst = 0.0;
  for (Eigen::Index i = 0; i < x.size(); ++i) {
    Eigen::VectorXd xp = x, xm = x;
    xp[i] += h;
    xm[i] -= h;
    const Real numeric = (calc.value(xp) - calc.value(xm)) / (2.0 * h);
    worst = std::max(worst, std::abs(numeric - analytic[i]));
  }
  return worst;
}

} // namespace

TEST(RestraintTest, TorsionEnergyUsesDegreesAndRadianForceConstant)
{
  const Eigen::VectorXd x = butaneSkeleton();
  const Real current = Avogadro::calculateDihedral(
    x.segment<3>(0), x.segment<3>(3), x.segment<3>(6), x.segment<3>(9));

  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, 3, 45.0) });

  const Real delta = (current - 45.0) * Avogadro::DEG_TO_RAD;
  EXPECT_NEAR(calc.value(x), Constraint::DefaultAngularK * delta * delta, 1e-6);
}

TEST(RestraintTest, TorsionGradientMatchesFiniteDifference)
{
  const Eigen::VectorXd x = butaneSkeleton();
  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, 3, 45.0) });

  EXPECT_LT(maxGradientError(calc, x), 1e-3);
}

TEST(RestraintTest, AngleGradientMatchesFiniteDifference)
{
  const Eigen::VectorXd x = butaneSkeleton();
  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, MaxIndex, 105.0) });

  const Real current =
    Avogadro::calculateAngle(x.segment<3>(0), x.segment<3>(3), x.segment<3>(6));
  const Real delta = (current - 105.0) * Avogadro::DEG_TO_RAD;
  EXPECT_NEAR(calc.value(x), Constraint::DefaultAngularK * delta * delta, 1e-6);
  EXPECT_LT(maxGradientError(calc, x), 1e-3);
}

TEST(RestraintTest, AngleGradientNearCollinear)
{
  // The restraint keeps its full slope up to 0 and 180 degrees, so it must
  // still open or bend an almost collinear angle.
  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, MaxIndex, 105.0) });
  auto gradientAt = [&calc](Real side, Real offset) {
    Eigen::VectorXd x(9);
    x << 1.5, 0.0, 0.0, 0.0, 0.0, 0.0, side * 1.5 * std::cos(offset),
      1.5 * std::sin(offset), 0.0;
    Eigen::VectorXd grad = Eigen::VectorXd::Zero(9);
    calc.constraintGradients(x, grad);
    return grad;
  };

  for (Real side : { 1.0, -1.0 }) {
    SCOPED_TRACE(side);
    const Eigen::VectorXd expected = gradientAt(side, 1.0e-4);
    const Real scale = expected.cwiseAbs().maxCoeff();
    EXPECT_GT(scale, 1.0);
    for (Real offset : { 1.0e-6, 1.0e-7, 1.0e-9 }) {
      SCOPED_TRACE(offset);
      EXPECT_LT((gradientAt(side, offset) - expected).cwiseAbs().maxCoeff(),
                1.0e-3 * scale);
    }
    // exactly collinear atoms have no direction to move in
    EXPECT_EQ(gradientAt(side, 0.0).norm(), 0.0);
  }
}

TEST(RestraintTest, DistanceGradientMatchesFiniteDifference)
{
  const Eigen::VectorXd x = butaneSkeleton();
  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, MaxIndex, MaxIndex, 1.60) });

  const Real current = (x.segment<3>(0) - x.segment<3>(3)).norm();
  const Real delta = current - 1.60;
  EXPECT_NEAR(calc.value(x), Constraint::DefaultDistanceK * delta * delta,
              1e-6);
  EXPECT_LT(maxGradientError(calc, x), 1e-3);
}

TEST(RestraintTest, OutOfPlaneGradientMatchesFiniteDifference)
{
  const Eigen::VectorXd x = butaneSkeleton();
  RestraintOnlyCalculator calc;
  Constraint oop(1, 0, 2, 3, 10.0);
  oop.setType(Constraint::OutOfPlaneConstraint);
  calc.setConstraints({ oop });

  const Real current = Avogadro::outOfPlaneAngle(
    x.segment<3>(3), x.segment<3>(0), x.segment<3>(6), x.segment<3>(9));
  const Real delta = (current - 10.0) * Avogadro::DEG_TO_RAD;
  EXPECT_NEAR(calc.value(x), Constraint::DefaultAngularK * delta * delta, 1e-6);
  EXPECT_LT(maxGradientError(calc, x), 1e-3);
}

TEST(RestraintTest, SatisfiedRestraintIsAMinimum)
{
  const Eigen::VectorXd x = butaneSkeleton();
  const Real current = Avogadro::calculateDihedral(
    x.segment<3>(0), x.segment<3>(3), x.segment<3>(6), x.segment<3>(9));

  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, 3, current) });

  EXPECT_NEAR(calc.value(x), 0.0, 1e-9);

  Eigen::VectorXd grad = Eigen::VectorXd::Zero(12);
  calc.constraintGradients(x, grad);
  EXPECT_NEAR(grad.norm(), 0.0, 1e-9);
}

TEST(RestraintTest, TorsionTakesTheShortWayAroundThePeriodicSeam)
{
  // Build a -175 degree torsion by rotating the last atom about the b-c axis,
  // which lies along x here, then restrain it to +175 degrees. The shortest
  // path is 10 degrees, not 350.
  const Real t = -175.0 * Avogadro::DEG_TO_RAD;
  Eigen::VectorXd x(12);
  x << -0.5, 1.0, 0.0, 0.0, 0.0, 0.0, 1.5, 0.0, 0.0, 2.0, std::cos(t),
    std::sin(t);

  ASSERT_NEAR(Avogadro::calculateDihedral(x.segment<3>(0), x.segment<3>(3),
                                          x.segment<3>(6), x.segment<3>(9)),
              -175.0, 1e-6);

  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, 3, 175.0) });

  const Real tenDegrees = 10.0 * Avogadro::DEG_TO_RAD;
  EXPECT_NEAR(calc.value(x),
              Constraint::DefaultAngularK * tenDegrees * tenDegrees, 1e-6);
  EXPECT_LT(maxGradientError(calc, x), 1e-3);
}

TEST(RestraintTest, FrozenAtomsAreNotDraggedByARestraint)
{
  const Eigen::VectorXd x = butaneSkeleton();
  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, 3, 45.0) });

  Eigen::VectorXd mask = Eigen::VectorXd::Ones(12);
  mask.segment<3>(0).setZero(); // freeze the first carbon
  calc.setMask(mask);

  Eigen::VectorXd grad = Eigen::VectorXd::Zero(12);
  calc.constraintGradients(x, grad);

  EXPECT_NEAR(grad.segment<3>(0).norm(), 0.0, 1e-12);
  // the remaining atoms must still feel the restraint
  EXPECT_GT(grad.segment<9>(3).norm(), 1e-6);
}

TEST(RestraintTest, DefaultForceConstantDependsOnType)
{
  Constraint distance(0, 1, MaxIndex, MaxIndex, 1.5);
  Constraint angle(0, 1, 2, MaxIndex, 109.5);
  Constraint torsion(0, 1, 2, 3, 180.0);

  EXPECT_DOUBLE_EQ(distance.k(), Constraint::DefaultDistanceK);
  EXPECT_DOUBLE_EQ(angle.k(), Constraint::DefaultAngularK);
  EXPECT_DOUBLE_EQ(torsion.k(), Constraint::DefaultAngularK);

  // an explicit force constant always wins
  torsion.setK(250.0);
  EXPECT_DOUBLE_EQ(torsion.k(), 250.0);
}

TEST(RestraintTest, SetReclassifiesTheConstraintType)
{
  Constraint c(0, 1);
  // resolve and cache the inferred type
  ASSERT_EQ(c.type(), Constraint::DistanceConstraint);
  ASSERT_DOUBLE_EQ(c.k(), Constraint::DefaultDistanceK);

  // the same object is now a torsion -- a stale cached type would keep the
  // distance force constant (wrong units) and file it in the wrong bucket
  c.set(0, 1, 2, 3, 45.0);
  EXPECT_EQ(c.type(), Constraint::TorsionConstraint);
  EXPECT_DOUBLE_EQ(c.k(), Constraint::DefaultAngularK);
}

TEST(RestraintTest, ExplicitTypeSurvivesSet)
{
  // Out-of-plane cannot be inferred -- it has the same four indices as a
  // torsion -- so an explicitly assigned type must not be reset by set().
  Constraint c(1, 0, 2, 3, 10.0);
  c.setType(Constraint::OutOfPlaneConstraint);
  ASSERT_EQ(c.type(), Constraint::OutOfPlaneConstraint);

  c.set(2, 0, 1, 3, 15.0);
  EXPECT_EQ(c.type(), Constraint::OutOfPlaneConstraint);

  // passing None goes back to inferring from the indices
  c.setType(Constraint::None);
  EXPECT_EQ(c.type(), Constraint::TorsionConstraint);
}

TEST(RestraintTest, BaseGradientIncludesRestraintsExactlyOnce)
{
  // EnergyCalculator::gradient() finite-differences value(), which by
  // convention already contains constraintEnergies(). Adding
  // constraintGradients() on top of that would double the restraint force.
  const Eigen::VectorXd x = butaneSkeleton();

  RestrainedQuadraticCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, 3, 45.0) }); // violated restraint

  Eigen::VectorXd restraint = Eigen::VectorXd::Zero(x.size());
  calc.constraintGradients(x, restraint);
  ASSERT_GT(restraint.norm(), 1.0); // the restraint really is violated

  Eigen::VectorXd grad = Eigen::VectorXd::Zero(x.size());
  calc.gradient(x, grad);

  const Eigen::VectorXd quadratic = 2.0 * x;
  const Real scale = restraint.norm();

  // counted once
  EXPECT_LT((grad - (quadratic + restraint)).norm() / scale, 1e-4);
  // not missing
  EXPECT_GT((grad - quadratic).norm() / scale, 0.5);
  // not doubled
  EXPECT_GT((grad - (quadratic + 2.0 * restraint)).norm() / scale, 0.5);
}

TEST(RestraintTest, BaseGradientDependsOnValueReportingRestraints)
{
  // Documents the contract the test above relies on: the base gradient() has
  // no restraint term of its own, so a value() override that omits
  // constraintEnergies() silently drops the restraint from the gradient.
  const Eigen::VectorXd x = butaneSkeleton();

  RestrainedQuadraticCalculator calc;
  calc.setConstraints({ Constraint(0, 1, 2, 3, 45.0) });
  calc.includeRestraints(false);

  Eigen::VectorXd grad = Eigen::VectorXd::Zero(x.size());
  calc.gradient(x, grad);

  EXPECT_TRUE(grad.isApprox(2.0 * x, 1e-5));
}

TEST(RestraintTest, CoincidentDistanceConstraintProducesFiniteZeroGradient)
{
  Eigen::VectorXd x(6);
  x << 1.0, 2.0, 3.0, 1.0, 2.0, 3.0;

  RestraintOnlyCalculator calc;
  calc.setConstraints({ Constraint(0, 1, MaxIndex, MaxIndex, 0.0) });

  Eigen::VectorXd grad = Eigen::VectorXd::Zero(6);
  calc.constraintGradients(x, grad);
  EXPECT_TRUE(grad.allFinite());
  EXPECT_TRUE(grad.isZero(0.0));
}

// Mask Tests

TEST_F(EnergyCalculatorTest, SetAndGetMask)
{
  Eigen::VectorXd mask(3);
  mask << 1.0, 0.0, 1.0;

  calculator->setMask(mask);
  Eigen::VectorXd retrieved = calculator->mask();

  EXPECT_EQ(retrieved.size(), 3);
  EXPECT_DOUBLE_EQ(retrieved(0), 1.0);
  EXPECT_DOUBLE_EQ(retrieved(1), 0.0);
  EXPECT_DOUBLE_EQ(retrieved(2), 1.0);
}

TEST_F(EnergyCalculatorTest, MaskAllFree)
{
  Eigen::VectorXd mask(4);
  mask << 1.0, 1.0, 1.0, 1.0;

  calculator->setMask(mask);
  Eigen::VectorXd retrieved = calculator->mask();

  for (int i = 0; i < retrieved.size(); ++i) {
    EXPECT_DOUBLE_EQ(retrieved(i), 1.0);
  }
}

TEST_F(EnergyCalculatorTest, MaskAllFrozen)
{
  Eigen::VectorXd mask(4);
  mask << 0.0, 0.0, 0.0, 0.0;

  calculator->setMask(mask);
  Eigen::VectorXd retrieved = calculator->mask();

  for (int i = 0; i < retrieved.size(); ++i) {
    EXPECT_DOUBLE_EQ(retrieved(i), 0.0);
  }
}

TEST_F(EnergyCalculatorTest, CleanGradients)
{
  Eigen::VectorXd mask(3);
  mask << 1.0, 0.0, 1.0; // Middle coordinate frozen

  calculator->setMask(mask);

  Eigen::VectorXd grad(3);
  grad << 1.0, 2.0, 3.0;

  calculator->cleanGradients(grad);

  EXPECT_DOUBLE_EQ(grad(0), 1.0);
  EXPECT_DOUBLE_EQ(grad(1), 0.0); // Should be zeroed by mask
  EXPECT_DOUBLE_EQ(grad(2), 3.0);
}

// Capability Tests

TEST_F(EnergyCalculatorTest, DefaultCapabilities)
{
  EXPECT_FALSE(calculator->acceptsUnitCell());
  EXPECT_FALSE(calculator->acceptsIons());
  EXPECT_FALSE(calculator->acceptsRadicals());
}

TEST_F(EnergyCalculatorTest, SetAcceptsUnitCell)
{
  calculator->setAcceptsUnitCell(true);
  EXPECT_TRUE(calculator->acceptsUnitCell());

  calculator->setAcceptsUnitCell(false);
  EXPECT_FALSE(calculator->acceptsUnitCell());
}

TEST_F(EnergyCalculatorTest, SetAcceptsIons)
{
  calculator->setAcceptsIons(true);
  EXPECT_TRUE(calculator->acceptsIons());

  calculator->setAcceptsIons(false);
  EXPECT_FALSE(calculator->acceptsIons());
}

TEST_F(EnergyCalculatorTest, SetAcceptsRadicals)
{
  calculator->setAcceptsRadicals(true);
  EXPECT_TRUE(calculator->acceptsRadicals());

  calculator->setAcceptsRadicals(false);
  EXPECT_FALSE(calculator->acceptsRadicals());
}

TEST_F(EnergyCalculatorTest, AllCapabilitiesEnabled)
{
  calculator->setAcceptsUnitCell(true);
  calculator->setAcceptsIons(true);
  calculator->setAcceptsRadicals(true);

  EXPECT_TRUE(calculator->acceptsUnitCell());
  EXPECT_TRUE(calculator->acceptsIons());
  EXPECT_TRUE(calculator->acceptsRadicals());
}

// Element Mask Tests

TEST_F(EnergyCalculatorTest, ElementMask)
{
  auto mask = calculator->elements();
  EXPECT_TRUE(mask.any());
}

TEST_F(EnergyCalculatorTest, ElementMaskSize)
{
  auto mask = calculator->elements();
  // Element mask should have a reasonable size
  EXPECT_GT(mask.size(), 0);
}

// Configuration Tests

TEST_F(EnergyCalculatorTest, UserOptionsDefaultEmpty)
{
  EXPECT_TRUE(calculator->userOptions().empty());
}

TEST_F(EnergyCalculatorTest, SetUserOptionsDefaultSucceeds)
{
  EXPECT_TRUE(calculator->setUserOptions(R"({"solvent":"water"})"));
}

// Custom Calculator Tests

TEST(CustomCalculatorTest, DifferentIdentifiers)
{
  TestEnergyCalculator calc1("calc1", "Calculator 1");
  TestEnergyCalculator calc2("calc2", "Calculator 2");

  EXPECT_NE(calc1.identifier(), calc2.identifier());
  EXPECT_NE(calc1.name(), calc2.name());
}

TEST(CustomCalculatorTest, SameIdentifier)
{
  TestEnergyCalculator calc1("same_id", "Name 1");
  TestEnergyCalculator calc2("same_id", "Name 2");

  EXPECT_EQ(calc1.identifier(), calc2.identifier());
  EXPECT_NE(calc1.name(), calc2.name());
}
