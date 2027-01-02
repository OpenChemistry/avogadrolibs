/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/calc/internalpreconditioner.h>

#include <avogadro/core/angletools.h>
#include <avogadro/core/constraint.h>
#include <avogadro/core/constrainttools.h>
#include <avogadro/core/elements.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/unitcell.h>

#include <Eigen/Dense>
#include <Eigen/Geometry>

#include <algorithm>
#include <cmath>
#include <functional>
#include <limits>
#include <tuple>
#include <utility>
#include <vector>

using Avogadro::BOHR_TO_ANGSTROM;
using Avogadro::calculateAngle;
using Avogadro::calculateDihedral;
using Avogadro::DEG_TO_RAD;
using Avogadro::EV_TO_KJ_PER_MOL;
using Avogadro::HARTREE_TO_EV;
using Avogadro::Index;
using Avogadro::MaxIndex;
using Avogadro::outOfPlaneAngle;
using Avogadro::Vector3;
using Avogadro::Calc::InternalPreconditioner;
using Avogadro::Core::Constraint;
using Avogadro::Core::Elements;
using Avogadro::Core::Molecule;
using Avogadro::Core::UnitCell;

#define SKIP_IF_UNAVAILABLE()                                                  \
  if (!InternalPreconditioner::isAvailable())                                  \
  GTEST_SKIP() << "InternalPreconditioner needs Eigen 5"

namespace {

// kJ/(mol*Angstrom^2) per Ha/bohr^2
const double units =
  HARTREE_TO_EV * EV_TO_KJ_PER_MOL / (BOHR_TO_ANGSTROM * BOHR_TO_ANGSTROM);
const double shift = 0.004 * units;

struct System
{
  Molecule molecule;
  Eigen::VectorXd x;
};

System makeSystem(const std::vector<std::pair<unsigned char, Vector3>>& atoms,
                  const std::vector<std::pair<Index, Index>>& bonds)
{
  System system;
  system.x.resize(static_cast<Eigen::Index>(3 * atoms.size()));
  for (std::size_t i = 0; i < atoms.size(); ++i) {
    system.molecule.addAtom(atoms[i].first).setPosition3d(atoms[i].second);
    system.x.segment<3>(3 * i) = atoms[i].second;
  }
  for (const auto& bond : bonds)
    system.molecule.addBond(bond.first, bond.second, 1);
  return system;
}

System peroxide()
{
  return makeSystem({ { 1, Vector3(-0.31, 0.89, 0.12) },
                      { 8, Vector3(0.02, -0.03, 0.05) },
                      { 8, Vector3(1.47, 0.04, -0.02) },
                      { 1, Vector3(1.78, -0.45, 0.76) } },
                    { { 0, 1 }, { 1, 2 }, { 2, 3 } });
}

System carbonDioxide()
{
  // a tilted axis, so that nothing lines up with the coordinate axes
  const Vector3 axis = Vector3(1.0, 2.0, 3.0).normalized();
  return makeSystem(
    { { 8, -1.16 * axis }, { 6, Vector3::Zero() }, { 8, 1.16 * axis } },
    { { 0, 1 }, { 1, 2 } });
}

System butyne()
{
  return makeSystem({ { 6, Vector3(-2.06, 0.0, 0.0) },
                      { 6, Vector3(-0.60, 0.0, 0.0) },
                      { 6, Vector3(0.60, 0.0, 0.0) },
                      { 6, Vector3(2.06, 0.0, 0.0) },
                      { 1, Vector3(-2.45, 1.02, 0.0) },
                      { 1, Vector3(-2.45, -0.51, 0.88) },
                      { 1, Vector3(-2.45, -0.51, -0.88) },
                      { 1, Vector3(2.45, -1.02, 0.0) },
                      { 1, Vector3(2.45, 0.51, -0.88) },
                      { 1, Vector3(2.45, 0.51, 0.88) } },
                    { { 0, 1 },
                      { 1, 2 },
                      { 2, 3 },
                      { 0, 4 },
                      { 0, 5 },
                      { 0, 6 },
                      { 3, 7 },
                      { 3, 8 },
                      { 3, 9 } });
}

bool inverse(const InternalPreconditioner& preconditioner, Eigen::Index size,
             Eigen::MatrixXd& result)
{
  result.resize(size, size);
  for (Eigen::Index i = 0; i < size; ++i) {
    Eigen::VectorXd column = Eigen::VectorXd::Unit(size, i);
    if (!preconditioner.applyInverse(column))
      return false;
    result.col(i) = column;
  }
  return true;
}

// the dense H0, or an empty matrix if the model is invalid
Eigen::MatrixXd hessian(InternalPreconditioner& preconditioner,
                        const Eigen::VectorXd& x)
{
  Eigen::MatrixXd result;
  if (!preconditioner.update(x) || !inverse(preconditioner, x.size(), result))
    return Eigen::MatrixXd();
  return result.inverse();
}

Eigen::MatrixXd hessian(const System& system,
                        const std::vector<Constraint>& constraints = {})
{
  InternalPreconditioner preconditioner(system.molecule, Eigen::VectorXd(),
                                        constraints);
  return hessian(preconditioner, system.x);
}

using Coordinate = std::function<double(const Eigen::VectorXd&)>;

Eigen::VectorXd finiteRow(const Coordinate& q, const Eigen::VectorXd& x)
{
  const double step = 1.0e-5;
  Eigen::VectorXd row(x.size());
  for (Eigen::Index i = 0; i < x.size(); ++i) {
    Eigen::VectorXd plus = x;
    Eigen::VectorXd minus = x;
    plus[i] += step;
    minus[i] -= step;
    row[i] = (q(plus) - q(minus)) / (2.0 * step);
  }
  return row;
}

Vector3 atomAt(const Eigen::VectorXd& x, Index i)
{
  return x.segment<3>(3 * i);
}

Coordinate distanceOf(Index a, Index b)
{
  return [=](const Eigen::VectorXd& x) {
    return (atomAt(x, a) - atomAt(x, b)).norm();
  };
}

// radians
Coordinate angleOf(Index a, Index b, Index c)
{
  return [=](const Eigen::VectorXd& x) {
    return calculateAngle(atomAt(x, a), atomAt(x, b), atomAt(x, c)) *
           DEG_TO_RAD;
  };
}

Coordinate torsionOf(Index a, Index b, Index c, Index d)
{
  return [=](const Eigen::VectorXd& x) {
    return calculateDihedral(atomAt(x, a), atomAt(x, b), atomAt(x, c),
                             atomAt(x, d)) *
           DEG_TO_RAD;
  };
}

Coordinate outOfPlaneOf(Index a, Index b, Index c, Index d)
{
  return [=](const Eigen::VectorXd& x) {
    return outOfPlaneAngle(atomAt(x, a), atomAt(x, b), atomAt(x, c),
                           atomAt(x, d)) *
           DEG_TO_RAD;
  };
}

Eigen::MatrixXd rotationFor(Eigen::Index size, const Eigen::Matrix3d& rotation)
{
  Eigen::MatrixXd result = Eigen::MatrixXd::Zero(size, size);
  for (Eigen::Index i = 0; i < size; i += 3)
    result.block<3, 3>(i, i) = rotation;
  return result;
}

void expectClose(const Eigen::MatrixXd& actual, const Eigen::MatrixXd& expected,
                 double tolerance)
{
  ASSERT_GT(actual.size(), 0);
  ASSERT_EQ(actual.rows(), expected.rows());
  EXPECT_LT((actual - expected).norm(), tolerance * expected.norm());
}

} // namespace

TEST(InternalPreconditionerTest, matchesDenseReference)
{
  SKIP_IF_UNAVAILABLE();
  const System system = peroxide();
  const Eigen::VectorXd bohr = system.x / BOHR_TO_ANGSTROM;
  const auto size = bohr.size();

  auto rcov = [&system](Index a, Index b) {
    return (Elements::radiusCovalent(system.molecule.atomicNumber(a)) +
            Elements::radiusCovalent(system.molecule.atomicNumber(b))) /
           BOHR_TO_ANGSTROM;
  };
  auto r = [&bohr](Index a, Index b) { return distanceOf(a, b)(bohr); };

  Eigen::MatrixXd expected = 0.004 * Eigen::MatrixXd::Identity(size, size);
  auto add = [&](const Coordinate& q, double k) {
    const Eigen::VectorXd b = finiteRow(q, bohr);
    expected += k * b * b.transpose();
  };

  const std::pair<Index, Index> bonds[] = { { 0, 1 }, { 1, 2 }, { 2, 3 } };
  for (const auto& [a, b] : bonds) {
    const double k = 0.3601 * std::exp(-1.944 * (r(a, b) - rcov(a, b)));
    add(distanceOf(a, b), std::clamp(k, 0.02, 2.0));
  }
  const Index angles[][3] = { { 0, 1, 2 }, { 1, 2, 3 } };
  for (const auto& a : angles) {
    const double r1cov = rcov(a[0], a[1]);
    const double r2cov = rcov(a[2], a[1]);
    const double k =
      0.089 +
      0.11 * std::exp(-0.44 * (r(a[0], a[1]) + r(a[2], a[1]) - r1cov - r2cov)) *
        std::pow(r1cov * r2cov, 0.42);
    add(angleOf(a[0], a[1], a[2]), std::clamp(k, 0.04, 1.0));
  }
  // two neighbors on each oxygen, so L = 2
  const double k = 0.0015 + 14.0 * std::pow(2.0, 0.57) *
                              std::exp(-2.85 * (r(1, 2) - rcov(1, 2))) /
                              std::pow(r(1, 2) * rcov(1, 2), 4);
  add(torsionOf(0, 1, 2, 3), std::clamp(k, 0.002, 0.5));
  expected *= units;

  expectClose(hessian(system), expected, 1.0e-5);
}

TEST(InternalPreconditionerTest, symmetricPositiveDefinite)
{
  SKIP_IF_UNAVAILABLE();
  std::vector<System> systems;
  systems.push_back(carbonDioxide());
  systems.push_back(butyne());
  // two fragments
  systems.push_back(makeSystem({ { 1, Vector3(0.0, 0.0, 0.0) },
                                 { 1, Vector3(0.74, 0.0, 0.0) },
                                 { 8, Vector3(0.0, 3.0, 0.0) },
                                 { 1, Vector3(0.96, 3.0, 0.0) } },
                               { { 0, 1 }, { 2, 3 } }));
  // coincident bonded atoms
  systems.push_back(makeSystem({ { 6, Vector3(0.0, 0.0, 0.0) },
                                 { 6, Vector3(0.0, 0.0, 0.0) },
                                 { 6, Vector3(1.5, 0.0, 0.0) },
                                 { 6, Vector3(2.0, 1.4, 0.0) } },
                               { { 0, 1 }, { 1, 2 }, { 2, 3 } }));
  // an angle of exactly zero
  systems.push_back(makeSystem({ { 1, Vector3(1.0, 0.0, 0.0) },
                                 { 6, Vector3(0.0, 0.0, 0.0) },
                                 { 1, Vector3(1.2, 0.0, 0.0) } },
                               { { 0, 1 }, { 1, 2 } }));

  for (const System& system : systems) {
    InternalPreconditioner preconditioner(system.molecule, Eigen::VectorXd(),
                                          {});
    ASSERT_TRUE(preconditioner.update(system.x));
    Eigen::MatrixXd result;
    ASSERT_TRUE(inverse(preconditioner, system.x.size(), result));
    EXPECT_LT((result - result.transpose()).norm(), 1.0e-9 * result.norm());
    const Eigen::SelfAdjointEigenSolver<Eigen::MatrixXd> solver(result);
    EXPECT_GT(solver.eigenvalues().minCoeff(), 0.0);
  }
}

TEST(InternalPreconditionerTest, singleAtomIsInvalid)
{
  const System system = makeSystem({ { 6, Vector3::Zero() } }, {});
  InternalPreconditioner preconditioner(system.molecule, Eigen::VectorXd(), {});
  EXPECT_FALSE(preconditioner.update(system.x));
  EXPECT_FALSE(preconditioner.isValid());
}

TEST(InternalPreconditionerTest, noBonds)
{
  const System system =
    makeSystem({ { 18, Vector3::Zero() }, { 18, Vector3(3.5, 0.2, 0.1) } }, {});
  EXPECT_EQ(hessian(system).size(), 0);

  SKIP_IF_UNAVAILABLE();
  EXPECT_GT(
    hessian(system, { Constraint(0, 1, MaxIndex, MaxIndex, 3.0) }).size(), 0);
}

// Rigid motion may only be resisted by the diagonal shift, which fails if the
// two ends of a linear bend move in the wrong relative direction.
TEST(InternalPreconditionerTest, rigidMotionCostsOnlyTheShift)
{
  SKIP_IF_UNAVAILABLE();
  const Vector3 axis = Vector3(2.0, -1.0, 1.0).normalized();
  std::vector<System> systems;
  systems.push_back(peroxide());
  systems.push_back(carbonDioxide());
  // an angle of zero
  systems.push_back(
    makeSystem({ { 1, 1.0 * axis }, { 6, Vector3::Zero() }, { 1, 1.3 * axis } },
               { { 0, 1 }, { 1, 2 } }));

  for (const System& system : systems) {
    const Eigen::MatrixXd model = hessian(system);
    ASSERT_GT(model.size(), 0);
    for (int direction = 0; direction < 3; ++direction) {
      const Vector3 unit = Vector3::Unit(direction);
      Eigen::VectorXd translation(system.x.size());
      Eigen::VectorXd rotation(system.x.size());
      for (Eigen::Index i = 0; i < system.x.size(); i += 3) {
        translation.segment<3>(i) = unit;
        rotation.segment<3>(i) = unit.cross(Vector3(system.x.segment<3>(i)));
      }
      for (const Eigen::VectorXd& motion : { translation, rotation }) {
        const Eigen::VectorXd residual = model * motion - shift * motion;
        EXPECT_LT(residual.norm(), 1.0e-6 * (1.0 + model.norm()));
      }
    }
  }
}

TEST(InternalPreconditionerTest, rotationalInvariance)
{
  SKIP_IF_UNAVAILABLE();
  const System linear = carbonDioxide();
  const Vector3 axis = Vector3(1.0, 2.0, 3.0).normalized();
  const Eigen::MatrixXd about = rotationFor(
    linear.x.size(), Eigen::AngleAxisd(0.7, axis).toRotationMatrix());
  const Eigen::MatrixXd model = hessian(linear);
  ASSERT_GT(model.size(), 0);
  expectClose(about * model * about.transpose(), model, 1.0e-9);

  const Eigen::Matrix3d turn =
    Eigen::AngleAxisd(1.1, Vector3(-1.0, 0.5, 0.2).normalized())
      .toRotationMatrix();
  for (const System& system : { peroxide(), butyne(), carbonDioxide() }) {
    const Eigen::MatrixXd rotation = rotationFor(system.x.size(), turn);
    InternalPreconditioner preconditioner(system.molecule, Eigen::VectorXd(),
                                          {});
    const Eigen::MatrixXd before = hessian(preconditioner, system.x);
    ASSERT_GT(before.size(), 0);
    expectClose(hessian(preconditioner, rotation * system.x),
                rotation * before * rotation.transpose(), 1.0e-9);
  }
}

TEST(InternalPreconditionerTest, frozenCoordinates)
{
  SKIP_IF_UNAVAILABLE();
  const System system = butyne();
  const Eigen::MatrixXd full = hessian(system);
  ASSERT_GT(full.size(), 0);

  // one whole atom, and one coordinate of two others
  Eigen::VectorXd mask = Eigen::VectorXd::Ones(system.x.size());
  mask.segment<3>(3).setZero();
  mask[0] = 0.0;
  mask[14] = 0.0;
  std::vector<Eigen::Index> free;
  for (Eigen::Index i = 0; i < mask.size(); ++i) {
    if (mask[i] != 0.0)
      free.push_back(i);
  }

  InternalPreconditioner preconditioner(system.molecule, mask, {});
  ASSERT_TRUE(preconditioner.update(system.x));
  const Eigen::VectorXd input =
    Eigen::VectorXd::LinSpaced(system.x.size(), -3.0, 5.0);
  Eigen::VectorXd result = input;
  ASSERT_TRUE(preconditioner.applyInverse(result));

  const Eigen::MatrixXd reduced = full(free, free);
  const Eigen::VectorXd reducedInput = input(free);
  const Eigen::VectorXd expected = reduced.llt().solve(reducedInput);
  const Eigen::VectorXd actual = result(free);
  EXPECT_LT((actual - expected).norm(), 1.0e-9 * expected.norm());
  for (Eigen::Index i = 0; i < mask.size(); ++i) {
    if (mask[i] == 0.0)
      EXPECT_EQ(result[i], 0.0);
  }

  // nothing free to move
  InternalPreconditioner allFrozen(system.molecule,
                                   Eigen::VectorXd::Zero(system.x.size()), {});
  ASSERT_TRUE(allFrozen.update(system.x));
  result = input;
  ASSERT_TRUE(allFrozen.applyInverse(result));
  EXPECT_EQ(result, Eigen::VectorXd::Zero(system.x.size()));
}

TEST(InternalPreconditionerTest, restraintTerms)
{
  SKIP_IF_UNAVAILABLE();
  const System system = peroxide();
  const Eigen::MatrixXd plain = hessian(system);
  ASSERT_GT(plain.size(), 0);

  Constraint outOfPlane(1, 0, 2, 3, 10.0);
  outOfPlane.setType(Constraint::OutOfPlaneConstraint);
  Constraint stiff(0, 3, MaxIndex, MaxIndex, 2.0);
  stiff.setK(1234.0);

  const std::vector<std::pair<Constraint, Coordinate>> cases = {
    { Constraint(0, 3, MaxIndex, MaxIndex, 2.0), distanceOf(0, 3) },
    { stiff, distanceOf(0, 3) },
    { Constraint(0, 1, 3, MaxIndex, 90.0), angleOf(0, 1, 3) },
    { Constraint(0, 1, 2, 3, 60.0), torsionOf(0, 1, 2, 3) },
    { outOfPlane, outOfPlaneOf(1, 0, 2, 3) }
  };
  for (const auto& [constraint, coordinate] : cases) {
    const Eigen::VectorXd b = finiteRow(coordinate, system.x);
    const Eigen::MatrixXd expected = 2.0 * constraint.k() * b * b.transpose();
    expectClose(hessian(system, { constraint }) - plain, expected, 1.0e-5);
  }

  // invalid restraints are left out
  Constraint negative(0, 3);
  negative.setK(-1.0);
  expectClose(hessian(system, { negative, Constraint(0, 9), Constraint(2, 2) }),
              plain, 1.0e-12);
}

// A restraint row grows as 1/sin(angle), so nearly linear ones are left out.
TEST(InternalPreconditionerTest, nearLinearRestraints)
{
  SKIP_IF_UNAVAILABLE();
  for (double angle : { 1.0e-2, 1.0e-4, 1.0e-5 }) {
    SCOPED_TRACE(angle);
    const Vector3 bent(std::cos(angle), std::sin(angle), 0.0);

    // atoms 0-1-2 are nearly linear
    const System chain = makeSystem({ { 6, -1.4 * bent },
                                      { 6, Vector3::Zero() },
                                      { 6, Vector3(1.4, 0.0, 0.0) },
                                      { 6, Vector3(1.9, 1.3, 0.4) } },
                                    { { 0, 1 }, { 1, 2 }, { 2, 3 } });
    // atoms 1 and 2 nearly overlap as seen from atom 0
    const System center = makeSystem({ { 7, Vector3::Zero() },
                                       { 1, Vector3(1.0, 0.0, 0.0) },
                                       { 1, 1.2 * bent },
                                       { 1, Vector3(-0.4, 0.8, 0.5) } },
                                     { { 0, 1 }, { 0, 2 }, { 0, 3 } });
    // atom 3 is nearly perpendicular to the plane of the others, where the
    // row stays small, so it must be kept
    const System upright = makeSystem({ { 7, Vector3::Zero() },
                                        { 1, Vector3(1.0, 0.0, 0.0) },
                                        { 1, Vector3(-0.3, 0.9, 0.0) },
                                        { 1, Vector3(bent[1], 0.0, bent[0]) } },
                                      { { 0, 1 }, { 0, 2 }, { 0, 3 } });

    const Constraint torsion(0, 1, 2, 3, 60.0);
    Constraint outOfPlane(0, 1, 2, 3, 20.0);
    outOfPlane.setType(Constraint::OutOfPlaneConstraint);

    const std::vector<std::tuple<const System*, Constraint, bool>> cases = {
      { &chain, torsion, false },
      { &center, outOfPlane, false },
      { &upright, outOfPlane, true }
    };
    for (const auto& [system, constraint, kept] : cases) {
      const Eigen::MatrixXd plain = hessian(*system);
      const Eigen::MatrixXd model = hessian(*system, { constraint });
      ASSERT_GT(plain.size(), 0);
      ASSERT_GT(model.size(), 0);
      const double added = (model - plain).norm() / (2.0 * constraint.k());
      if (kept)
        EXPECT_NEAR(added, 4.0, 0.1);
      else
        EXPECT_LT(added, 1.0e-6);
    }
  }
}

TEST(InternalPreconditionerTest, periodic)
{
  SKIP_IF_UNAVAILABLE();
  const Eigen::MatrixXd expected = hessian(butyne());
  ASSERT_GT(expected.size(), 0);

  const UnitCell cell(Vector3(9.0, 0.0, 0.0), Vector3(3.0, 8.0, 0.0),
                      Vector3(1.0, 2.0, 10.0));
  System split = butyne();
  split.molecule.setUnitCell(new UnitCell(cell));
  split.x.segment<3>(0) += cell.aVector();
  split.x.segment<3>(6) -= cell.bVector();
  split.x.segment<3>(9) += cell.cVector() - cell.aVector();
  split.x.segment<3>(15) += cell.bVector();
  expectClose(hessian(split), expected, 1.0e-9);

  // a singular cell is ignored
  System singular = butyne();
  singular.molecule.setUnitCell(new UnitCell(
    Vector3(1.0, 0.0, 0.0), Vector3(1.0, 0.0, 0.0), Vector3(0.0, 0.0, 1.0)));
  expectClose(hessian(singular), expected, 1.0e-12);
}

TEST(InternalPreconditionerTest, invalidInputAndRecovery)
{
  SKIP_IF_UNAVAILABLE();
  const System system = peroxide();
  InternalPreconditioner preconditioner(system.molecule, Eigen::VectorXd(), {});

  const Eigen::VectorXd input =
    Eigen::VectorXd::LinSpaced(system.x.size(), 1.0, 2.0);
  Eigen::VectorXd vector = input;
  EXPECT_FALSE(preconditioner.applyInverse(vector));
  EXPECT_EQ(vector, input);

  ASSERT_TRUE(preconditioner.update(system.x));
  Eigen::VectorXd wrongSize = Eigen::VectorXd::Ones(5);
  EXPECT_FALSE(preconditioner.applyInverse(wrongSize));
  EXPECT_EQ(wrongSize, Eigen::VectorXd::Ones(5));

  Eigen::VectorXd notFinite = input;
  notFinite[2] = std::numeric_limits<double>::quiet_NaN();
  EXPECT_FALSE(preconditioner.applyInverse(notFinite));
  EXPECT_EQ(notFinite[0], input[0]);

  Eigen::VectorXd bad = system.x;
  bad[4] = std::numeric_limits<double>::quiet_NaN();
  EXPECT_FALSE(preconditioner.update(bad));
  EXPECT_FALSE(preconditioner.isValid());
  vector = input;
  EXPECT_FALSE(preconditioner.applyInverse(vector));
  EXPECT_EQ(vector, input);
  EXPECT_FALSE(preconditioner.update(wrongSize));

  ASSERT_TRUE(preconditioner.update(system.x));
  // no state carries over from one geometry to the next
  const Eigen::VectorXd moved = 1.1 * system.x;
  ASSERT_TRUE(preconditioner.update(moved));
  Eigen::VectorXd reused = input;
  ASSERT_TRUE(preconditioner.applyInverse(reused));
  InternalPreconditioner fresh(system.molecule, Eigen::VectorXd(), {});
  ASSERT_TRUE(fresh.update(moved));
  Eigen::VectorXd expected = input;
  ASSERT_TRUE(fresh.applyInverse(expected));
  EXPECT_EQ(reused, expected);

  // finite coordinates whose distances overflow
  Eigen::VectorXd huge = system.x;
  huge.segment<3>(3).setConstant(1.0e308);
  ASSERT_TRUE(preconditioner.update(huge));
  vector = input;
  ASSERT_TRUE(preconditioner.applyInverse(vector));
  EXPECT_TRUE(vector.allFinite());

  InternalPreconditioner taken(std::move(fresh));
  EXPECT_TRUE(taken.isValid());
  // a moved-from object is invalid, but safe to call
  EXPECT_FALSE(fresh.isValid());
  EXPECT_FALSE(fresh.update(system.x));
  vector = input;
  EXPECT_FALSE(fresh.applyInverse(vector));
  EXPECT_EQ(vector, input);
}

TEST(InternalPreconditionerTest, fusedSelectionStaysSparse)
{
  SKIP_IF_UNAVAILABLE();
  constexpr Index count = 200;
  std::vector<std::pair<unsigned char, Vector3>> atoms;
  for (Index i = 0; i < count; ++i) {
    atoms.emplace_back(static_cast<unsigned char>(6),
                       Vector3(2.0 * (i % 6) + 0.01 * i,
                               2.0 * ((i / 6) % 6) + 0.003 * i,
                               2.0 * (i / 36) + 0.002 * i));
  }
  const System system = makeSystem(atoms, {});

  std::vector<Constraint> constraints;
  for (Index i = 0; i < count; ++i) {
    for (Index j = i + 1; j < count; ++j)
      constraints.emplace_back(i, j, MaxIndex, MaxIndex, 3.0);
  }

  const Eigen::MatrixXd model = hessian(system, constraints);
  ASSERT_GT(model.size(), 0);
  int coupled = 0;
  for (Index i = 0; i < count; ++i) {
    for (Index j = i + 1; j < count; ++j) {
      if (model.block<3, 3>(3 * i, 3 * j).norm() > 1.0)
        ++coupled;
    }
  }
  EXPECT_EQ(coupled, 5000);
}

TEST(InternalPreconditionerTest, sparseFuseConstraintsFitInBudget)
{
  SKIP_IF_UNAVAILABLE();
  constexpr Index count = 200;
  std::vector<std::pair<unsigned char, Vector3>> atoms;
  std::vector<Index> selected;
  for (Index i = 0; i < count; ++i) {
    selected.push_back(i);
    atoms.emplace_back(static_cast<unsigned char>(6),
                       Vector3(2.0 * (i % 6) + 0.01 * i,
                               2.0 * ((i / 6) % 6) + 0.003 * i,
                               2.0 * (i / 36) + 0.002 * i));
  }
  const System system = makeSystem(atoms, {});
  const std::vector<Constraint> constraints = Avogadro::Core::fuseConstraints(
    system.molecule.atomPositions3d(), selected);
  ASSERT_LE(constraints.size(), 4u * count - 4u);

  const Eigen::MatrixXd model = hessian(system, constraints);
  ASSERT_GT(model.size(), 0);
  int coupled = 0;
  for (Index i = 0; i < count; ++i) {
    for (Index j = i + 1; j < count; ++j) {
      if (model.block<3, 3>(3 * i, 3 * j).norm() > 1.0)
        ++coupled;
    }
  }
  // Every sparse fuse constraint must be represented in the preconditioner.
  EXPECT_EQ(static_cast<std::size_t>(coupled), constraints.size());
}
