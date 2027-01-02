/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/angletools.h>
#include <avogadro/core/array.h>
#include <avogadro/core/constraint.h>
#include <avogadro/core/constrainttools.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/vector.h>

#include <Eigen/SVD>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <numeric>
#include <vector>

using Avogadro::DEG_TO_RAD;
using Avogadro::Index;
using Avogadro::MaxIndex;
using Avogadro::PI;
using Avogadro::Real;
using Avogadro::Vector3;
using Avogadro::Core::Array;
using Avogadro::Core::Constraint;
using Avogadro::Core::fuseAtoms;
using Avogadro::Core::fuseConstraints;
using Avogadro::Core::Molecule;
using Avogadro::Core::unfuseAtoms;

namespace {

// Build the M x 3N constraint Jacobian for a set of atoms (0..N-1) by central
// finite differences of each constraint's coordinate (Angstrom for distances,
// radians for angles/dihedrals). A rigid 3D body of N >= 3 non-collinear atoms
// must have rank exactly 3N - 6: 6 zero singular values for rigid translation
// and rotation, and 3N - 6 strictly positive singular values for all internal
// modes.
Eigen::MatrixXd constraintJacobian(const Array<Vector3>& positions,
                                   const std::vector<Constraint>& constraints)
{
  const Eigen::Index nAtoms = static_cast<Eigen::Index>(positions.size());
  const Eigen::Index nCols = 3 * nAtoms;
  const Eigen::Index nRows = static_cast<Eigen::Index>(constraints.size());
  Eigen::MatrixXd J = Eigen::MatrixXd::Zero(nRows, nCols);

  constexpr Real eps = 1.0e-6;
  Array<Vector3> perturbed = positions;

  auto measure = [](const Constraint& c, const Array<Vector3>& pos) -> Real {
    Real val = 0.0;
    c.evaluate(pos, val);
    if (c.type() != Constraint::DistanceConstraint)
      val *= DEG_TO_RAD;
    return val;
  };

  for (Eigen::Index row = 0; row < nRows; ++row) {
    const Constraint& c = constraints[static_cast<std::size_t>(row)];
    std::vector<Index> active = { c.aIndex(), c.bIndex() };
    if (c.cIndex() != MaxIndex)
      active.push_back(c.cIndex());
    if (c.dIndex() != MaxIndex)
      active.push_back(c.dIndex());

    for (Index atom : active) {
      for (int axis = 0; axis < 3; ++axis) {
        const Real orig = perturbed[atom][axis];
        perturbed[atom][axis] = orig + eps;
        const Real plus = measure(c, perturbed);
        perturbed[atom][axis] = orig - eps;
        const Real minus = measure(c, perturbed);
        perturbed[atom][axis] = orig;

        Real diff = plus - minus;
        if (c.type() == Constraint::TorsionConstraint)
          diff = std::remainder(diff, 2.0 * PI);
        J(row, 3 * static_cast<Eigen::Index>(atom) + axis) = diff / (2.0 * eps);
      }
    }
  }
  return J;
}

std::vector<Index> iotaAtoms(std::size_t n)
{
  std::vector<Index> atoms(n);
  std::iota(atoms.begin(), atoms.end(), static_cast<Index>(0));
  return atoms;
}

// Build an FCC-like 3D nanoparticle cluster of at least targetCount atoms
// (lattice spacing 4.08 Angstrom, similar to Au).
Array<Vector3> makeFccCluster(std::size_t targetCount)
{
  constexpr Real a = 4.08;
  const std::array<Vector3, 4> basis = {
    { Vector3(0.0, 0.0, 0.0), Vector3(0.5, 0.5, 0.0), Vector3(0.5, 0.0, 0.5),
      Vector3(0.0, 0.5, 0.5) }
  };

  int cells = 1;
  while (static_cast<std::size_t>(4 * cells * cells * cells) < targetCount)
    ++cells;

  std::vector<Vector3> all;
  all.reserve(static_cast<std::size_t>(4 * cells * cells * cells));
  const Real center = 0.5 * a * static_cast<Real>(cells);
  for (int ix = 0; ix < cells; ++ix) {
    for (int iy = 0; iy < cells; ++iy) {
      for (int iz = 0; iz < cells; ++iz) {
        for (const Vector3& b : basis) {
          all.emplace_back(a * (ix + b.x()) - center, a * (iy + b.y()) - center,
                           a * (iz + b.z()) - center);
        }
      }
    }
  }

  // Keep the atoms closest to the origin so the cluster is roughly spherical.
  std::sort(all.begin(), all.end(), [](const Vector3& lhs, const Vector3& rhs) {
    return lhs.squaredNorm() < rhs.squaredNorm();
  });
  all.resize(targetCount);

  Array<Vector3> positions;
  positions.reserve(targetCount);
  for (const Vector3& p : all)
    positions.push_back(p);
  return positions;
}

void expectZeroResidual(const Array<Vector3>& positions,
                        const std::vector<Constraint>& constraints)
{
  for (const Constraint& c : constraints) {
    Real measured = 0.0;
    ASSERT_TRUE(c.evaluate(positions, measured));
    if (c.type() == Constraint::TorsionConstraint) {
      const Real delta =
        std::remainder((measured - c.value()) * DEG_TO_RAD, 2.0 * PI);
      EXPECT_NEAR(delta, 0.0, 1.0e-10);
    } else {
      EXPECT_NEAR(measured, c.value(), 1.0e-10);
    }
  }
}

void expectInfinitesimallyRigid3D(const Array<Vector3>& positions,
                                  const std::vector<Constraint>& constraints)
{
  const Eigen::Index n = static_cast<Eigen::Index>(positions.size());
  ASSERT_GE(n, 3);
  const Eigen::MatrixXd J = constraintJacobian(positions, constraints);
  Eigen::JacobiSVD<Eigen::MatrixXd> svd(J);
  const Eigen::VectorXd& sv = svd.singularValues();
  ASSERT_EQ(sv.size(), std::min(J.rows(), J.cols()));

  const Eigen::Index expectedRank = 3 * n - 6;
  ASSERT_GE(sv.size(), expectedRank);

  // Every internal mode must have strictly positive first-order stiffness.
  EXPECT_GT(sv(expectedRank - 1), 1.0e-2);

  // The remaining 6 modes (if J has >= 3N rows) are rigid translation and
  // rotation and must lie in the nullspace of the constraint Jacobian.
  for (Eigen::Index k = expectedRank; k < sv.size(); ++k)
    EXPECT_LT(sv(k), 1.0e-8);
}

} // namespace

TEST(ConstraintToolsTest, degenerateInputs)
{
  Array<Vector3> positions;
  EXPECT_TRUE(fuseConstraints(positions, {}).empty());

  positions.push_back(Vector3(0.0, 0.0, 0.0));
  EXPECT_TRUE(fuseConstraints(positions, { 0 }).empty());
  EXPECT_TRUE(fuseConstraints(positions, { 0, 0 }).empty());
  EXPECT_TRUE(fuseConstraints(positions, { 0, 5 }).empty());

  // Two coincident atoms must not produce a zero-distance constraint.
  positions.push_back(Vector3(0.0, 0.0, 0.0));
  EXPECT_TRUE(fuseConstraints(positions, { 0, 1 }).empty());

  // Non-finite coordinates are ignored cleanly.
  const Real nan = std::numeric_limits<Real>::quiet_NaN();
  positions.push_back(Vector3(nan, 0.0, 0.0));
  EXPECT_TRUE(fuseConstraints(positions, { 0, 2 }).empty());
}

TEST(ConstraintToolsTest, smallSelections)
{
  Array<Vector3> positions;
  positions.push_back(Vector3(0.0, 0.0, 0.0));
  positions.push_back(Vector3(1.5, 0.0, 0.0));
  positions.push_back(Vector3(0.0, 2.0, 0.0));
  positions.push_back(Vector3(0.0, 0.0, 2.5));

  const auto c2 = fuseConstraints(positions, { 0, 1 });
  EXPECT_EQ(c2.size(), 1u);
  expectZeroResidual(positions, c2);

  const auto c3 = fuseConstraints(positions, { 0, 1, 2 });
  EXPECT_EQ(c3.size(), 3u);
  expectZeroResidual(positions, c3);
  Array<Vector3> tri;
  for (std::size_t i = 0; i < 3; ++i)
    tri.push_back(positions[i]);
  expectInfinitesimallyRigid3D(tri, c3);

  const auto c4 = fuseConstraints(positions, { 0, 1, 2, 3 });
  EXPECT_EQ(c4.size(), 6u);
  expectZeroResidual(positions, c4);
  expectInfinitesimallyRigid3D(positions, c4);
}

TEST(ConstraintToolsTest, nanoparticleIsSparseRigidAndBoundedDegree)
{
  // Full Jacobian SVD check on a 32-atom FCC cluster.
  const Array<Vector3> cluster32 = makeFccCluster(32);
  const auto c32 = fuseConstraints(cluster32, iotaAtoms(32));
  EXPECT_LE(c32.size(), 4u * 32u - 4u);
  expectZeroResidual(cluster32, c32);
  expectInfinitesimallyRigid3D(cluster32, c32);

  // Scaling and bounded-degree check on a 500-atom nanoparticle:
  // all-pairs would emit 124,750 constraints with vertex degree 499.
  const Array<Vector3> cluster500 = makeFccCluster(500);
  const auto c500 = fuseConstraints(cluster500, iotaAtoms(500));
  EXPECT_LE(c500.size(), 4u * 500u - 4u);
  expectZeroResidual(cluster500, c500);

  std::vector<int> degree(500, 0);
  for (const Constraint& c : c500) {
    ASSERT_EQ(c.type(), Constraint::DistanceConstraint);
    ++degree[c.aIndex()];
    ++degree[c.bIndex()];
  }
  const int maxDegree = *std::max_element(degree.begin(), degree.end());
  EXPECT_LE(maxDegree, 32);
}

TEST(ConstraintToolsTest, facetedSlabWithCoplanarNeighborhoodIsRigid)
{
  // 5 x 5 x 2 slab: atoms on each terrace have many coplanar local neighbors,
  // exercising the out-of-plane anchor fallback.
  Array<Vector3> slab;
  for (int iz = 0; iz < 2; ++iz) {
    for (int ix = 0; ix < 5; ++ix) {
      for (int iy = 0; iy < 5; ++iy) {
        slab.push_back(Vector3(2.5 * ix, 2.5 * iy, 2.5 * iz));
      }
    }
  }

  const auto constraints = fuseConstraints(slab, iotaAtoms(slab.size()));
  EXPECT_LE(constraints.size(), 4u * slab.size() - 4u);
  expectZeroResidual(slab, constraints);
  expectInfinitesimallyRigid3D(slab, constraints);
}

TEST(ConstraintToolsTest, disconnectedClustersMoveAsOneRigidUnit)
{
  // Two 12-atom clusters separated by 12 Angstrom. When fused together they
  // must have only 6 rigid-body modes total, not 12.
  const Array<Vector3> base = makeFccCluster(12);
  Array<Vector3> combined;
  for (const Vector3& p : base)
    combined.push_back(p);
  for (const Vector3& p : base)
    combined.push_back(p + Vector3(12.0, 1.5, -0.5));

  const auto constraints =
    fuseConstraints(combined, iotaAtoms(combined.size()));
  EXPECT_LE(constraints.size(), 4u * combined.size() - 4u);
  expectZeroResidual(combined, constraints);
  expectInfinitesimallyRigid3D(combined, constraints);
}

TEST(ConstraintToolsTest, planarSheetHasOutOfPlaneRigidity)
{
  // 5 x 5 strictly planar grid in z = 0 (like a graphene flake). Distance-only
  // constraints have zero first-order out-of-plane stiffness, so the improper
  // torsions added by fuseConstraints() are essential for full rank 3N - 6.
  Array<Vector3> sheet;
  for (int ix = 0; ix < 5; ++ix) {
    for (int iy = 0; iy < 5; ++iy)
      sheet.push_back(Vector3(1.42 * ix, 1.42 * iy, 0.0));
  }

  const auto constraints = fuseConstraints(sheet, iotaAtoms(sheet.size()));
  EXPECT_LE(constraints.size(), 4u * sheet.size() - 6u);
  expectZeroResidual(sheet, constraints);

  std::size_t torsionCount = 0;
  for (const Constraint& c : constraints) {
    if (c.type() == Constraint::TorsionConstraint)
      ++torsionCount;
  }
  EXPECT_EQ(torsionCount, sheet.size() - 3u);

  expectInfinitesimallyRigid3D(sheet, constraints);
}

TEST(ConstraintToolsTest, puckeredSheetHasOutOfPlaneRigidity)
{
  // Real sheets are never exactly planar. Distances alone leave a slightly
  // puckered one almost free to ripple, so it needs the torsions as well.
  for (const Real pucker : { 0.002, 0.01, 0.03, 0.1, 0.25 }) {
    SCOPED_TRACE(pucker);
    Array<Vector3> sheet;
    for (int ix = 0; ix < 5; ++ix) {
      for (int iy = 0; iy < 5; ++iy) {
        const Real z = pucker * std::sin(2.3 * ix + 4.1 * iy);
        sheet.push_back(Vector3(1.42 * ix, 1.42 * iy, z));
      }
    }

    const auto constraints = fuseConstraints(sheet, iotaAtoms(sheet.size()));
    EXPECT_LE(constraints.size(), 4u * sheet.size() - 6u);
    expectZeroResidual(sheet, constraints);
    expectInfinitesimallyRigid3D(sheet, constraints);
  }
}

TEST(ConstraintToolsTest, shallowZigzagChainIsRigid)
{
  // Close to a line, but it still needs torsions to hold its shape.
  Array<Vector3> chain;
  for (int i = 0; i < 10; ++i)
    chain.push_back(Vector3(1.3 * i, (i % 2) ? 0.2 : -0.2, 0.0));

  const auto constraints = fuseConstraints(chain, iotaAtoms(chain.size()));
  expectZeroResidual(chain, constraints);
  expectInfinitesimallyRigid3D(chain, constraints);
}

TEST(ConstraintToolsTest, collinearChainIsSparse)
{
  Array<Vector3> chain;
  for (int i = 0; i < 10; ++i)
    chain.push_back(Vector3(1.3 * i, 0.0, 0.0));

  const auto constraints = fuseConstraints(chain, iotaAtoms(chain.size()));
  EXPECT_EQ(constraints.size(), 3u * chain.size() - 5u);
  expectZeroResidual(chain, constraints);
}

TEST(ConstraintToolsTest, fuseAtomsDeduplicatesAndUpdatesValues)
{
  Molecule mol;
  const Array<Vector3> cluster = makeFccCluster(16);
  for (const Vector3& p : cluster)
    mol.addAtom(79).setPosition3d(p);
  // Add an external atom with an existing constraint to atom 0.
  mol.addAtom(16).setPosition3d(Vector3(10.0, 0.0, 0.0));
  mol.addConstraint(2.5, 0, 16);

  const std::vector<Index> selected = iotaAtoms(16);
  const std::size_t added = fuseAtoms(mol, selected);
  ASSERT_GT(added, 0u);
  const std::size_t countAfterFirst = mol.constraints().size();
  EXPECT_EQ(countAfterFirst, added + 1u);

  // Calling fuseAtoms a second time must not duplicate constraints.
  fuseAtoms(mol, selected);
  EXPECT_EQ(mol.constraints().size(), countAfterFirst);

  // Moving an atom and re-fusing replaces stale internal restraints with a
  // fresh network matching the new geometry while preserving the external one.
  mol.setAtomPosition3d(0, mol.atomPosition3d(0) + Vector3(0.5, 0.0, 0.0));
  const std::size_t newCount = fuseAtoms(mol, selected);
  EXPECT_LE(newCount, 4u * 16u - 4u);
  EXPECT_EQ(mol.constraints().size(), newCount + 1u);
  EXPECT_TRUE(mol.constraints().front().matches(0, 16));
  expectZeroResidual(mol.atomPositions3d(),
                     std::vector<Constraint>(mol.constraints().begin() + 1,
                                             mol.constraints().end()));
}

TEST(ConstraintToolsTest, unfuseAtomsRemovesInternalAndPreservesExternal)
{
  Molecule mol;
  const Array<Vector3> cluster = makeFccCluster(500);
  for (const Vector3& p : cluster)
    mol.addAtom(79).setPosition3d(p);
  // External ligand atoms 500 and 501.
  mol.addAtom(16).setPosition3d(Vector3(15.0, 0.0, 0.0));
  mol.addAtom(6).setPosition3d(Vector3(16.8, 0.0, 0.0));

  // External constraints: one bridging the cluster and ligand, one internal to
  // the ligand.
  mol.addConstraint(2.3, 0, 500);
  mol.addConstraint(1.8, 500, 501);

  const std::vector<Index> clusterAtoms = iotaAtoms(500);
  const std::size_t fusedCount = fuseAtoms(mol, clusterAtoms);
  EXPECT_LE(fusedCount, 4u * 500u - 4u);
  EXPECT_EQ(mol.constraints().size(), fusedCount + 2u);

  const std::size_t removed = unfuseAtoms(mol, clusterAtoms);
  EXPECT_EQ(removed, fusedCount);
  ASSERT_EQ(mol.constraints().size(), 2u);
  EXPECT_TRUE(mol.constraints()[0].matches(0, 500));
  EXPECT_TRUE(mol.constraints()[1].matches(500, 501));
}
