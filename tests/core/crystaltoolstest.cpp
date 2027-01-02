/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/crystaltools.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/spacegroups.h>
#include <avogadro/core/moleculeinfo.h>
#include <avogadro/core/residue.h>
#include <avogadro/core/unitcell.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <string>
#include <utility>
#include <vector>

using namespace Avogadro;
using namespace Avogadro::Core;

namespace {

// A 5 Angstrom cubic cell holding a carbon at the origin and an oxygen at the
// body center, bonded to each other.
Molecule cubicCell()
{
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(5.0, 0.0, 0.0), Vector3(0.0, 5.0, 0.0),
                               Vector3(0.0, 0.0, 5.0)));
  Atom c = mol.addAtom(6);
  c.setPosition3d(Vector3(0.0, 0.0, 0.0));
  Atom o = mol.addAtom(8);
  o.setPosition3d(Vector3(2.5, 2.5, 2.5));
  mol.addBond(c, o, 1);
  return mol;
}

// Counts the atoms whose fractional coordinates match @a frac.
Index countAtomsAt(const Molecule& mol, const Vector3& frac)
{
  Index count = 0;
  for (Index i = 0; i < mol.atomCount(); ++i) {
    if ((mol.unitCell()->toFractional(mol.atomPosition3d(i)) - frac).norm() <
        1e-4) {
      ++count;
    }
  }
  return count;
}

} // namespace

TEST(CrystalToolsTest, buildSupercellIntegerRepeats)
{
  Molecule mol = cubicCell();
  EXPECT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));

  EXPECT_EQ(mol.atomCount(), 4);
  EXPECT_EQ(mol.bondCount(), 2);
  EXPECT_NEAR(mol.unitCell()->a(), 10.0, 1e-6);
  EXPECT_NEAR(mol.unitCell()->b(), 5.0, 1e-6);
  EXPECT_NEAR(mol.unitCell()->c(), 5.0, 1e-6);
}

TEST(CrystalToolsTest, buildSupercellRejectsBadInput)
{
  Molecule mol = cubicCell();
  EXPECT_FALSE(CrystalTools::buildSupercell(mol, 0, 1, 1));
  // An empty range along any axis would leave nothing behind.
  EXPECT_FALSE(CrystalTools::buildSupercell(mol, Vector3(0.0, 0.0, 0.0),
                                            Vector3(0.0, 1.0, 1.0)));
  EXPECT_FALSE(CrystalTools::buildSupercell(mol, Vector3(0.0, 0.0, 0.0),
                                            Vector3(1.0, 1.0, -1.0)));
  // Nothing should have changed.
  EXPECT_EQ(mol.atomCount(), 2);

  // No unit cell at all.
  Molecule noCell;
  EXPECT_FALSE(CrystalTools::buildSupercell(noCell, Vector3(0.0, 0.0, 0.0),
                                            Vector3(1.0, 1.0, 1.0)));
}

// A NaN position has no meaningful supercell: it used to be cast to long in
// the duplicate-detection grid (undefined behavior). Refuse it instead.
TEST(CrystalToolsTest, buildSupercellRejectsNonFinitePosition)
{
  Molecule mol = cubicCell();
  Atom h = mol.addAtom(1);
  h.setPosition3d(Vector3(std::numeric_limits<double>::quiet_NaN(), 1.0, 1.0));
  const Index before = mol.atomCount();
  EXPECT_FALSE(CrystalTools::buildSupercell(mol, 2, 2, 2));
  EXPECT_EQ(mol.atomCount(), before);
  EXPECT_NEAR(mol.unitCell()->a(), 5.0, 1e-6);
}

// A coordinate set from a file can be shorter than the atom list.
TEST(CrystalToolsTest, buildSupercellRejectsMissingPositions)
{
  Molecule mol = cubicCell();
  Array<Vector3> positions;
  positions.push_back(Vector3(1.0, 1.0, 1.0));
  mol.setCoordinate3d(positions, 0);
  ASSERT_TRUE(mol.setCoordinate3d(0));
  const Index before = mol.atomCount();
  ASSERT_GT(before, mol.atomPositions3d().size());
  EXPECT_FALSE(CrystalTools::buildSupercell(mol, 2, 2, 2));
  EXPECT_EQ(mol.atomCount(), before);
}

// Finite but enormous coordinates overflow long in the grid's bin index unless
// they are clamped; this must simply not crash.
TEST(CrystalToolsTest, buildSupercellHugePosition)
{
  Molecule mol = cubicCell();
  Atom h = mol.addAtom(1);
  h.setPosition3d(Vector3(1e300, -1e300, 1e30));
  EXPECT_TRUE(CrystalTools::buildSupercell(mol, 2, 2, 2));
  EXPECT_GE(mol.atomCount(), 16);
}

// An integer range must give exactly the same result as the integer form.
TEST(CrystalToolsTest, buildSupercellIntegerRangeMatchesRepeats)
{
  Molecule repeats = cubicCell();
  CrystalTools::buildSupercell(repeats, 2, 3, 1);

  Molecule range = cubicCell();
  EXPECT_TRUE(CrystalTools::buildSupercell(range, Vector3(0.0, 0.0, 0.0),
                                           Vector3(2.0, 3.0, 1.0)));

  ASSERT_EQ(range.atomCount(), repeats.atomCount());
  EXPECT_EQ(range.bondCount(), repeats.bondCount());
  for (Index i = 0; i < repeats.atomCount(); ++i) {
    EXPECT_EQ(range.atomicNumber(i), repeats.atomicNumber(i));
    EXPECT_LT((range.atomPosition3d(i) - repeats.atomPosition3d(i)).norm(),
              1e-6);
  }
  EXPECT_NEAR(range.unitCell()->a(), repeats.unitCell()->a(), 1e-6);
  EXPECT_NEAR(range.unitCell()->b(), repeats.unitCell()->b(), 1e-6);
  EXPECT_NEAR(range.unitCell()->c(), repeats.unitCell()->c(), 1e-6);
}

// A negative integer range is still a supercell; the atoms are shifted so that
// the lower limit lands on the new origin.
TEST(CrystalToolsTest, buildSupercellIntegerRangeShiftsOrigin)
{
  Molecule mol = cubicCell();
  EXPECT_TRUE(CrystalTools::buildSupercell(mol, Vector3(-1.0, 0.0, 0.0),
                                           Vector3(1.0, 1.0, 1.0)));

  EXPECT_EQ(mol.atomCount(), 4);
  EXPECT_EQ(mol.bondCount(), 2);
  EXPECT_NEAR(mol.unitCell()->a(), 10.0, 1e-6);

  // Every atom must sit inside the new cell, and the -1 subcell must have been
  // moved to the origin.
  for (Index i = 0; i < mol.atomCount(); ++i) {
    Vector3 frac = mol.unitCell()->toFractional(mol.atomPosition3d(i));
    EXPECT_GE(frac.x(), -1e-6);
    EXPECT_LE(frac.x(), 1.0 + 1e-6);
  }
  EXPECT_EQ(countAtomsAt(mol, Vector3(0.0, 0.0, 0.0)), 1);
  EXPECT_EQ(countAtomsAt(mol, Vector3(0.5, 0.0, 0.0)), 1);
}

// A fractional range is a packing view: the cell is untouched and the copies
// extend beyond it.
TEST(CrystalToolsTest, buildSupercellFractionalRangeKeepsCell)
{
  Molecule mol = cubicCell();
  EXPECT_TRUE(CrystalTools::buildSupercell(mol, Vector3(-0.5, -0.5, -0.5),
                                           Vector3(0.5, 0.5, 0.5)));

  // The cell is left alone so that it still describes a real lattice.
  EXPECT_NEAR(mol.unitCell()->a(), 5.0, 1e-6);
  EXPECT_NEAR(mol.unitCell()->b(), 5.0, 1e-6);
  EXPECT_NEAR(mol.unitCell()->c(), 5.0, 1e-6);

  // The carbon at the origin has only one image in [-0.5, 0.5]; the oxygen at
  // the body center has one in each of the eight octants.
  EXPECT_EQ(mol.atomCount(), 9);
  EXPECT_EQ(countAtomsAt(mol, Vector3(0.0, 0.0, 0.0)), 1);
  EXPECT_EQ(countAtomsAt(mol, Vector3(-0.5, -0.5, -0.5)), 1);
  EXPECT_EQ(countAtomsAt(mol, Vector3(0.5, 0.5, 0.5)), 1);

  // Only the untranslated copy has both bonded atoms present.
  EXPECT_EQ(mol.bondCount(), 1);
}

// The fractional range is closed, so atoms sitting on a bounding face appear on
// both faces - the usual crystal packing convention.
TEST(CrystalToolsTest, buildSupercellFractionalRangeIncludesBoundaries)
{
  Molecule mol = cubicCell();
  EXPECT_TRUE(CrystalTools::buildSupercell(mol, Vector3(0.0, 0.0, 0.0),
                                           Vector3(1.5, 1.0, 1.0)));

  EXPECT_NEAR(mol.unitCell()->a(), 5.0, 1e-6);

  // The carbon sits on a corner, so it is repeated on all 2x2x2 corners of the
  // 0-1 box plus the two corners at a = 1 ... giving 8 copies; the oxygen at
  // (0.5, 0.5, 0.5) fits at a = 0.5 and a = 1.5 only.
  EXPECT_EQ(mol.atomCount(), 10);
  EXPECT_EQ(countAtomsAt(mol, Vector3(1.0, 1.0, 1.0)), 1);
  EXPECT_EQ(countAtomsAt(mol, Vector3(1.5, 0.5, 0.5)), 1);
  // Nothing beyond the requested range.
  EXPECT_EQ(countAtomsAt(mol, Vector3(2.0, 0.0, 0.0)), 0);

  EXPECT_EQ(mol.bondCount(), 2);
}

// Atoms that coincide after translation (fractional 0.0 and 1.0 are the same
// site) must be merged rather than stacked.
TEST(CrystalToolsTest, buildSupercellMergesDuplicateAtoms)
{
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(5.0, 0.0, 0.0), Vector3(0.0, 5.0, 0.0),
                               Vector3(0.0, 0.0, 5.0)));
  Atom a = mol.addAtom(6);
  a.setPosition3d(Vector3(0.0, 0.0, 0.0));
  Atom b = mol.addAtom(6); // the same site, expressed at fractional 1.0
  b.setPosition3d(Vector3(5.0, 0.0, 0.0));
  Atom c = mol.addAtom(7);
  c.setPosition3d(Vector3(1.0, 2.0, 3.0));
  mol.addBond(a, c, 1);
  mol.addBond(b, c, 2);

  EXPECT_TRUE(CrystalTools::buildSupercell(mol, 3, 1, 1));

  // 3 carbons at a = 0, 5, 10 and 15 (4 sites) plus 3 nitrogens, not 9 atoms.
  EXPECT_EQ(mol.atomCount(), 7);
  EXPECT_EQ(mol.bondCount(), 6);
}

namespace {

// A 10 Angstrom cubic cell with no atoms.
Molecule emptyTenCell()
{
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(10.0, 0.0, 0.0), Vector3(0.0, 10.0, 0.0),
                               Vector3(0.0, 0.0, 10.0)));
  return mol;
}

// A CO unit split across the a boundary: 1.0 Angstrom apart under periodic
// boundary conditions, but 9.0 Angstrom apart in plain Cartesian space.
Molecule splitAcrossBoundary(bool withBond)
{
  Molecule mol = emptyTenCell();
  Atom c = mol.addAtom(6);
  c.setPosition3d(Vector3(9.5, 5.0, 5.0));
  Atom o = mol.addAtom(8);
  o.setPosition3d(Vector3(0.5, 5.0, 5.0));
  if (withBond)
    mol.addBond(c, o, 2);
  return mol;
}

// Length of the longest bond in @a mol, which is what gives away a bond left
// stretched across the cell.
Real longestBond(const Molecule& mol)
{
  Real longest = 0.0;
  for (Index i = 0; i < mol.bondCount(); ++i) {
    const Bond bond = mol.bond(i);
    longest = std::max(
      longest, (bond.atom1().position3d() - bond.atom2().position3d()).norm());
  }
  return longest;
}

} // namespace

TEST(CrystalToolsTest, perceivePeriodicBondsFindsCrossingBond)
{
  // Nothing bonds these two in Cartesian space, but they are neighbors across
  // the a boundary.
  Molecule mol = splitAcrossBoundary(false);
  EXPECT_EQ(mol.bondCount(), 0);

  Array<CrystalTools::PeriodicBond> bonds =
    CrystalTools::perceivePeriodicBonds(mol);

  ASSERT_EQ(bonds.size(), 1);
  EXPECT_EQ(bonds[0].atom1, 0);
  EXPECT_EQ(bonds[0].atom2, 1);
  EXPECT_EQ(bonds[0].offset, Vector3i(1, 0, 0));
  EXPECT_EQ(bonds[0].order, 1);
  EXPECT_TRUE(bonds[0].perceived);
}

TEST(CrystalToolsTest, perceivePeriodicBondsSkipsDisorderAlternatives)
{
  // Alternative sites across the a boundary do not bond...
  Molecule mol = splitAcrossBoundary(false);
  ASSERT_TRUE(mol.setDisorder(0, "A", "1"));
  ASSERT_TRUE(mol.setDisorder(1, "A", "2"));
  EXPECT_EQ(CrystalTools::perceivePeriodicBonds(mol).size(), 0);

  // ...but compatible (same group) or ordered sites still do.
  ASSERT_TRUE(mol.setDisorder(1, "A", "1"));
  EXPECT_EQ(CrystalTools::perceivePeriodicBonds(mol).size(), 1);
  ASSERT_TRUE(mol.setDisorder(1, "", ""));
  EXPECT_EQ(CrystalTools::perceivePeriodicBonds(mol).size(), 1);
}

TEST(CrystalToolsTest, perceivePeriodicBondsRoutesStretchedBond)
{
  // The same pair, this time with the stretched bond already in the file. It
  // keeps its order and gains the offset that makes it short.
  Molecule mol = splitAcrossBoundary(true);
  Array<CrystalTools::PeriodicBond> bonds =
    CrystalTools::perceivePeriodicBonds(mol);

  ASSERT_EQ(bonds.size(), 1);
  EXPECT_EQ(bonds[0].offset, Vector3i(1, 0, 0));
  EXPECT_EQ(bonds[0].order, 2);
  EXPECT_FALSE(bonds[0].perceived);
}

// A bond can reach past the half-cell mark without crossing a boundary when an
// axis is short - rutile's c axis is 2.96 Angstrom, less than two Ti-O bonds -
// so the nearest image is not on its own a safe test for rerouting.
TEST(CrystalToolsTest, perceivePeriodicBondsLeavesShortAxisBondAlone)
{
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(10.0, 0.0, 0.0), Vector3(0.0, 10.0, 0.0),
                               Vector3(0.0, 0.0, 3.0)));
  Atom a = mol.addAtom(22); // Ti, covalent radius 1.60
  a.setPosition3d(Vector3(5.0, 5.0, 0.0));
  Atom b = mol.addAtom(22);
  b.setPosition3d(Vector3(5.0, 5.0, 1.9)); // past c/2, but a plausible bond
  mol.addBond(a, b, 1);

  Array<CrystalTools::PeriodicBond> bonds =
    CrystalTools::perceivePeriodicBonds(mol);

  ASSERT_GE(bonds.size(), 1);
  EXPECT_FALSE(bonds[0].perceived);
  EXPECT_EQ(bonds[0].offset, Vector3i(0, 0, 0));
}

TEST(CrystalToolsTest, perceivePeriodicBondsInsideCell)
{
  // Two bonds inside the cell, of which the molecule only has the first
  Molecule mol;
  mol.setUnitCell(new UnitCell(20.0, 20.0, 20.0, PI / 2, PI / 2, PI / 2));
  const Index si = mol.addAtom(14, Vector3(10.0, 10.0, 10.0)).index();
  const Index o1 = mol.addAtom(8, Vector3(11.6, 10.0, 10.0)).index();
  const Index o2 = mol.addAtom(8, Vector3(8.4, 10.0, 10.0)).index();
  mol.addBond(si, o1, 2);

  EXPECT_EQ(CrystalTools::perceivePeriodicBonds(mol).size(), 1);

  const auto bonds = CrystalTools::perceivePeriodicBonds(mol, 0.45, true);
  ASSERT_EQ(bonds.size(), 2);
  EXPECT_EQ(bonds[0].order, 2);
  EXPECT_FALSE(bonds[0].perceived);
  EXPECT_EQ(std::minmax(bonds[1].atom1, bonds[1].atom2), std::minmax(si, o2));
  EXPECT_TRUE(bonds[1].offset.isZero());
  EXPECT_TRUE(bonds[1].perceived);
}

TEST(CrystalToolsTest, perceivePeriodicBondsOutsideCell)
{
  // The oxygen is two cells away from the image that is next to the silicon,
  // which itself lies outside the cell
  Molecule mol;
  mol.setUnitCell(new UnitCell(10.0, 10.0, 10.0, PI / 2, PI / 2, PI / 2));
  const Index si = mol.addAtom(14, Vector3(-13.0, 5.0, 5.0)).index();
  const Index o = mol.addAtom(8, Vector3(8.6, 5.0, 5.0)).index();

  const auto bonds = CrystalTools::perceivePeriodicBonds(mol);
  ASSERT_EQ(bonds.size(), 1);
  EXPECT_EQ(std::minmax(bonds[0].atom1, bonds[0].atom2), std::minmax(si, o));
  const Vector3 image =
    mol.atomPosition3d(bonds[0].atom2) + bonds[0].offset.cast<double>() * 10.0;
  EXPECT_NEAR((image - mol.atomPosition3d(bonds[0].atom1)).norm(), 1.6, 1e-9);
}

TEST(CrystalToolsTest, perceivePeriodicBondsWithoutCell)
{
  Molecule mol;
  Atom a = mol.addAtom(6);
  a.setPosition3d(Vector3(0.0, 0.0, 0.0));
  Atom b = mol.addAtom(8);
  b.setPosition3d(Vector3(1.2, 0.0, 0.0));
  mol.addBond(a, b, 3);

  Array<CrystalTools::PeriodicBond> bonds =
    CrystalTools::perceivePeriodicBonds(mol);

  ASSERT_EQ(bonds.size(), 1);
  EXPECT_EQ(bonds[0].offset, Vector3i(0, 0, 0));
  EXPECT_EQ(bonds[0].order, 3);
  EXPECT_FALSE(bonds[0].perceived);
}

TEST(CrystalToolsTest, buildSupercellJoinsCopiesAcrossBoundary)
{
  // Without the option the two copies stay unbonded, as before.
  Molecule plain = splitAcrossBoundary(false);
  EXPECT_TRUE(CrystalTools::buildSupercell(plain, 2, 1, 1));
  EXPECT_EQ(plain.bondCount(), 0);

  // With it, the halves either side of the boundary are joined.
  Molecule joined = splitAcrossBoundary(false);
  EXPECT_TRUE(CrystalTools::buildSupercell(
    joined, 2, 1, 1, CrystalTools::PerceivePeriodicBonds));
  EXPECT_EQ(joined.atomCount(), 4);
  ASSERT_EQ(joined.bondCount(), 1);
  EXPECT_NEAR(longestBond(joined), 1.0, 1e-6);
}

// A bond the molecule already had must never be dropped, even where the copy it
// points at falls outside the range.
TEST(CrystalToolsTest, buildSupercellKeepsExistingBondsAtRangeEdge)
{
  Molecule mol = splitAcrossBoundary(true);
  EXPECT_TRUE(CrystalTools::buildSupercell(
    mol, 1, 1, 1, CrystalTools::PerceivePeriodicBonds));
  EXPECT_EQ(mol.atomCount(), 2);
  EXPECT_EQ(mol.bondCount(), 1);

  // Two copies: one bond becomes short, the outer one still has to wrap.
  Molecule two = splitAcrossBoundary(true);
  EXPECT_TRUE(CrystalTools::buildSupercell(
    two, 2, 1, 1, CrystalTools::PerceivePeriodicBonds));
  EXPECT_EQ(two.bondCount(), 2);
  EXPECT_EQ(two.bondOrders()[0], 2); // the order survives the rerouting
}

// A perceived bond is only added where both ends are actually present, so a
// packing view stays cut at its outer faces instead of growing spurious bonds.
TEST(CrystalToolsTest, buildSupercellPackingLeavesOuterFacesCut)
{
  Molecule mol = splitAcrossBoundary(false);
  EXPECT_TRUE(CrystalTools::buildSupercell(
    mol, Vector3(0.0, 0.0, 0.0), Vector3(2.5, 1.0, 1.0),
    CrystalTools::PerceivePeriodicBonds));

  // Carbon at 0.95 and 1.95; oxygen at 0.05, 1.05 and 2.05.
  EXPECT_EQ(mol.atomCount(), 5);
  // Both carbons find their oxygen; nothing reaches past the range.
  EXPECT_EQ(mol.bondCount(), 2);
  EXPECT_NEAR(longestBond(mol), 1.0, 1e-6);
}

TEST(CrystalToolsTest, buildSupercellCarriesOccupancy)
{
  Molecule mol = cubicCell();
  ASSERT_TRUE(mol.setOccupancy(1, 0.5));
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  ASSERT_EQ(mol.atomCount(), 4);
  Index oxygens = 0;
  for (Index i = 0; i < mol.atomCount(); ++i) {
    EXPECT_EQ(mol.occupancy(i), mol.atomicNumber(i) == 8 ? 0.5 : 1.0) << i;
    if (mol.atomicNumber(i) == 8)
      ++oxygens;
  }
  EXPECT_EQ(oxygens, 2);
}

TEST(CrystalToolsTest, buildSupercellCarriesDisorder)
{
  Molecule mol = cubicCell();
  ASSERT_TRUE(mol.setDisorder(1, "A", "2"));
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  ASSERT_EQ(mol.atomCount(), 4);
  for (Index i = 0; i < mol.atomCount(); ++i) {
    const bool oxygen = mol.atomicNumber(i) == 8;
    EXPECT_EQ(mol.disorderGroup(i), oxygen ? "2" : "") << i;
    EXPECT_EQ(mol.disorderAssembly(i), oxygen ? "A" : "") << i;
  }
}

TEST(CrystalToolsTest, buildSupercellKeepsCoincidentDisorderSites)
{
  // Substitutional disorder: two atoms with different groups, same position.
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(5.0, 0.0, 0.0), Vector3(0.0, 5.0, 0.0),
                               Vector3(0.0, 0.0, 5.0)));
  mol.addAtom(26).setPosition3d(Vector3(1.0, 1.0, 1.0));
  mol.addAtom(27).setPosition3d(Vector3(1.0, 1.0, 1.0));
  ASSERT_TRUE(mol.setDisorder(0, "A", "1"));
  ASSERT_TRUE(mol.setDisorder(1, "A", "2"));

  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  ASSERT_EQ(mol.atomCount(), 4);
  int iron = 0, cobalt = 0;
  for (Index i = 0; i < mol.atomCount(); ++i) {
    if (mol.atomicNumber(i) == 26) {
      ++iron;
      EXPECT_EQ(mol.disorderGroup(i), "1") << i;
    } else {
      ++cobalt;
      EXPECT_EQ(mol.disorderGroup(i), "2") << i;
    }
    EXPECT_EQ(mol.disorderAssembly(i), "A") << i;
  }
  EXPECT_EQ(iron, 2);
  EXPECT_EQ(cobalt, 2);
}

TEST(CrystalToolsTest, buildSupercellMergesDuplicatesWithSameDisorder)
{
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(5.0, 0.0, 0.0), Vector3(0.0, 5.0, 0.0),
                               Vector3(0.0, 0.0, 5.0)));
  mol.addAtom(6).setPosition3d(Vector3(0.0, 0.0, 0.0));
  mol.addAtom(6).setPosition3d(Vector3(5.0, 0.0, 0.0)); // same site
  ASSERT_TRUE(mol.setDisorder(0, "A", "1"));
  ASSERT_TRUE(mol.setDisorder(1, "A", "1"));
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 3, 1, 1));
  EXPECT_EQ(mol.atomCount(), 4);
}

TEST(CrystalToolsTest, buildSupercellWithoutDisorderStoresNone)
{
  Molecule mol = cubicCell();
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  EXPECT_TRUE(mol.disorderGroups().empty());
  EXPECT_TRUE(mol.disorderAssemblies().empty());
}

TEST(CrystalToolsTest, buildSupercellWithoutOccupancyStoresNone)
{
  Molecule mol = cubicCell();
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  EXPECT_TRUE(mol.occupancies().empty());
}

namespace {

// A molecule with no atoms and a cell built from lengths and angles (degrees).
Molecule cellFromParameters(Real a, Real b, Real c, Real alphaDeg, Real betaDeg,
                            Real gammaDeg)
{
  const Real toRad = static_cast<Real>(M_PI / 180.0);
  Molecule mol;
  auto* cell = new UnitCell;
  cell->setCellParameters(a, b, c, alphaDeg * toRad, betaDeg * toRad,
                          gammaDeg * toRad);
  mol.setUnitCell(cell);
  return mol;
}

} // namespace

TEST(CrystalToolsTest, isNiggliReducedTypeIIAllNegative)
{
  // a < b < c, alpha = beta = gamma = 100 deg: xi, eta, zeta all negative
  // (type II). xi = 2bc cos(alpha) < 0 etc. Reduced.
  Molecule mol = cellFromParameters(5.0, 6.0, 7.0, 100.0, 100.0, 100.0);
  EXPECT_TRUE(CrystalTools::isNiggliReduced(mol));
}

TEST(CrystalToolsTest, isNiggliReducedRejectsMixedSigns)
{
  // a=5, b=6, c=7 (A < B < C). alpha = 80: xi = 2*6*7*cos(80) = +14.6;
  // beta = 100: eta = 2*5*7*cos(100) = -12.2; gamma = 90: zeta = 0.
  // Mixed signs are neither type I (all > 0) nor type II (all <= 0), so the
  // cell is not reduced. The old check only looked at zeta and accepted it.
  Molecule mixed = cellFromParameters(5.0, 6.0, 7.0, 80.0, 100.0, 90.0);
  EXPECT_FALSE(CrystalTools::isNiggliReduced(mixed));

  // xi < 0, eta > 0, zeta <= 0: alpha = 100, beta = 80, gamma = 90.
  Molecule mixed2 = cellFromParameters(5.0, 6.0, 7.0, 100.0, 80.0, 90.0);
  EXPECT_FALSE(CrystalTools::isNiggliReduced(mixed2));

  // xi < 0, eta < 0, zeta > 0 is rejected too (gamma = 80).
  Molecule mixed3 = cellFromParameters(5.0, 6.0, 7.0, 100.0, 100.0, 80.0);
  EXPECT_FALSE(CrystalTools::isNiggliReduced(mixed3));
}

TEST(CrystalToolsTest, isNiggliReducedTypeIAndOrthogonal)
{
  // All three angles acute (all positive, type I) and all 90 deg (all zero).
  Molecule acute = cellFromParameters(5.0, 6.0, 7.0, 80.0, 80.0, 80.0);
  EXPECT_TRUE(CrystalTools::isNiggliReduced(acute));
  Molecule ortho = cellFromParameters(5.0, 6.0, 7.0, 90.0, 90.0, 90.0);
  EXPECT_TRUE(CrystalTools::isNiggliReduced(ortho));
}

TEST(CrystalToolsTest, niggliReduceOutputIsReduced)
{
  // A deliberately skewed cell: c has a large component along a and b.
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(5.0, 0.0, 0.0), Vector3(1.0, 6.0, 0.0),
                               Vector3(11.0, 13.0, 7.0)));
  EXPECT_FALSE(CrystalTools::isNiggliReduced(mol));
  const Real volume = mol.unitCell()->volume();
  EXPECT_TRUE(CrystalTools::niggliReduce(mol));
  EXPECT_TRUE(CrystalTools::isNiggliReduced(mol));
  EXPECT_NEAR(mol.unitCell()->volume(), volume, 1e-6);
}

TEST(CrystalToolsTest, setCellMatrixFailureLeavesAtomsAlone)
{
  Molecule mol = cubicCell();
  const Vector3 before = mol.atomPosition3d(1);
  const Matrix3 cellBefore = mol.unitCell()->cellMatrix();

  Matrix3 singular = Matrix3::Zero();
  singular.col(0) = Vector3(1.0, 0.0, 0.0);
  singular.col(1) = Vector3(2.0, 0.0, 0.0); // parallel to column 0
  singular.col(2) = Vector3(0.0, 0.0, 1.0);

  EXPECT_FALSE(
    CrystalTools::setCellMatrix(mol, singular, CrystalTools::TransformAtoms));
  EXPECT_EQ(mol.atomPosition3d(1), before);
  EXPECT_EQ(mol.unitCell()->cellMatrix(), cellBefore);
}

TEST(CrystalToolsTest, setCellMatrixTransformsAtoms)
{
  Molecule mol = cubicCell();
  Matrix3 doubled = mol.unitCell()->cellMatrix() * 2.0;
  EXPECT_TRUE(
    CrystalTools::setCellMatrix(mol, doubled, CrystalTools::TransformAtoms));
  EXPECT_NEAR(mol.atomPosition3d(1).x(), 5.0, 1e-9);
  EXPECT_NEAR(mol.unitCell()->a(), 10.0, 1e-9);
}

TEST(CrystalToolsTest, setVolumeRejectsNonPositive)
{
  Molecule mol = cubicCell();
  const Vector3 before = mol.atomPosition3d(1);
  const Real volume = mol.unitCell()->volume();

  EXPECT_FALSE(CrystalTools::setVolume(mol, 0.0, CrystalTools::TransformAtoms));
  EXPECT_FALSE(
    CrystalTools::setVolume(mol, -10.0, CrystalTools::TransformAtoms));
  EXPECT_FALSE(CrystalTools::setVolume(
    mol, std::numeric_limits<Real>::quiet_NaN(), CrystalTools::TransformAtoms));
  EXPECT_EQ(mol.atomPosition3d(1), before);
  EXPECT_NEAR(mol.unitCell()->volume(), volume, 1e-9);

  EXPECT_TRUE(
    CrystalTools::setVolume(mol, 8.0 * volume, CrystalTools::TransformAtoms));
  EXPECT_NEAR(mol.unitCell()->volume(), 8.0 * volume, 1e-6);
  EXPECT_NEAR(mol.atomPosition3d(1).x(), 5.0, 1e-9);
}

// The copies of an atom in a supercell join the layer of the atom they copy.
TEST(CrystalToolsTest, buildSupercellKeepsTheLayerOfEachAtom)
{
  Molecule mol = cubicCell();
  mol.layer().addAtom(1, 1); // the oxygen on a second layer
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 2, 1));

  ASSERT_EQ(mol.atomCount(), 8u);
  for (Index i = 0; i < mol.atomCount(); ++i) {
    EXPECT_EQ(mol.layer(i), mol.atomicNumber(i) == 8 ? 1u : 0u) << i;
  }
  EXPECT_EQ(mol.layer().layerCount(), 2u);
}

TEST(CrystalToolsTest, buildSupercellWithOneLayerStaysInTheActiveLayer)
{
  Molecule mol = cubicCell();
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  for (Index i = 0; i < mol.atomCount(); ++i)
    EXPECT_EQ(mol.layer(i), 0u);
}

namespace {

// Four atoms along a, of which C and O fall outside [-0.5, 0.5].
Molecule chainCell()
{
  Molecule mol = emptyTenCell();
  mol.addAtom(6).setPosition3d(Vector3(7.0, 1.0, 1.0));
  mol.addAtom(7).setPosition3d(Vector3(1.0, 1.0, 1.0));
  mol.addAtom(8).setPosition3d(Vector3(8.2, 1.0, 1.0));
  mol.addAtom(16).setPosition3d(Vector3(2.4, 1.0, 1.0));
  mol.addBond(Index(0), Index(2), 2); // C-O, both removed
  mol.addBond(Index(1), Index(3), 1); // N-S, both kept
  mol.addBond(Index(0), Index(1), 1); // C removed, N kept
  return mol;
}

// The atoms as (atomic number, x coordinate), in molecule order.
void expectAtoms(const Molecule& mol,
                 const std::vector<std::pair<int, double>>& atoms)
{
  ASSERT_EQ(mol.atomCount(), atoms.size());
  for (Index i = 0; i < mol.atomCount(); ++i) {
    EXPECT_EQ(mol.atomicNumber(i), atoms[i].first) << i;
    EXPECT_NEAR(mol.atomPosition3d(i).x(), atoms[i].second, 1e-6) << i;
  }
}

// One carbon in a cell whose axes are not in order of length, so a Niggli
// reduction moves the unique axis of P 21 from b to a.
Molecule unorderedCell()
{
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(9.0, 0.0, 0.0), Vector3(0.0, 6.0, 0.0),
                               Vector3(0.0, 0.0, 7.0)));
  mol.addAtom(6).setPosition3d(Vector3(0.9, 1.2, 2.1));
  return mol;
}

// The two atoms of P 21, whichever axes describe the lattice.
void expectFilledP21(const Molecule& mol)
{
  ASSERT_EQ(mol.atomCount(), 2u);
  EXPECT_NEAR(mol.unitCell()->a(), 6.0, 1e-6);
  EXPECT_NEAR(mol.unitCell()->b(), 7.0, 1e-6);
  EXPECT_NEAR(mol.unitCell()->c(), 9.0, 1e-6);
  EXPECT_NEAR(
    mol.unitCell()->distance(mol.atomPosition3d(0), Vector3(0.9, 1.2, 2.1)),
    0.0, 1e-6);
  EXPECT_NEAR(
    mol.unitCell()->distance(mol.atomPosition3d(1), Vector3(-0.9, 4.2, -2.1)),
    0.0, 1e-6);
}

} // namespace

TEST(CrystalToolsTest, buildSupercellRemovesOriginalsOutsideRange)
{
  Molecule mol = emptyTenCell();
  mol.addAtom(6).setPosition3d(Vector3(1.0, 1.0, 1.0));
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, Vector3(0.5, 0.0, 0.0),
                                           Vector3(1.5, 1.0, 1.0)));
  expectAtoms(mol, { { 6, 11.0 } });
}

TEST(CrystalToolsTest, buildSupercellRemovesOriginalsOfShiftedSupercell)
{
  Molecule mol = emptyTenCell();
  mol.addAtom(6).setPosition3d(Vector3(1.0, 1.0, 1.0));
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, Vector3(1.0, 0.0, 0.0),
                                           Vector3(3.0, 1.0, 1.0)));
  expectAtoms(mol, { { 6, 1.0 }, { 6, 11.0 } });
  EXPECT_NEAR(mol.unitCell()->a(), 20.0, 1e-6);
}

TEST(CrystalToolsTest, buildSupercellKeepsOrderAndBondsWhenRemoving)
{
  for (int opts :
       { int(CrystalTools::None), int(CrystalTools::PerceivePeriodicBonds) }) {
    SCOPED_TRACE(opts);
    Molecule mol = chainCell();
    ASSERT_TRUE(CrystalTools::buildSupercell(mol, Vector3(-0.5, 0.0, 0.0),
                                             Vector3(0.5, 1.0, 1.0), opts));

    // N and S stay, then the copies of C and O one cell back.
    expectAtoms(mol, { { 7, 1.0 }, { 16, 2.4 }, { 6, -3.0 }, { 8, -1.8 } });

    EXPECT_TRUE(mol.bond(Index(0), Index(1)).isValid());
    ASSERT_TRUE(mol.bond(Index(2), Index(3)).isValid());
    EXPECT_EQ(mol.bond(Index(2), Index(3)).order(), 2);
    // The copy of C reaches N only through the periodic form of their bond.
    EXPECT_EQ(mol.bond(Index(2), Index(0)).isValid(), opts != 0);
    EXPECT_EQ(mol.bondCount(), opts != 0 ? 3u : 2u);
  }
}

// A stretched bond between a removed atom and a kept one is rerouted to the
// copy of the removed atom.
TEST(CrystalToolsTest, buildSupercellReroutesBondsWhenRemoving)
{
  Molecule mol = splitAcrossBoundary(true);
  ASSERT_TRUE(CrystalTools::buildSupercell(
    mol, Vector3(-0.5, 0.0, 0.0), Vector3(0.5, 1.0, 1.0),
    CrystalTools::PerceivePeriodicBonds));
  expectAtoms(mol, { { 8, 0.5 }, { 6, -0.5 } });
  ASSERT_EQ(mol.bondCount(), 1);
  EXPECT_EQ(mol.bondOrders()[0], 2);
  EXPECT_NEAR(longestBond(mol), 1.0, 1e-6);
}

TEST(CrystalToolsTest, buildSupercellKeepsLayersAndDisorderWhenRemoving)
{
  Molecule mol = chainCell();
  mol.layer().addAtom(1, 2); // the oxygen
  mol.layer().addAtom(2, 3); // the sulfur
  ASSERT_TRUE(mol.setDisorder(2, "A", "1"));
  ASSERT_TRUE(mol.setDisorder(3, "B", "2"));
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, Vector3(-0.5, 0.0, 0.0),
                                           Vector3(0.5, 1.0, 1.0)));
  ASSERT_EQ(mol.atomCount(), 4u);

  // N and S stay, then the copies of C and O.
  const size_t layers[] = { 0, 2, 0, 1 };
  const char* assemblies[] = { "", "B", "", "A" };
  const char* groups[] = { "", "2", "", "1" };
  for (Index i = 0; i < mol.atomCount(); ++i) {
    EXPECT_EQ(mol.layer(i), layers[i]) << i;
    EXPECT_EQ(mol.disorderAssembly(i), assemblies[i]) << i;
    EXPECT_EQ(mol.disorderGroup(i), groups[i]) << i;
  }
}

TEST(CrystalToolsTest, buildSupercellRefusesToRemoveEveryAtom)
{
  Molecule mol = emptyTenCell();
  mol.addAtom(6).setPosition3d(Vector3(1.0, 1.0, 1.0));
  mol.addAtom(8).setPosition3d(Vector3(2.0, 1.0, 1.0));
  mol.addBond(Index(0), Index(1), 2);
  for (int opts :
       { int(CrystalTools::None), int(CrystalTools::PerceivePeriodicBonds) }) {
    SCOPED_TRACE(opts);
    EXPECT_FALSE(CrystalTools::buildSupercell(mol, Vector3(0.3, 0.0, 0.0),
                                              Vector3(0.5, 1.0, 1.0), opts));
    expectAtoms(mol, { { 6, 1.0 }, { 8, 2.0 } });
    EXPECT_EQ(mol.bondCount(), 1);
    EXPECT_NEAR(mol.unitCell()->a(), 10.0, 1e-6);
  }
}

TEST(CrystalToolsTest, buildSupercellDropsSpaceGroup)
{
  Molecule mol = cubicCell();
  mol.setHallNumber(2);
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  EXPECT_EQ(mol.hallNumber(), 1);
}

TEST(CrystalToolsTest, buildSupercellDropsStoredSymmetry)
{
  Molecule operations = cubicCell();
  ASSERT_TRUE(SpaceGroups::setStoredOperations(
    operations, { "x,y,z", "-x+0.25,-y,-z" }, "P -1 (shifted)"));
  ASSERT_TRUE(CrystalTools::buildSupercell(operations, 1, 1, 2));
  EXPECT_EQ(operations.hallNumber(), 1);
  EXPECT_FALSE(operations.hasData(SpaceGroups::operationsKey()));
  EXPECT_FALSE(operations.hasData(SpaceGroups::fileNameKey()));

  Molecule number = cubicCell();
  number.setData(SpaceGroups::internationalNumberKey(), 227);
  ASSERT_TRUE(CrystalTools::buildSupercell(number, 1, 2, 1));
  EXPECT_EQ(number.hallNumber(), 1);
  EXPECT_FALSE(number.hasData(SpaceGroups::internationalNumberKey()));

  // Unknown symmetry stays unknown.
  Molecule none = cubicCell();
  ASSERT_TRUE(CrystalTools::buildSupercell(none, 2, 2, 2));
  EXPECT_EQ(none.hallNumber(), 0);
}

// One cell, shifted by a lattice vector or not, and a packing view both keep
// the space group.
TEST(CrystalToolsTest, buildSupercellKeepsSpaceGroup)
{
  const std::pair<Vector3, Vector3> ranges[] = {
    { Vector3(0.0, 0.0, 0.0), Vector3(1.0, 1.0, 1.0) },
    { Vector3(1.0, 0.0, -1.0), Vector3(2.0, 1.0, 0.0) },
    { Vector3(0.0, 0.0, 0.0), Vector3(2.5, 1.0, 1.0) }
  };
  for (const auto& range : ranges) {
    SCOPED_TRACE(range.second.x());
    Molecule mol = cubicCell();
    mol.setHallNumber(2);
    ASSERT_TRUE(CrystalTools::buildSupercell(mol, range.first, range.second));
    EXPECT_EQ(mol.hallNumber(), 2);
  }
}

// The only neighbors of an atom alone in its cell are its own images. For Cu
// (covalent radius 1.12) the cutoff is 2.69 A: the edges (2.5 A) are inside
// it and the face diagonals (3.54 A) are not.
TEST(CrystalToolsTest, perceivePeriodicBondsOneAtomCell)
{
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(2.5, 0.0, 0.0), Vector3(0.0, 2.5, 0.0),
                               Vector3(0.0, 0.0, 2.5)));
  mol.addAtom(29).setPosition3d(Vector3(0.0, 0.0, 0.0));

  for (bool insideCell : { false, true }) {
    SCOPED_TRACE(insideCell);
    const auto bonds =
      CrystalTools::perceivePeriodicBonds(mol, 0.45, insideCell);
    ASSERT_EQ(bonds.size(), 3u);
    // One bond along each axis, not one for each direction.
    Vector3i axes(0, 0, 0);
    for (const auto& bond : bonds) {
      EXPECT_EQ(bond.atom1, 0u);
      EXPECT_EQ(bond.atom2, 0u);
      EXPECT_EQ(bond.offset.cwiseAbs().sum(), 1);
      axes += bond.offset.cwiseAbs();
    }
    EXPECT_EQ(axes, Vector3i(1, 1, 1));
  }

  // The copies are bonded along the edges of the block they form.
  ASSERT_TRUE(CrystalTools::buildSupercell(
    mol, 2, 2, 2, CrystalTools::PerceivePeriodicBonds));
  EXPECT_EQ(mol.atomCount(), 8u);
  EXPECT_EQ(mol.bondCount(), 12u);
  EXPECT_NEAR(longestBond(mol), 2.5, 1e-6);
}

TEST(CrystalToolsTest, buildSupercellCarriesChargeAndIsotope)
{
  Molecule mol = cubicCell();
  ASSERT_TRUE(mol.setFormalCharge(1, -2));
  ASSERT_TRUE(mol.setIsotope(1, 18));
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  ASSERT_EQ(mol.atomCount(), 4u);
  for (Index i = 0; i < mol.atomCount(); ++i) {
    const bool oxygen = mol.atomicNumber(i) == 8;
    EXPECT_EQ(mol.formalCharge(i), oxygen ? -2 : 0) << i;
    EXPECT_EQ(mol.isotope(i), oxygen ? 18 : 0) << i;
  }
}

TEST(CrystalToolsTest, buildSupercellWithoutChargeStoresNone)
{
  Molecule mol = cubicCell();
  ASSERT_TRUE(CrystalTools::buildSupercell(mol, 2, 1, 1));
  EXPECT_TRUE(mol.formalCharges().empty());
  EXPECT_TRUE(mol.isotopes().empty());
}

TEST(CrystalToolsTest, niggliReduceFillsTheCellAndSetsP1)
{
  const unsigned short hall = SpaceGroups::hallNumber("P 1 21 1");
  ASSERT_GT(hall, 1);
  for (int opts :
       { int(CrystalTools::None), int(CrystalTools::TransformAtoms) }) {
    for (bool filled : { false, true }) {
      SCOPED_TRACE(filled);
      Molecule mol = unorderedCell();
      mol.setHallNumber(hall);
      if (filled)
        SpaceGroups::fillUnitCell(mol, hall);
      ASSERT_TRUE(CrystalTools::niggliReduce(mol, opts));
      EXPECT_EQ(mol.hallNumber(), 1);
      expectFilledP21(mol);
    }
  }
}

TEST(CrystalToolsTest, niggliReduceUsesStoredOperations)
{
  Molecule mol = unorderedCell();
  ASSERT_TRUE(
    SpaceGroups::setStoredOperations(mol, { "x,y,z", "-x,y+1/2,-z" }, "P 21"));
  ASSERT_TRUE(CrystalTools::niggliReduce(mol, CrystalTools::TransformAtoms));
  EXPECT_EQ(mol.hallNumber(), 1);
  EXPECT_FALSE(mol.hasData(SpaceGroups::operationsKey()));
  expectFilledP21(mol);
}

// Nothing to replace: a cell that is reduced already keeps its space group and
// its asymmetric unit, and an unknown space group stays unknown.
TEST(CrystalToolsTest, niggliReduceKeepsValidSymmetry)
{
  Molecule reduced = cellFromParameters(5.0, 6.0, 7.0, 90.0, 90.0, 90.0);
  reduced.addAtom(6).setPosition3d(Vector3(0.9, 1.2, 2.1));
  const unsigned short hall = SpaceGroups::hallNumber("P 1 21 1");
  reduced.setHallNumber(hall);
  ASSERT_TRUE(CrystalTools::niggliReduce(reduced));
  EXPECT_EQ(reduced.hallNumber(), hall);
  EXPECT_EQ(reduced.atomCount(), 1u);

  Molecule unknown = unorderedCell();
  ASSERT_TRUE(CrystalTools::niggliReduce(unknown));
  EXPECT_EQ(unknown.hallNumber(), 0);
  EXPECT_EQ(unknown.atomCount(), 1u);
}

namespace {

using PackingMode = CrystalTools::PackingMode;

const std::vector<PackingMode> moleculeModes = {
  PackingMode::MoleculesCentroid, PackingMode::MoleculesAnyAtom,
  PackingMode::MoleculesAllAtoms
};

// A molecule with an a x b x c cell and atoms at Cartesian positions.
Molecule boxCell(
  const Vector3& size,
  const std::vector<std::pair<unsigned char, Vector3>>& atoms = {})
{
  Molecule mol;
  mol.setUnitCell(new UnitCell(Vector3(size.x(), 0.0, 0.0),
                               Vector3(0.0, size.y(), 0.0),
                               Vector3(0.0, 0.0, size.z())));
  for (const auto& atom : atoms)
    mol.addAtom(atom.first).setPosition3d(atom.second);
  return mol;
}

CrystalTools::PackingResult pack(Molecule& mol, PackingMode mode, double low,
                                 double high)
{
  return CrystalTools::packCrystal(mol, Vector3::Constant(low),
                                   Vector3::Constant(high), mode);
}

// The atoms as rounded (element, x, y, z), in a fixed order.
std::vector<std::array<long, 4>> atomSet(const Molecule& mol)
{
  std::vector<std::array<long, 4>> atoms;
  for (Index i = 0; i < mol.atomCount(); ++i) {
    const Vector3 p = mol.atomPosition3d(i) * 1000.0;
    atoms.push_back({ mol.atomicNumber(i), std::lround(p.x()),
                      std::lround(p.y()), std::lround(p.z()) });
  }
  std::sort(atoms.begin(), atoms.end());
  return atoms;
}

// A 12-atom carbon chain over two cells long, each atom wrapped into the cell.
Molecule longChain()
{
  Molecule mol = boxCell(Vector3(6.0, 20.0, 20.0));
  for (int i = 0; i < 12; ++i) {
    mol.addAtom(6).setPosition3d(
      Vector3(std::fmod(0.2 + 1.3 * i, 6.0), 2.0 + 0.55 * i, 10.0));
  }
  return mol;
}

// C-O molecules, one lying across the a face.
Molecule carbonMonoxideCell()
{
  return boxCell(Vector3(8.0, 8.0, 8.0), { { 6, Vector3(7.6, 2.0, 2.0) },
                                           { 8, Vector3(0.7, 2.0, 2.0) },
                                           { 6, Vector3(3.0, 5.0, 5.0) },
                                           { 8, Vector3(4.1, 5.0, 5.0) } });
}

} // namespace

TEST(CrystalToolsTest, periodicComponentsAcrossEachFace)
{
  for (int axis = 0; axis < 3; ++axis) {
    for (int reversed = 0; reversed < 2; ++reversed) {
      Vector3 first(3.0, 3.0, 3.0);
      Vector3 second(3.0, 3.0, 3.0);
      first[axis] = reversed ? 0.4 : 7.5;
      second[axis] = reversed ? 7.5 : 0.4;
      Molecule mol =
        boxCell(Vector3(8.0, 8.0, 8.0), { { 6, first }, { 6, second } });

      const auto components = CrystalTools::periodicComponents(mol);
      ASSERT_EQ(components.size(), 1u) << axis << reversed;
      const auto& component = components[0];
      EXPECT_FALSE(component.isPeriodic);
      ASSERT_EQ(component.atoms.size(), 2u);
      ASSERT_EQ(component.bonds.size(), 1u);
      EXPECT_EQ(component.bondOffsets[0], Vector3i::Zero());
      EXPECT_GE(component.fractionalCentroid.minCoeff(), 0.0);
      EXPECT_LT(component.fractionalCentroid.maxCoeff(), 1.0);
      EXPECT_NEAR(component.fractionalMax[axis] - component.fractionalMin[axis],
                  0.9 / 8.0, 1e-9);

      ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 1).success);
      ASSERT_EQ(mol.atomCount(), 2u);
      ASSERT_EQ(mol.bondCount(), 1u);
      EXPECT_NEAR(longestBond(mol), 0.9, 1e-6);
    }
  }
}

TEST(CrystalToolsTest, packCrystalTrueSupercell)
{
  Molecule mol = carbonMonoxideCell();
  mol.setHallNumber(2);
  ASSERT_TRUE(CrystalTools::packCrystal(mol, Vector3(-1.0, 0.0, 1.0),
                                        Vector3(1.0, 3.0, 2.0),
                                        PackingMode::MoleculesCentroid)
                .success);
  EXPECT_EQ(mol.atomCount(), 4u * 6);
  EXPECT_EQ(mol.bondCount(), 2u * 6);
  EXPECT_LT(longestBond(mol), 1.2);
  EXPECT_NEAR(mol.unitCell()->a(), 16.0, 1e-9);
  EXPECT_NEAR(mol.unitCell()->b(), 24.0, 1e-9);
  EXPECT_NEAR(mol.unitCell()->c(), 8.0, 1e-9);
  EXPECT_EQ(mol.hallNumber(), 1);

  // One cell keeps its symmetry.
  Molecule one = carbonMonoxideCell();
  one.setHallNumber(2);
  ASSERT_TRUE(pack(one, PackingMode::MoleculesCentroid, 0, 1).success);
  EXPECT_EQ(one.hallNumber(), 2);
  EXPECT_EQ(one.atomCount(), 4u);
}

TEST(CrystalToolsTest, packCrystalPackingViewKeepsCell)
{
  for (PackingMode mode : moleculeModes) {
    Molecule mol = carbonMonoxideCell();
    mol.setHallNumber(2);
    ASSERT_TRUE(pack(mol, mode, -0.5, 1.5).success);
    EXPECT_NEAR(mol.unitCell()->a(), 8.0, 1e-9);
    EXPECT_EQ(mol.hallNumber(), 2);
    EXPECT_EQ(mol.bondCount() * 2, mol.atomCount());
    EXPECT_LT(longestBond(mol), 1.2);
  }
}

TEST(CrystalToolsTest, packCrystalModes)
{
  // Centroid at 0.01875 of a: the molecule reaches from -0.05 to 0.09.
  const Molecule cell =
    boxCell(Vector3(8.0, 8.0, 8.0),
            { { 6, Vector3(7.6, 4.0, 4.0) }, { 8, Vector3(0.7, 4.0, 4.0) } });
  Molecule centroid = cell;
  Molecule any = cell;
  Molecule all = cell;
  ASSERT_TRUE(pack(centroid, PackingMode::MoleculesCentroid, 0, 0.99).success);
  ASSERT_TRUE(pack(any, PackingMode::MoleculesAnyAtom, 0, 0.99).success);
  EXPECT_EQ(centroid.atomCount(), 2u);
  EXPECT_EQ(any.atomCount(), 4u);
  const auto result = pack(all, PackingMode::MoleculesAllAtoms, 0, 0.99);
  EXPECT_TRUE(result.nothingFits);
  EXPECT_FALSE(result.success);
  EXPECT_EQ(atomSet(all), atomSet(cell));
}

TEST(CrystalToolsTest, packCrystalLongMolecule)
{
  Molecule mol = longChain();
  auto components = CrystalTools::periodicComponents(mol);
  ASSERT_EQ(components.size(), 1u);
  EXPECT_FALSE(components[0].isPeriodic);
  EXPECT_GT(components[0].fractionalMax.x() - components[0].fractionalMin.x(),
            2.0);

  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 1).success);
  EXPECT_EQ(mol.atomCount(), 12u);
  EXPECT_EQ(mol.bondCount(), 11u);
  EXPECT_LT(longestBond(mol), 1.5);

  // Found although its ends are more than a cell from the range.
  Molecule any = longChain();
  ASSERT_TRUE(CrystalTools::packCrystal(any, Vector3(0.4, 0.0, 0.0),
                                        Vector3(0.6, 1.0, 1.0),
                                        PackingMode::MoleculesAnyAtom)
                .success);
  EXPECT_EQ(any.atomCount() % 12, 0u);
  EXPECT_GE(any.atomCount(), 24u);
  EXPECT_LT(longestBond(any), 1.5);

  Molecule all = longChain();
  EXPECT_TRUE(pack(all, PackingMode::MoleculesAllAtoms, 0, 1).nothingFits);
}

TEST(CrystalToolsTest, packCrystalPeriodicStructures)
{
  // one atom per cell along a
  const Molecule chain =
    boxCell(Vector3(1.5, 8.0, 8.0), { { 6, { 0, 1, 1 } } });

  Molecule graphene;
  graphene.setUnitCell(new UnitCell(
    Vector3(2.46, 0, 0), Vector3(-1.23, 2.13042, 0), Vector3(0, 0, 8.0)));
  graphene.addAtom(6).setPosition3d(
    graphene.unitCell()->toCartesian(Vector3(0.0, 0.0, 0.5)));
  graphene.addAtom(6).setPosition3d(
    graphene.unitCell()->toCartesian(Vector3(1.0 / 3, 2.0 / 3, 0.5)));

  Molecule salt = boxCell(Vector3(5.64, 5.64, 5.64));
  Molecule diamond = boxCell(Vector3(3.567, 3.567, 3.567));
  const std::vector<Vector3> fcc = {
    { 0, 0, 0 }, { 0, .5, .5 }, { .5, 0, .5 }, { .5, .5, 0 }
  };
  for (const Vector3& f : fcc) {
    salt.addAtom(11).setPosition3d(5.64 * f);
    salt.addAtom(17).setPosition3d(
      salt.unitCell()->wrapCartesian(5.64 * (f + Vector3(0.5, 0, 0))));
    diamond.addAtom(6).setPosition3d(3.567 * f);
    diamond.addAtom(6).setPosition3d(3.567 * (f + Vector3::Constant(0.25)));
  }

  for (const Molecule& cell :
       std::vector<Molecule>{ chain, graphene, salt, diamond }) {
    const auto components = CrystalTools::periodicComponents(cell);
    ASSERT_EQ(components.size(), 1u);
    EXPECT_TRUE(components[0].isPeriodic);

    for (const auto& range : std::vector<std::pair<double, double>>{
           { 0.0, 2.0 }, { -0.5, 1.5 } }) {
      Molecule atoms = cell;
      atoms.perceiveBondsSimple(); // buildSupercell() only adds crossing ones
      ASSERT_TRUE(CrystalTools::buildSupercell(
        atoms, Vector3::Constant(range.first), Vector3::Constant(range.second),
        CrystalTools::PerceivePeriodicBonds));
      for (PackingMode mode : moleculeModes) {
        Molecule mol = cell;
        const auto result = pack(mol, mode, range.first, range.second);
        ASSERT_TRUE(result.success);
        EXPECT_TRUE(result.hadPeriodicComponent);
        if (range.first == 0.0 && mode != PackingMode::MoleculesCentroid)
          continue; // a closed range, not the half-open supercell
        EXPECT_EQ(atomSet(mol), atomSet(atoms));
        EXPECT_EQ(mol.bondCount(), atoms.bondCount());
        EXPECT_LT(longestBond(mol), 3.0);
      }
    }
  }
}

TEST(CrystalToolsTest, packCrystalFrameworkWithGuest)
{
  // a chain along a, and a C=O across the b face
  Molecule mol =
    boxCell(Vector3(3.0, 10.0, 10.0), { { 6, { 0.0, 5.0, 5.0 } },
                                        { 6, { 1.5, 5.0, 5.0 } },
                                        { 6, { 1.0, 9.6, 1.0 } },
                                        { 8, { 1.0, 0.7, 1.0 } } });
  mol.addBond(Index(2), Index(3), 2);
  const auto components = CrystalTools::periodicComponents(mol);
  ASSERT_EQ(components.size(), 2u);
  EXPECT_TRUE(components[0].isPeriodic);
  EXPECT_FALSE(components[1].isPeriodic);

  const auto result = pack(mol, PackingMode::MoleculesCentroid, 0, 2);
  ASSERT_TRUE(result.success);
  EXPECT_TRUE(result.hadPeriodicComponent);
  EXPECT_EQ(mol.atomCount(), 4u * 8);
  EXPECT_NEAR(mol.unitCell()->a(), 6.0, 1e-9);
  Index doubleBonds = 0;
  for (Index i = 0; i < mol.bondCount(); ++i)
    doubleBonds += mol.bondOrder(i) == 2 ? 1 : 0;
  EXPECT_EQ(doubleBonds, 8u);
  // a chain of 4 atoms in each of the 4 rows, and the guests
  EXPECT_EQ(mol.bondCount(), 3u * 4 + 8);
  EXPECT_LT(longestBond(mol), 1.6);
}

TEST(CrystalToolsTest, packCrystalFileBondOrderAndCopiedData)
{
  // A double bond stored stretched across the cell.
  Molecule mol = boxCell(Vector3(8.0, 8.0, 8.0),
                         { { 7, { 7.6, 2, 2 } }, { 8, { 0.7, 2, 2 } } });
  mol.addBond(Index(0), Index(1), 2);
  mol.setFormalCharge(0, 1);
  mol.setIsotope(1, 18);
  mol.setOccupancy(1, 0.5);
  mol.setData("name", "test");
  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 2).success);
  ASSERT_EQ(mol.atomCount(), 16u);
  ASSERT_EQ(mol.bondCount(), 8u);
  for (Index i = 0; i < mol.bondCount(); ++i)
    EXPECT_EQ(mol.bondOrder(i), 2);
  EXPECT_LT(longestBond(mol), 1.2);
  for (Index i = 0; i < mol.atomCount(); ++i) {
    const bool nitrogen = mol.atomicNumber(i) == 7;
    EXPECT_EQ(mol.formalCharge(i), nitrogen ? 1 : 0);
    EXPECT_EQ(mol.isotope(i), nitrogen ? 0 : 18);
    EXPECT_DOUBLE_EQ(mol.occupancy(i), nitrogen ? 1.0 : 0.5);
  }
  EXPECT_EQ(mol.data("name").toString(), "test");
}

TEST(CrystalToolsTest, packCrystalMergesCopies)
{
  // boundary copies, one just under a face, and one far outside the cell
  Molecule mol = boxCell(Vector3(10.0, 10.0, 10.0), { { 6, { 0.0, 5, 5 } },
                                                      { 6, { 10.0, 5, 5 } },
                                                      { 6, { 9.999999, 5, 5 } },
                                                      { 6, { -570.0, 15, 5 } },
                                                      { 8, { 0.0, 5, 5 } } });
  const auto components = CrystalTools::periodicComponents(mol);
  Index sites = 0;
  for (Index i = 0; i < components.size(); ++i)
    sites += components[i].atoms.size();
  EXPECT_EQ(sites, 2u);

  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 1).success);
  EXPECT_EQ(mol.atomCount(), 2u);
}

TEST(CrystalToolsTest, packCrystalFarOutsideTheCell)
{
  Molecule mol = boxCell(Vector3(8.0, 8.0, 8.0),
                         { { 6, { 8007.6, 2, 2 } }, { 8, { -799.3, 2, 2 } } });
  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 1).success);
  ASSERT_EQ(mol.atomCount(), 2u);
  EXPECT_NEAR(longestBond(mol), 1.1, 1e-6);
  for (Index i = 0; i < mol.atomCount(); ++i)
    EXPECT_LT(mol.atomPosition3d(i).cwiseAbs().maxCoeff(), 12.0);
}

// Filling adds the inversion image without bonds, yet both must stay whole.
TEST(CrystalToolsTest, packCrystalFilledCell)
{
  Molecule mol = boxCell(Vector3(8.0, 8.0, 8.0), { { 6, { 1.0, 2.0, 2.0 } },
                                                   { 8, { 2.1, 2.0, 2.0 } } });
  mol.addBond(Index(0), Index(1), 3);
  SpaceGroups::fillUnitCell(mol, 2, 0.25, true, false); // P -1
  ASSERT_EQ(mol.atomCount(), 4u);
  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 1).success);
  EXPECT_EQ(mol.atomCount(), 4u);
  EXPECT_EQ(mol.bondCount(), 2u);
  EXPECT_LT(longestBond(mol), 1.2);
}

TEST(CrystalToolsTest, packCrystalDisorderAndHiddenAtoms)
{
  // C with two alternative O sites; the minor one pulls the plain centroid
  // across the face.
  Molecule mol = boxCell(
    Vector3(8.0, 8.0, 8.0),
    { { 6, { 0.1, 2, 2 } }, { 8, { 1.1, 2, 2 } }, { 8, { 6.6, 2, 2 } } });
  mol.setDisorder(1, "A", "1");
  mol.setDisorder(2, "A", "2");
  mol.addBond(Index(0), Index(2), 1);
  mol.layer().addAtom(1, 2);
  mol.layerInfo()->visible.resize(2, true);
  mol.layerInfo()->locked.resize(2, false);

  const auto all = CrystalTools::periodicComponents(mol);
  ASSERT_EQ(all.size(), 1u);
  ASSERT_EQ(all[0].bonds.size(), 2u); // never O to O
  EXPECT_GT(all[0].fractionalCentroid.x(), 0.9);

  mol.layerInfo()->visible[1] = false;
  const auto visible = CrystalTools::periodicComponents(mol);
  EXPECT_NEAR(visible[0].fractionalCentroid.x(), 0.6 / 8.0, 1e-9);

  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 2).success);
  ASSERT_EQ(mol.atomCount(), 24u);
  EXPECT_EQ(mol.bondCount(), 16u);
  EXPECT_EQ(mol.layer().maxLayer(), 1u);
  for (Index i = 0; i < mol.atomCount(); ++i) {
    const bool minor = mol.disorderGroup(i) == "2";
    EXPECT_EQ(mol.layer(i), minor ? 1u : 0u);
  }
  EXPECT_FALSE(mol.layerInfo()->visible[1]);
}

// "Any atom" and "every atom" judge a molecule by what can be seen of it.
TEST(CrystalToolsTest, packCrystalModesIgnoreHiddenAtoms)
{
  // Carbon at x = 0.75 and oxygen at 0.89 of the cell, on separate layers.
  auto molecule = [](bool showCarbon, bool showOxygen) {
    Molecule mol = boxCell(Vector3(8.0, 8.0, 8.0),
                           { { 6, { 6.0, 2, 2 } }, { 8, { 7.1, 2, 2 } } });
    mol.layer().addAtom(1, 1);
    mol.layerInfo()->visible.resize(2, true);
    mol.layerInfo()->locked.resize(2, false);
    mol.layerInfo()->visible[0] = showCarbon;
    mol.layerInfo()->visible[1] = showOxygen;
    return mol;
  };
  auto packAlongA = [](Molecule& mol, PackingMode mode, double low,
                       double high) {
    return CrystalTools::packCrystal(mol, Vector3(low, 0.0, 0.0),
                                     Vector3(high, 1.0, 1.0), mode);
  };

  // Only the oxygen reaches into this range.
  Molecule any = molecule(true, true);
  EXPECT_TRUE(
    packAlongA(any, PackingMode::MoleculesAnyAtom, 0.85, 0.95).success);
  any = molecule(true, false);
  EXPECT_TRUE(
    packAlongA(any, PackingMode::MoleculesAnyAtom, 0.85, 0.95).nothingFits);

  // The oxygen sticks out of this one.
  Molecule all = molecule(true, true);
  EXPECT_TRUE(
    packAlongA(all, PackingMode::MoleculesAllAtoms, 0.0, 0.8).nothingFits);
  all = molecule(true, false);
  ASSERT_TRUE(
    packAlongA(all, PackingMode::MoleculesAllAtoms, 0.0, 0.8).success);
  EXPECT_EQ(all.atomCount(), 2u); // the hidden atom comes along

  // With nothing visible, every atom counts.
  Molecule none = molecule(false, false);
  EXPECT_TRUE(
    packAlongA(none, PackingMode::MoleculesAllAtoms, 0.0, 0.8).nothingFits);
  EXPECT_TRUE(
    packAlongA(none, PackingMode::MoleculesAnyAtom, 0.85, 0.95).success);
}

TEST(CrystalToolsTest, packCrystalResidues)
{
  Molecule mol = carbonMonoxideCell();
  std::string name = "CO";
  Index id = 7;
  char chain = 'B';
  Residue& residue = mol.addResidue(name, id, chain);
  residue.addResidueAtom("C", mol.atom(0));
  residue.addResidueAtom("O", mol.atom(1));
  Array<Vector3> frame = mol.atomPositions3d();
  mol.setCoordinate3d(frame, 0);
  mol.setCoordinate3d(frame, 1);

  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 2).success);
  ASSERT_EQ(mol.residueCount(), 1u);
  EXPECT_EQ(mol.residue(0).residueName(), "CO");
  EXPECT_EQ(mol.residue(0).residueId(), 7u);
  const auto atoms = mol.residue(0).atomIndexMap();
  ASSERT_EQ(atoms.size(), 2u);
  EXPECT_EQ(mol.atomicNumber(atoms.at("C")), 6);
  EXPECT_EQ(mol.atomicNumber(atoms.at("O")), 8);
  EXPECT_TRUE(mol.bond(atoms.at("C"), atoms.at("O")).isValid());
  EXPECT_EQ(mol.coordinate3dCount(), 0u);
}

TEST(CrystalToolsTest, packCrystalRefusals)
{
  Molecule empty = boxCell(Vector3(5.0, 5.0, 5.0));
  for (PackingMode mode :
       { PackingMode::Atoms, PackingMode::MoleculesCentroid }) {
    EXPECT_TRUE(pack(empty, mode, 0, 2).nothingFits);
    EXPECT_NEAR(empty.unitCell()->a(), 5.0, 1e-9);

    Molecule noCell;
    noCell.addAtom(6).setPosition3d(Vector3::Zero());
    EXPECT_FALSE(pack(noCell, mode, 0, 1).success);
  }
  EXPECT_TRUE(CrystalTools::periodicComponents(empty).empty());

  const double nan = std::numeric_limits<double>::quiet_NaN();
  const double infinity = std::numeric_limits<double>::infinity();
  std::vector<PackingMode> modes = moleculeModes;
  modes.push_back(PackingMode::Atoms);
  for (PackingMode mode : modes) {
    Molecule mol = carbonMonoxideCell();
    const auto before = atomSet(mol);
    for (const auto& range :
         std::vector<std::pair<double, double>>{ { 0.0, nan },
                                                 { nan, 1.0 },
                                                 { -infinity, 1.0 },
                                                 { 0.0, 1e300 },
                                                 { -1e300, 1.0 },
                                                 { 1.0, 1.0 },
                                                 { 1.0, 0.0 } }) {
      const auto result = pack(mol, mode, range.first, range.second);
      EXPECT_FALSE(result.success) << range.first << " " << range.second;
      EXPECT_FALSE(result.nothingFits);
    }
    // over the atom cap
    for (double high : { 200.0, 200.5, 999999.0 }) {
      const auto result = pack(mol, mode, 0, high);
      EXPECT_FALSE(result.success);
      EXPECT_TRUE(result.tooManyAtoms) << high;
    }
    EXPECT_EQ(atomSet(mol), before);
    EXPECT_EQ(mol.bondCount(), 0u);

    Molecule bad = carbonMonoxideCell();
    bad.setAtomPosition3d(0, Vector3(nan, 0, 0));
    EXPECT_FALSE(pack(bad, mode, 0, 1).success);
    bad.setAtomPosition3d(0, Vector3(1e300, 0, 0));
    EXPECT_FALSE(pack(bad, mode, 0, 1).success);
    EXPECT_TRUE(CrystalTools::periodicComponents(bad).empty());
  }
}

namespace {

using FillStatus = CrystalTools::FillStatus;

// A C=O molecule in a P 21/c cell (hall number 81), four copies when filled.
Molecule asymmetricUnit()
{
  Molecule mol =
    boxCell(Vector3(9.0, 10.0, 11.0),
            { { 6, { 1.0, 1.5, 2.0 } }, { 8, { 2.1, 1.5, 2.0 } } });
  mol.setHallNumber(81);
  mol.addBond(Index(0), Index(1), 2);
  return mol;
}

// The bonds as (first atom, second atom, order), in a fixed order.
std::vector<std::array<long, 7>> bondSet(const Molecule& mol)
{
  std::vector<std::array<long, 7>> bonds;
  for (Index i = 0; i < mol.bondCount(); ++i) {
    const auto pair = mol.bondPair(i);
    Vector3 a = mol.atomPosition3d(pair.first) * 1000.0;
    Vector3 b = mol.atomPosition3d(pair.second) * 1000.0;
    std::array<long, 3> first = { std::lround(a.x()), std::lround(a.y()),
                                  std::lround(a.z()) };
    std::array<long, 3> second = { std::lround(b.x()), std::lround(b.y()),
                                   std::lround(b.z()) };
    if (second < first)
      std::swap(first, second);
    bonds.push_back({ first[0], first[1], first[2], second[0], second[1],
                      second[2], mol.bondOrder(i) });
  }
  std::sort(bonds.begin(), bonds.end());
  return bonds;
}

} // namespace

TEST(CrystalToolsTest, symmetryFillStatus)
{
  Molecule mol = asymmetricUnit();
  EXPECT_EQ(CrystalTools::symmetryFillStatus(mol), FillStatus::Available);
  mol.setHallNumber(1);
  EXPECT_EQ(CrystalTools::symmetryFillStatus(mol), FillStatus::NothingToFill);
  mol.setHallNumber(0);
  EXPECT_EQ(CrystalTools::symmetryFillStatus(mol),
            FillStatus::UnknownSpaceGroup);
  ASSERT_TRUE(SpaceGroups::setStoredOperations(mol, { "x,y,z", "-x+1/4,-y,-z" },
                                               "shifted"));
  EXPECT_EQ(CrystalTools::symmetryFillStatus(mol), FillStatus::Available);
  ASSERT_TRUE(CrystalTools::fillFromSymmetry(mol).success);
  EXPECT_EQ(mol.atomCount(), 4u);

  // A centered space group on a cell with two oblique angles.
  Molecule primitive = asymmetricUnit();
  primitive.unitCell()->setCellParameters(5.0, 5.0, 5.0, 1.0, 1.0, 1.0);
  primitive.setHallNumber(SpaceGroups::hallNumber("C 1 2/c 1"));
  EXPECT_EQ(CrystalTools::symmetryFillStatus(primitive),
            FillStatus::PrimitiveCell);
  EXPECT_FALSE(CrystalTools::fillFromSymmetry(primitive).success);
  EXPECT_EQ(primitive.atomCount(), 2u);

  EXPECT_EQ(CrystalTools::symmetryFillStatus(Molecule()),
            FillStatus::UnknownSpaceGroup);
}

TEST(CrystalToolsTest, fillFromSymmetry)
{
  Molecule mol = asymmetricUnit();
  ASSERT_TRUE(CrystalTools::fillFromSymmetry(mol).success);
  ASSERT_EQ(mol.atomCount(), 8u);
  ASSERT_EQ(mol.bondCount(), 4u);
  EXPECT_EQ(mol.bondOrder(0), 2);
  EXPECT_NEAR(mol.atomPosition3d(0).x(), 1.0, 1e-9);

  EXPECT_EQ(CrystalTools::uniqueSiteCount(mol), 8u);

  // Nothing is added to a cell that is full, or to a packed view of it.
  Molecule full(mol);
  ASSERT_TRUE(CrystalTools::fillFromSymmetry(full).success);
  EXPECT_EQ(full.atomCount(), 8u);
  ASSERT_TRUE(pack(full, PackingMode::MoleculesCentroid, -0.5, 1.5).success);
  const Index packed = full.atomCount();
  EXPECT_EQ(CrystalTools::uniqueSiteCount(full), 8u);
  ASSERT_TRUE(CrystalTools::fillFromSymmetry(full).success);
  EXPECT_EQ(full.atomCount(), packed);

  // Positions missing, as a damaged file can give.
  Molecule damaged = asymmetricUnit();
  damaged.addAtom(1);
  EXPECT_FALSE(CrystalTools::fillFromSymmetry(damaged).success);
  EXPECT_EQ(CrystalTools::suggestedPackingMode(damaged, true),
            PackingMode::Atoms);
}

TEST(CrystalToolsTest, repackingEqualsPackingTheOriginal)
{
  Molecule original = asymmetricUnit();
  ASSERT_TRUE(CrystalTools::fillFromSymmetry(original).success);
  Molecule view(original);
  ASSERT_TRUE(pack(view, PackingMode::MoleculesCentroid, -0.5, 1.5).success);

  std::vector<PackingMode> modes = moleculeModes;
  modes.push_back(PackingMode::Atoms);
  for (PackingMode mode : modes) {
    for (const auto& range : std::vector<std::pair<double, double>>{
           { 0.0, 2.0 }, { -0.25, 1.25 } }) {
      SCOPED_TRACE(static_cast<int>(mode));
      SCOPED_TRACE(range.first);
      auto build = [&](Molecule mol) {
        EXPECT_TRUE(CrystalTools::fillFromSymmetry(mol).success);
        EXPECT_TRUE(
          CrystalTools::packCrystal(mol, Vector3::Constant(range.first),
                                    Vector3::Constant(range.second), mode,
                                    CrystalTools::PerceivePeriodicBonds)
            .success);
        return mol;
      };
      const Molecule expected = build(original);
      const Molecule repacked = build(view);
      EXPECT_EQ(atomSet(repacked), atomSet(expected));
      EXPECT_EQ(bondSet(repacked), bondSet(expected));
      EXPECT_EQ(repacked.unitCell()->cellMatrix(),
                expected.unitCell()->cellMatrix());
    }
  }

  // Without periodic bonds a repacked view has none across the faces.
  ASSERT_TRUE(pack(view, PackingMode::Atoms, 0, 1).success);
  EXPECT_EQ(view.atomCount(), 8u);
  EXPECT_LT(longestBond(view), 1.2);
}

TEST(CrystalToolsTest, makesSupercell)
{
  const Vector3 low = Vector3::Zero();
  const Vector3 whole(2.0, 1.0, 3.000001);
  EXPECT_TRUE(CrystalTools::makesSupercell(low, whole, PackingMode::Atoms));
  EXPECT_TRUE(
    CrystalTools::makesSupercell(low, whole, PackingMode::MoleculesCentroid));
  EXPECT_FALSE(
    CrystalTools::makesSupercell(low, whole, PackingMode::MoleculesAnyAtom));
  EXPECT_FALSE(
    CrystalTools::makesSupercell(low, whole, PackingMode::MoleculesAllAtoms));
  EXPECT_FALSE(CrystalTools::makesSupercell(low, Vector3(2.0, 1.5, 3.0),
                                            PackingMode::Atoms));
  EXPECT_FALSE(CrystalTools::makesSupercell(Vector3(-0.5, 0.0, 0.0), whole,
                                            PackingMode::Atoms));
  EXPECT_FALSE(CrystalTools::makesSupercell(
    low, Vector3::Constant(std::numeric_limits<double>::quiet_NaN()),
    PackingMode::Atoms));
}

TEST(CrystalToolsTest, suggestedPackingMode)
{
  const Molecule mol = asymmetricUnit();
  EXPECT_EQ(CrystalTools::suggestedPackingMode(mol, true),
            PackingMode::MoleculesCentroid);
  EXPECT_EQ(CrystalTools::suggestedPackingMode(mol, true, 7),
            PackingMode::Atoms);
  EXPECT_EQ(CrystalTools::suggestedPackingMode(mol, false, 7),
            PackingMode::MoleculesCentroid);
  // single atoms, and a chain
  EXPECT_EQ(CrystalTools::suggestedPackingMode(
              boxCell(Vector3(8.0, 8.0, 8.0), { { 18, { 1, 1, 1 } } }), false),
            PackingMode::Atoms);
  EXPECT_EQ(CrystalTools::suggestedPackingMode(
              boxCell(Vector3(1.4, 8.0, 8.0), { { 6, { 0, 0, 0 } } }), false),
            PackingMode::Atoms);
}

// Perceiving bonds among every copy in a large view would take the square of
// its size in memory, so this would not finish.
TEST(CrystalToolsTest, repackLargeView)
{
  Molecule mol = asymmetricUnit();
  ASSERT_TRUE(CrystalTools::fillFromSymmetry(mol).success);
  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, -0.25, 15.25).success);
  ASSERT_GT(mol.atomCount(), 25000u);

  ASSERT_TRUE(CrystalTools::fillFromSymmetry(mol).success);
  ASSERT_TRUE(pack(mol, PackingMode::MoleculesCentroid, 0, 1).success);
  EXPECT_EQ(mol.atomCount(), 8u);
  EXPECT_EQ(mol.bondCount(), 4u);
}
