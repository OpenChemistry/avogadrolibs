/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/hiddenatoms.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/moleculeinfo.h>
#include <avogadro/core/unitcell.h>

using namespace Avogadro;
using Core::Molecule;

namespace {

// Atoms 0..4 (C, N, O, S, F), chain bonded 0-1-2-3-4. Atom i is at (i,0,0).
Molecule makeChain()
{
  Molecule mol;
  const unsigned char numbers[] = { 6, 7, 8, 16, 9 };
  for (int i = 0; i < 5; ++i)
    mol.addAtom(numbers[i]).setPosition3d(Vector3(i, 0, 0));
  for (Index i = 0; i + 1 < 5; ++i)
    mol.addBond(i, i + 1, 1);
  return mol;
}

// Put the given atoms on layer 1 and set the visibility list to @p visible.
void setLayers(Molecule& mol, const std::vector<Index>& onLayerOne,
               const std::vector<bool>& visible)
{
  for (Index atom : onLayerOne)
    mol.setLayer(atom, 1);
  mol.layerInfo()->visible = visible;
}

} // namespace

TEST(HiddenAtomsTest, NoHiddenLayers)
{
  Molecule mol = makeChain();
  EXPECT_FALSE(Core::hasHiddenAtoms(mol));
  for (Index i = 0; i < mol.atomCount(); ++i)
    EXPECT_FALSE(Core::isAtomHidden(mol, i));

  std::vector<Index> map;
  Molecule copy = Core::moleculeWithoutHiddenAtoms(mol, &map);
  EXPECT_EQ(copy.atomCount(), 5u);
  EXPECT_EQ(copy.bondCount(), 4u);
  ASSERT_EQ(map.size(), 5u);
  for (Index i = 0; i < 5; ++i)
    EXPECT_EQ(map[i], i);
}

TEST(HiddenAtomsTest, HiddenLayer)
{
  Molecule mol = makeChain();
  setLayers(mol, { 1, 3 }, { true, false });
  EXPECT_TRUE(Core::hasHiddenAtoms(mol));
  EXPECT_FALSE(Core::isAtomHidden(mol, 0));
  EXPECT_TRUE(Core::isAtomHidden(mol, 1));
  EXPECT_FALSE(Core::isAtomHidden(mol, 2));
  EXPECT_TRUE(Core::isAtomHidden(mol, 3));
  EXPECT_FALSE(Core::isAtomHidden(mol, 4));
  EXPECT_FALSE(Core::isAtomHidden(mol, 99)); // out of range atom

  auto mask = Core::hiddenAtomMask(mol);
  ASSERT_EQ(mask.size(), 5u);
  EXPECT_TRUE(mask[1]);
  EXPECT_TRUE(mask[3]);
  EXPECT_FALSE(mask[0]);
}

TEST(HiddenAtomsTest, LayerPastEndOfVisibleIsNotHidden)
{
  Molecule mol = makeChain();
  // Layer 1 exists for atoms 1 and 3 but the visibility list only has layer 0.
  setLayers(mol, { 1, 3 }, { true });
  EXPECT_FALSE(Core::hasHiddenAtoms(mol));
  EXPECT_FALSE(Core::isAtomHidden(mol, 1));
  EXPECT_EQ(Core::moleculeWithoutHiddenAtoms(mol).atomCount(), 5u);
}

TEST(HiddenAtomsTest, AtomInNoLayerIsNotHidden)
{
  Molecule mol = makeChain();
  mol.layerInfo()->visible = { false };
  mol.layer().removeAtom(4); // atom 4 now past the layer list
  EXPECT_TRUE(Core::isAtomHidden(mol, 0));
  EXPECT_FALSE(Core::isAtomHidden(mol, 4));

  std::vector<Index> map;
  Molecule copy = Core::moleculeWithoutHiddenAtoms(mol, &map);
  ASSERT_EQ(copy.atomCount(), 1u);
  ASSERT_EQ(map.size(), 1u);
  EXPECT_EQ(map[0], 4u);
  EXPECT_EQ(copy.atomicNumber(0), 9);
  EXPECT_FALSE(Core::hasHiddenAtoms(copy));
  EXPECT_FALSE(Core::isAtomHidden(copy, 0));
}

TEST(HiddenAtomsTest, CopyWithoutHiddenKeepsOrderBondsAndData)
{
  Molecule mol = makeChain();
  mol.setUnitCell(new Core::UnitCell(Vector3(10, 0, 0), Vector3(0, 10, 0),
                                     Vector3(0, 0, 10)));
  setLayers(mol, { 1, 3 }, { true, false });

  std::vector<Index> map;
  Molecule copy = Core::moleculeWithoutHiddenAtoms(mol, &map);
  ASSERT_EQ(copy.atomCount(), 3u);
  ASSERT_EQ(map.size(), 3u);
  EXPECT_EQ(map[0], 0u);
  EXPECT_EQ(map[1], 2u);
  EXPECT_EQ(map[2], 4u);

  EXPECT_EQ(copy.atomicNumber(0), 6);
  EXPECT_EQ(copy.atomicNumber(1), 8);
  EXPECT_EQ(copy.atomicNumber(2), 9);
  for (Index i = 0; i < 3; ++i)
    EXPECT_DOUBLE_EQ(copy.atomPosition3d(i).x(), static_cast<double>(map[i]));

  // Every bond of the chain touched a hidden atom.
  EXPECT_EQ(copy.bondCount(), 0u);
  EXPECT_NE(copy.unitCell(), nullptr);

  EXPECT_FALSE(Core::hasHiddenAtoms(copy));

  // The original is untouched.
  EXPECT_EQ(mol.atomCount(), 5u);
  EXPECT_EQ(mol.bondCount(), 4u);
}

TEST(HiddenAtomsTest, BondsAmongVisibleAtomsSurvive)
{
  Molecule mol = makeChain();
  setLayers(mol, { 4 }, { true, false });
  std::vector<Index> map;
  Molecule copy = Core::moleculeWithoutHiddenAtoms(mol, &map);
  ASSERT_EQ(copy.atomCount(), 4u);
  EXPECT_EQ(copy.bondCount(), 3u);
  EXPECT_TRUE(copy.bond(0, 1).isValid());
  EXPECT_TRUE(copy.bond(2, 3).isValid());

  // Hide the first atom instead: the order of the rest is preserved.
  Molecule second = makeChain();
  setLayers(second, { 0 }, { true, false });
  Molecule copy2 = Core::moleculeWithoutHiddenAtoms(second, &map);
  ASSERT_EQ(map.size(), 4u);
  for (Index i = 0; i < 4; ++i) {
    EXPECT_EQ(map[i], i + 1);
    EXPECT_DOUBLE_EQ(copy2.atomPosition3d(i).x(), static_cast<double>(i + 1));
  }
  EXPECT_EQ(copy2.bondCount(), 3u);
}

TEST(HiddenAtomsTest, ActiveMaskZeroesHiddenAndFrozen)
{
  Molecule mol = makeChain();
  mol.setFrozenAtom(0, true);
  setLayers(mol, { 2 }, { true, false });
  Eigen::VectorXd mask = Core::activeCoordinateMask(mol);
  ASSERT_EQ(mask.size(), 15);
  EXPECT_EQ(mask.segment<3>(0).sum(), 0.0);  // frozen
  EXPECT_EQ(mask.segment<3>(3).sum(), 3.0);  // free
  EXPECT_EQ(mask.segment<3>(6).sum(), 0.0);  // hidden
  EXPECT_EQ(mask.segment<3>(12).sum(), 3.0); // free
}

TEST(HiddenAtomsTest, ScatterPositions)
{
  Core::Array<Vector3> full;
  for (int i = 0; i < 5; ++i)
    full.push_back(Vector3(i, 0, 0));
  Core::Array<Vector3> visible;
  visible.push_back(Vector3(10, 0, 0));
  visible.push_back(Vector3(30, 0, 0));
  visible.push_back(Vector3(40, 0, 0));
  const std::vector<Index> map = { 0, 2, 4 };

  Core::Array<Vector3> result = Core::scatterPositions(visible, full, map);
  ASSERT_EQ(result.size(), 5u);
  EXPECT_EQ(result[0].x(), 10.0);
  EXPECT_EQ(result[1].x(), 1.0); // untouched
  EXPECT_EQ(result[2].x(), 30.0);
  EXPECT_EQ(result[3].x(), 3.0); // untouched
  EXPECT_EQ(result[4].x(), 40.0);
  EXPECT_EQ(full[0].x(), 0.0); // the input is not changed

  // Map entries past the full array, and a map longer than the visible
  // positions, are skipped.
  const std::vector<Index> badMap = { 1, 99, 3, 4 };
  result = Core::scatterPositions(visible, full, badMap);
  ASSERT_EQ(result.size(), 5u);
  EXPECT_EQ(result[1].x(), 10.0);
  EXPECT_EQ(result[3].x(), 40.0);
  EXPECT_EQ(result[4].x(), 4.0);
  EXPECT_EQ(result[0].x(), 0.0);

  // Nothing to scatter.
  result = Core::scatterPositions(Core::Array<Vector3>(), full, map);
  EXPECT_EQ(result.size(), 5u);
  EXPECT_EQ(result[0].x(), 0.0);
  EXPECT_EQ(Core::scatterPositions(visible, full, {}).size(), 5u);
}

TEST(HiddenAtomsTest, ScatterAndGatherCoordinates)
{
  Eigen::VectorXd full(15);
  for (int i = 0; i < 15; ++i)
    full[i] = i;
  const std::vector<Index> map = { 1, 3 };

  Eigen::VectorXd reduced = Core::gatherCoordinates(full, map);
  ASSERT_EQ(reduced.size(), 6);
  EXPECT_EQ(reduced[0], 3.0);
  EXPECT_EQ(reduced[2], 5.0);
  EXPECT_EQ(reduced[3], 9.0);
  EXPECT_EQ(reduced[5], 11.0);

  // Scatter into zeros, as for a gradient: hidden atoms stay zero.
  Eigen::VectorXd scattered =
    Core::scatterCoordinates(reduced, Eigen::VectorXd::Zero(15), map);
  ASSERT_EQ(scattered.size(), 15);
  EXPECT_EQ(scattered.segment<3>(3), full.segment<3>(3));
  EXPECT_EQ(scattered.segment<3>(9), full.segment<3>(9));
  EXPECT_EQ(scattered.segment<3>(0).norm(), 0.0);
  EXPECT_EQ(scattered.segment<3>(6).norm(), 0.0);
  EXPECT_EQ(scattered.segment<3>(12).norm(), 0.0);

  // Scatter into the full vector, as for positions: hidden atoms keep theirs.
  Eigen::VectorXd moved = Eigen::VectorXd::Constant(6, -1.0);
  Eigen::VectorXd result = Core::scatterCoordinates(moved, full, map);
  EXPECT_EQ(result.segment<3>(3), Eigen::Vector3d::Constant(-1.0));
  EXPECT_EQ(result.segment<3>(6), full.segment<3>(6));
}

TEST(HiddenAtomsTest, ScatterAndGatherCoordinatesAreBoundsChecked)
{
  Eigen::VectorXd full(9); // three atoms
  for (int i = 0; i < 9; ++i)
    full[i] = i + 1;

  // Map entry past the end: the atom gets zeros on gather, and is skipped on
  // scatter.
  const std::vector<Index> map = { 2, 7, 0 };
  Eigen::VectorXd reduced = Core::gatherCoordinates(full, map);
  ASSERT_EQ(reduced.size(), 9);
  EXPECT_EQ(reduced.segment<3>(0), full.segment<3>(6));
  EXPECT_EQ(reduced.segment<3>(3).norm(), 0.0);
  EXPECT_EQ(reduced.segment<3>(6), full.segment<3>(0));

  Eigen::VectorXd result = Core::scatterCoordinates(
    Eigen::VectorXd::Constant(9, -1.0), Eigen::VectorXd::Zero(9), map);
  ASSERT_EQ(result.size(), 9);
  EXPECT_EQ(result.segment<3>(0), Eigen::Vector3d::Constant(-1.0));
  EXPECT_EQ(result.segment<3>(3).norm(), 0.0);
  EXPECT_EQ(result.segment<3>(6), Eigen::Vector3d::Constant(-1.0));

  // A reduced vector shorter than the map: the extra entries are skipped.
  result = Core::scatterCoordinates(Eigen::VectorXd::Constant(3, -1.0),
                                    Eigen::VectorXd::Zero(9), map);
  EXPECT_EQ(result.segment<3>(6), Eigen::Vector3d::Constant(-1.0));
  EXPECT_EQ(result.segment<3>(0).norm(), 0.0);

  // A full vector too short for the atom: gather gives zeros.
  Eigen::VectorXd shortFull = Eigen::VectorXd::Ones(4);
  reduced = Core::gatherCoordinates(shortFull, { 0, 1 });
  ASSERT_EQ(reduced.size(), 6);
  EXPECT_EQ(reduced.segment<3>(0), Eigen::Vector3d::Ones());
  EXPECT_EQ(reduced.segment<3>(3).norm(), 0.0);

  // Empty inputs.
  EXPECT_EQ(Core::gatherCoordinates(full, {}).size(), 0);
  EXPECT_EQ(Core::scatterCoordinates(Eigen::VectorXd(), full, map), full);
}

// Chain atoms 1 and 3 (N, S) hidden; the copy is C, O, F.
TEST(HiddenAtomsTest, StoredChargeLosesHiddenFormalCharges)
{
  Molecule mol = makeChain();
  setLayers(mol, { 1, 3 }, { true, false });
  mol.setFormalCharge(1, 1);
  mol.setFormalCharge(3, -2);
  mol.setFormalCharge(0, 1);
  mol.setData("totalCharge", 2);
  // The user's charge of +2 minus the hidden -1 leaves +3 on the visible part.
  Molecule copy = Core::moleculeWithoutHiddenAtoms(mol);
  EXPECT_EQ(copy.totalCharge(), 3);
  EXPECT_EQ(mol.totalCharge(), 2);
}

TEST(HiddenAtomsTest, StoredChargeWithoutFormalChargesIsKept)
{
  Molecule mol = makeChain();
  setLayers(mol, { 1, 3 }, { true, false });
  mol.setData("totalCharge", -1);
  Molecule copy = Core::moleculeWithoutHiddenAtoms(mol);
  EXPECT_EQ(copy.totalCharge(), -1);
}

TEST(HiddenAtomsTest, NoStoredChargeSumsVisibleFormalCharges)
{
  Molecule mol = makeChain();
  setLayers(mol, { 1, 3 }, { true, false });
  mol.setFormalCharge(1, 1);
  mol.setFormalCharge(2, -1);
  mol.setFormalCharge(4, -1);
  Molecule copy = Core::moleculeWithoutHiddenAtoms(mol);
  EXPECT_FALSE(copy.hasData("totalCharge"));
  EXPECT_EQ(copy.totalCharge(), -2);
}

TEST(HiddenAtomsTest, SpinParityMismatchDropsStoredMultiplicity)
{
  // Visible C, O, F: 6 + 8 + 9 = 23 electrons, so the multiplicity must be
  // even. Charge 0 is stored.
  Molecule mol = makeChain();
  setLayers(mol, { 1, 3 }, { true, false });
  mol.setData("totalSpinMultiplicity", 1);
  Molecule copy = Core::moleculeWithoutHiddenAtoms(mol);
  EXPECT_FALSE(copy.hasData("totalSpinMultiplicity"));
  EXPECT_EQ(copy.totalSpinMultiplicity(), 2);

  Molecule fits = makeChain();
  setLayers(fits, { 1, 3 }, { true, false });
  fits.setData("totalSpinMultiplicity", 4);
  Molecule kept = Core::moleculeWithoutHiddenAtoms(fits);
  EXPECT_TRUE(kept.hasData("totalSpinMultiplicity"));
  EXPECT_EQ(kept.totalSpinMultiplicity(), 4);
}

TEST(HiddenAtomsTest, NoLockedLayers)
{
  Molecule mol = makeChain();
  for (Index i = 0; i < mol.atomCount(); ++i)
    EXPECT_FALSE(Core::isAtomLocked(mol, i));
  const std::vector<bool> locked = Core::lockedAtomMask(mol);
  ASSERT_EQ(locked.size(), 5u);
  for (bool flag : locked)
    EXPECT_FALSE(flag);

  EXPECT_TRUE(Core::frozenCoordinateMask(mol).isOnes());
  EXPECT_TRUE(Core::activeCoordinateMask(mol).isOnes());

  // layers that exist but are all unlocked change nothing either
  setLayers(mol, { 1, 3 }, { true, true });
  mol.layerInfo()->locked = { false, false };
  EXPECT_FALSE(Core::isAtomLocked(mol, 1));
  EXPECT_TRUE(Core::frozenCoordinateMask(mol).isOnes());
  EXPECT_TRUE(Core::activeCoordinateMask(mol).isOnes());
}

TEST(HiddenAtomsTest, LockedLayerZeroesCoordinates)
{
  Molecule mol = makeChain();
  setLayers(mol, { 1, 3 }, { true, true });
  mol.layerInfo()->locked = { false, true };

  EXPECT_TRUE(Core::isAtomLocked(mol, 1));
  EXPECT_TRUE(Core::isAtomLocked(mol, 3));
  EXPECT_FALSE(Core::isAtomLocked(mol, 0));
  EXPECT_FALSE(Core::isAtomLocked(mol, 2));
  EXPECT_FALSE(Core::isAtomLocked(mol, 99));

  for (const Eigen::VectorXd& mask :
       { Core::frozenCoordinateMask(mol), Core::activeCoordinateMask(mol) }) {
    ASSERT_EQ(mask.rows(), 15);
    for (Index i = 0; i < 5; ++i) {
      const bool locked = (i == 1 || i == 3);
      for (int axis = 0; axis < 3; ++axis)
        EXPECT_EQ(mask[3 * i + axis], locked ? 0.0 : 1.0) << i << " " << axis;
    }
  }
}

TEST(HiddenAtomsTest, LockedCombinesWithFrozenAxesAndHidden)
{
  Molecule mol = makeChain();
  mol.setFrozenAtomAxis(0, 1, true); // atom 0, y axis
  setLayers(mol, { 2 }, { true, true });
  mol.layerInfo()->locked = { false, true };
  mol.setLayer(4, 2);
  mol.layerInfo()->visible = { true, true, false };
  mol.layerInfo()->locked.resize(3, false);

  const Eigen::VectorXd mask = Core::activeCoordinateMask(mol);
  ASSERT_EQ(mask.rows(), 15);
  EXPECT_EQ(mask[0], 1.0);
  EXPECT_EQ(mask[1], 0.0); // frozen axis survives
  EXPECT_EQ(mask[2], 1.0);
  EXPECT_TRUE(mask.segment<3>(6).isZero());  // locked
  EXPECT_TRUE(mask.segment<3>(12).isZero()); // hidden
  EXPECT_TRUE(mask.segment<3>(3).isOnes());
  EXPECT_TRUE(mask.segment<3>(9).isOnes());

  // frozenCoordinateMask leaves hidden atoms alone but keeps locks and axes
  const Eigen::VectorXd plain = Core::frozenCoordinateMask(mol);
  ASSERT_EQ(plain.rows(), 15);
  EXPECT_EQ(plain[1], 0.0);
  EXPECT_TRUE(plain.segment<3>(6).isZero());
  EXPECT_TRUE(plain.segment<3>(12).isOnes());
}

TEST(HiddenAtomsTest, AtomInNoLayerIsNotLocked)
{
  Molecule mol = makeChain();
  mol.setLayer(1, 1);
  mol.layerInfo()->visible = { true, true };
  // lock list shorter than the layer list, then a lock on layer 0 only
  mol.layerInfo()->locked = { true };
  EXPECT_FALSE(Core::isAtomLocked(mol, 1)); // layer 1 is past the list
}

TEST(HiddenAtomsTest, MoleculeWithoutAtomsKeepsOrderBondsAndCell)
{
  Molecule mol = makeChain();
  mol.setUnitCell(new Core::UnitCell(Vector3(10, 0, 0), Vector3(0, 10, 0),
                                     Vector3(0, 0, 10)));
  mol.setData("totalCharge", 2);

  // Remove atoms 1 and 2; the mask is shorter than the molecule, so atoms
  // past its end are kept.
  std::vector<bool> remove = { false, true, true, false };
  std::vector<Index> map;
  Molecule copy = Core::moleculeWithoutAtoms(mol, remove, &map);
  ASSERT_EQ(copy.atomCount(), 3u);
  ASSERT_EQ(map.size(), 3u);
  EXPECT_EQ(map[0], 0u);
  EXPECT_EQ(map[1], 3u);
  EXPECT_EQ(map[2], 4u);
  EXPECT_EQ(copy.atomicNumber(0), 6);
  EXPECT_EQ(copy.atomicNumber(1), 16);
  EXPECT_EQ(copy.atomicNumber(2), 9);
  EXPECT_DOUBLE_EQ(copy.atomPosition3d(1).x(), 3.0);
  EXPECT_EQ(copy.bondCount(), 1u);
  EXPECT_TRUE(copy.bond(1, 2).isValid());
  EXPECT_NE(copy.unitCell(), nullptr);
  // The structural function leaves the stored charge alone.
  EXPECT_EQ(copy.totalCharge(), 2);

  // Nothing flagged: plain copy, identity map
  Molecule same = Core::moleculeWithoutAtoms(mol, {}, &map);
  EXPECT_EQ(same.atomCount(), 5u);
  ASSERT_EQ(map.size(), 5u);
  for (Index i = 0; i < 5; ++i)
    EXPECT_EQ(map[i], i);
}

namespace {

// Na, Na image, Cl, Na image, Na image in a 10 A cubic cell. Only atoms 0 and
// 2 are unique: the others sit at fractional 1.0 in one or more directions.
Molecule makeCellWithImages()
{
  Molecule mol;
  mol.setUnitCell(new Core::UnitCell(Vector3(10, 0, 0), Vector3(0, 10, 0),
                                     Vector3(0, 0, 10)));
  mol.addAtom(11).setPosition3d(Vector3(0, 0, 0));
  mol.addAtom(11).setPosition3d(Vector3(10, 0, 0));
  mol.addAtom(17).setPosition3d(Vector3(5, 5, 5));
  mol.addAtom(11).setPosition3d(Vector3(0, 10, 0));
  mol.addAtom(11).setPosition3d(Vector3(10, 10, 10));
  mol.addBond(0, 2, 1);
  mol.addBond(1, 2, 1);
  return mol;
}

} // namespace

TEST(HiddenAtomsTest, PeriodicImagesAreDropped)
{
  Molecule mol = makeCellWithImages();
  std::vector<Index> map;
  Molecule copy = Core::moleculeWithoutPeriodicImages(mol, &map);
  ASSERT_EQ(copy.atomCount(), 2u);
  ASSERT_EQ(map.size(), 2u);
  EXPECT_EQ(map[0], 0u);
  EXPECT_EQ(map[1], 2u);
  EXPECT_EQ(copy.atomicNumber(0), 11);
  EXPECT_EQ(copy.atomicNumber(1), 17);
  // Positions are not wrapped or moved
  EXPECT_DOUBLE_EQ(copy.atomPosition3d(1).x(), 5.0);
  EXPECT_NE(copy.unitCell(), nullptr);
  EXPECT_TRUE(copy.bond(0, 1).isValid());
  EXPECT_EQ(mol.atomCount(), 5u);
}

TEST(HiddenAtomsTest, PeriodicImagesNeedAUnitCell)
{
  Molecule mol = makeChain();
  std::vector<Index> map;
  Molecule copy = Core::moleculeWithoutPeriodicImages(mol, &map);
  EXPECT_EQ(copy.atomCount(), 5u);
  EXPECT_EQ(map.size(), 5u);

  // Nothing to drop in a cell with no duplicates either
  Molecule cell;
  cell.setUnitCell(new Core::UnitCell(Vector3(10, 0, 0), Vector3(0, 10, 0),
                                      Vector3(0, 0, 10)));
  cell.addAtom(11).setPosition3d(Vector3(1, 1, 1));
  cell.addAtom(17).setPosition3d(Vector3(5, 5, 5));
  EXPECT_EQ(Core::moleculeWithoutPeriodicImages(cell).atomCount(), 2u);
}

TEST(HiddenAtomsTest, PeriodicImagesKeepChargeUnchanged)
{
  Molecule mol = makeCellWithImages();
  // Images carry no formal charge of their own that is subtracted: the stored
  // total applies to the unique cell as it is.
  mol.setData("totalCharge", 1);
  mol.setData("totalSpinMultiplicity", 2); // Na + Cl = 28 e, minus 1 = 27
  Molecule copy = Core::moleculeWithoutPeriodicImages(mol);
  ASSERT_EQ(copy.atomCount(), 2u);
  EXPECT_TRUE(copy.hasData("totalCharge"));
  EXPECT_EQ(copy.totalCharge(), 1);
  EXPECT_TRUE(copy.hasData("totalSpinMultiplicity"));
  EXPECT_EQ(copy.totalSpinMultiplicity(), 2);
}

TEST(HiddenAtomsTest, PeriodicImagesDropSpinThatDoesNotFit)
{
  Molecule mol = makeCellWithImages();
  mol.setData("totalCharge", 0);
  mol.setData("totalSpinMultiplicity", 2); // 28 electrons need an odd value
  Molecule copy = Core::moleculeWithoutPeriodicImages(mol);
  ASSERT_EQ(copy.atomCount(), 2u);
  EXPECT_EQ(copy.totalCharge(), 0);
  EXPECT_FALSE(copy.hasData("totalSpinMultiplicity"));

  // No stored charge stays unstored
  Molecule plain = makeCellWithImages();
  Molecule plainCopy = Core::moleculeWithoutPeriodicImages(plain);
  EXPECT_FALSE(plainCopy.hasData("totalCharge"));
}

TEST(HiddenAtomsTest, PeriodicImagesKeepBondedAtomsInLongCells)
{
  // In a 2000 Angstrom cell a fractional tolerance of 0.001 would span 2
  // Angstrom and merge the two bonded carbons. Only the image goes.
  Molecule mol;
  mol.setUnitCell(new Core::UnitCell(Vector3(2000, 0, 0), Vector3(0, 10, 0),
                                     Vector3(0, 0, 10)));
  mol.addAtom(6).setPosition3d(Vector3(100.0, 5, 5));
  mol.addAtom(6).setPosition3d(Vector3(101.5, 5, 5));
  mol.addBond(0, 1);
  mol.addAtom(6).setPosition3d(Vector3(2101.5, 5, 5)); // image of atom 1
  std::vector<Index> map;
  Molecule copy = Core::moleculeWithoutPeriodicImages(mol, &map);
  ASSERT_EQ(copy.atomCount(), 2u);
  EXPECT_EQ(map[0], 0u);
  EXPECT_EQ(map[1], 1u);
  EXPECT_TRUE(copy.bond(0, 1).isValid());
}

TEST(HiddenAtomsTest, PeriodicImagesAcrossTheCellFace)
{
  // An atom just inside the far face is an image of one just past the near
  // face; distinct atoms near opposite faces are not.
  Molecule mol;
  mol.setUnitCell(new Core::UnitCell(Vector3(10, 0, 0), Vector3(0, 10, 0),
                                     Vector3(0, 0, 10)));
  mol.addAtom(8).setPosition3d(Vector3(0.001, 5, 5));
  mol.addAtom(8).setPosition3d(Vector3(10.001, 5, 5)); // image
  mol.addAtom(8).setPosition3d(Vector3(9.5, 5, 5));    // 0.5 A away, distinct
  Molecule copy = Core::moleculeWithoutPeriodicImages(mol);
  EXPECT_EQ(copy.atomCount(), 2u);
}

TEST(HiddenAtomsTest, PeriodicImagesNeedEveryPosition)
{
  // Without a position an atom reads as the origin, which must not make it
  // an image of an atom that really is there.
  Molecule mol;
  mol.setUnitCell(new Core::UnitCell(Vector3(10, 0, 0), Vector3(0, 10, 0),
                                     Vector3(0, 0, 10)));
  mol.addAtom(11).setPosition3d(Vector3(0, 0, 0));
  mol.addAtom(11).setPosition3d(Vector3(10, 0, 0));
  mol.addAtom(11);
  ASSERT_LT(mol.atomPositions3d().size(), mol.atomCount());
  EXPECT_EQ(Core::moleculeWithoutPeriodicImages(mol).atomCount(), 3u);
}
