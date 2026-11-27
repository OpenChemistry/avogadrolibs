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
