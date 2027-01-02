/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "shadowmolecule.h"

#include <gtest/gtest.h>
#include <cmath>

#include <avogadro/core/cube.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/core/hiddenatoms.h>
#include <avogadro/core/residue.h>
#include <avogadro/core/spacegroups.h>
#include <avogadro/core/unitcell.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <QUndoCommand>

#include <algorithm>
#include <array>
#include <functional>
#include <random>
#include <tuple>
#include <utility>
#include <vector>

using Avogadro::Index;
using Avogadro::Real;
using Avogadro::Vector3;
using Avogadro::Core::Array;
using Avogadro::QtGui::Molecule;
using Avogadro::QtGui::RWMolecule;

#ifndef _MSC_VER
// MSVC instantiates every member of these through the exported RWAtom/RWBond;
// do the same here so a missing RWMolecule method fails on every compiler.
template class Avogadro::Core::AtomTemplate<Avogadro::QtGui::RWMolecule>;
template class Avogadro::Core::BondTemplate<Avogadro::QtGui::RWMolecule>;
#endif

// TODO move this to an algorithms header
#include <avogadro/core/elements.h>
#include <map>
#include <optional>
#include <sstream>
#include <string>

using namespace std::string_literals;

template <class MoleculeType>
std::string formula(const MoleculeType& mol)
{
  // Adapted from chemkit:
  // A map of atomic symbols to their quantity.
  std::map<unsigned char, size_t> composition;
  for (Array<unsigned char>::const_iterator it = mol.atomicNumbers().begin(),
                                            itEnd = mol.atomicNumbers().end();
       it != itEnd; ++it) {
    composition[*it]++;
  }

  std::stringstream result;
  std::map<unsigned char, size_t>::iterator iter;

  // Carbons first
  iter = composition.find(6);
  if (iter != composition.end()) {
    result << "C";
    if (iter->second > 1)
      result << iter->second;
    composition.erase(iter);

    // If carbon is present, hydrogens are next.
    iter = composition.find(1);
    if (iter != composition.end()) {
      result << "H";
      if (iter->second > 1)
        result << iter->second;
      composition.erase(iter);
    }
  }

  // The rest:
  iter = composition.begin();
  while (iter != composition.end()) {
    result << Avogadro::Core::Elements::symbol(iter->first);
    if (iter->second > 1)
      result << iter->second;
    ++iter;
  }

  return result.str();
}

TEST(RWMoleculeTest, addAtom)
{
  Molecule m;
  RWMolecule mol(m);

  mol.addAtom(1); // H
  mol.addAtom(5); // B
  mol.addAtom(6); // C
  mol.addAtom(7); // N
  mol.addAtom(8); // O

  EXPECT_EQ(5, mol.atomCount());
  EXPECT_EQ("CHBNO"s, formula(mol));
  mol.undoStack().undo();
  EXPECT_EQ(4, mol.atomCount());
  EXPECT_EQ("CHBN"s, formula(mol));
  mol.undoStack().undo();
  EXPECT_EQ(3, mol.atomCount());
  EXPECT_EQ("CHB"s, formula(mol));
  mol.undoStack().undo();
  EXPECT_EQ(2, mol.atomCount());
  EXPECT_EQ("HB"s, formula(mol));
  mol.undoStack().undo();
  EXPECT_EQ(1, mol.atomCount());
  EXPECT_EQ("H"s, formula(mol));
  mol.undoStack().undo();
  EXPECT_EQ(0, mol.atomCount());

  EXPECT_FALSE(mol.undoStack().canUndo());

  mol.undoStack().redo();
  EXPECT_EQ(1, mol.atomCount());
  EXPECT_EQ("H"s, formula(mol));
  mol.undoStack().redo();
  EXPECT_EQ(2, mol.atomCount());
  EXPECT_EQ("HB"s, formula(mol));
  mol.undoStack().redo();
  EXPECT_EQ(3, mol.atomCount());
  EXPECT_EQ("CHB"s, formula(mol));
  mol.undoStack().redo();
  EXPECT_EQ(4, mol.atomCount());
  EXPECT_EQ("CHBN"s, formula(mol));
  mol.undoStack().redo();
  EXPECT_EQ(5, mol.atomCount());
  EXPECT_EQ("CHBNO"s, formula(mol));

  EXPECT_FALSE(mol.undoStack().canRedo());

  // Are the uids what we expect?
  for (Index i = 0; i < 5; ++i)
    EXPECT_EQ(i, mol.atomUniqueId(i));
}

// Adding an atom with a position puts it in every coordinate set, and one
// undo takes it out of all of them again, leaving each exactly as it was.
TEST(RWMoleculeTest, addAtomWithPositionUndoRestoresCoordinateSets)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(8, Vector3(0.0, 0.0, 0.0));
  mol.addAtom(1, Vector3(1.0, 0.0, 0.0));
  Array<Vector3> frame0 = m.atomPositions3d();
  Array<Vector3> frame1(2), frame2(2);
  frame1[0] = Vector3(0.0, 0.0, 0.1);
  frame1[1] = Vector3(1.0, 0.0, 0.1);
  frame2[0] = Vector3(0.0, 0.0, 0.2);
  frame2[1] = Vector3(1.0, 0.0, 0.2);
  m.setCoordinate3d(frame0, 0);
  m.setCoordinate3d(frame1, 1);
  m.setCoordinate3d(frame2, 2);
  mol.undoStack().clear();

  mol.addAtom(1, Vector3(0.0, 1.0, 0.0));
  ASSERT_EQ(3, mol.atomCount());
  for (size_t i = 0; i < m.coordinate3dCount(); ++i) {
    ASSERT_EQ(3u, m.coordinate3dRef(i).size()) << "frame " << i;
    EXPECT_EQ(Vector3(0.0, 1.0, 0.0), m.coordinate3dRef(i)[2]) << "frame " << i;
  }
  EXPECT_EQ(Vector3(0.0, 1.0, 0.0), mol.atomPosition3d(2));
  // A single step: not an add plus a move.
  EXPECT_EQ(1, mol.undoStack().count());

  mol.undoStack().undo();
  EXPECT_EQ(2, mol.atomCount());
  EXPECT_EQ(frame0, m.coordinate3dRef(0));
  EXPECT_EQ(frame1, m.coordinate3dRef(1));
  EXPECT_EQ(frame2, m.coordinate3dRef(2));

  mol.undoStack().redo();
  ASSERT_EQ(3, mol.atomCount());
  for (size_t i = 0; i < m.coordinate3dCount(); ++i) {
    ASSERT_EQ(3u, m.coordinate3dRef(i).size()) << "frame " << i;
    EXPECT_EQ(Vector3(0.0, 1.0, 0.0), m.coordinate3dRef(i)[2]) << "frame " << i;
  }
}

// Without a position there is nothing to put in the frames but the origin;
// undo still restores them.
TEST(RWMoleculeTest, addAtomWithoutPositionUndoRestoresCoordinateSets)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(8, Vector3(0.0, 0.0, 0.0));
  Array<Vector3> frame0 = m.atomPositions3d();
  Array<Vector3> frame1(1, Vector3(0.0, 0.0, 0.5));
  m.setCoordinate3d(frame0, 0);
  m.setCoordinate3d(frame1, 1);
  mol.undoStack().clear();

  mol.addAtom(1);
  for (size_t i = 0; i < m.coordinate3dCount(); ++i)
    EXPECT_EQ(2u, m.coordinate3dRef(i).size()) << "frame " << i;
  mol.undoStack().undo();
  EXPECT_EQ(frame0, m.coordinate3dRef(0));
  EXPECT_EQ(frame1, m.coordinate3dRef(1));
}

// An add that is refused (the unique id is taken) must leave no position
// behind: not in the active coordinates, not in any coordinate set.
TEST(RWMoleculeTest, refusedAddAtomLeavesPositionsAndCoordinateSets)
{
  Molecule m;
  m.addAtom(8, Vector3(0.0, 0.0, 0.0), 0);
  m.addAtom(1, Vector3(1.0, 0.0, 0.0), 1);
  Array<Vector3> frame0 = m.atomPositions3d();
  Array<Vector3> frame1(2, Vector3(0.0, 0.0, 0.5));
  m.setCoordinate3d(frame0, 0);
  m.setCoordinate3d(frame1, 1);

  // Unique id 0 belongs to the first atom.
  auto refused = m.addAtom(6, Vector3(5.0, 5.0, 5.0), 0);
  EXPECT_FALSE(refused.isValid());
  EXPECT_EQ(2u, m.atomCount());
  EXPECT_EQ(frame0, m.atomPositions3d());
  EXPECT_EQ(frame0, m.coordinate3dRef(0));
  EXPECT_EQ(frame1, m.coordinate3dRef(1));
}

TEST(RWMoleculeTest, removeAtom)
{
  Molecule m;
  RWMolecule mol(m);
  using Atom = RWMolecule::AtomType;

  Atom a0 = mol.addAtom(1); // H
  Atom a1 = mol.addAtom(2); // He
  Atom a2 = mol.addAtom(3); // Li
  Atom a3 = mol.addAtom(4); // Be
  Atom a4 = mol.addAtom(5); // B

  const Vector3 pos(Real(1), Real(2), Real(3));
  mol.setAtomPosition3d(0, pos);

  ASSERT_EQ(5, mol.atomCount());
  ASSERT_EQ("HHeLiBeB"s, formula(mol));

  // Add some bonds to ensure that they are properly added/removed when a bonded
  // atom is removed.
  ASSERT_TRUE(mol.addBond(a0, a1, 0).isValid());
  ASSERT_TRUE(mol.addBond(a1, a2, 1).isValid());
  ASSERT_TRUE(mol.addBond(a2, a3, 2).isValid());
  ASSERT_TRUE(mol.addBond(a3, a4, 3).isValid());
  ASSERT_TRUE(mol.addBond(a0, a2, 4).isValid());
  ASSERT_TRUE(mol.addBond(a1, a3, 5).isValid());
  ASSERT_TRUE(mol.addBond(a2, a4, 6).isValid());
  ASSERT_TRUE(mol.addBond(a0, a3, 7).isValid());
  ASSERT_TRUE(mol.addBond(a1, a4, 8).isValid());
  ASSERT_TRUE(mol.addBond(a0, a4, 9).isValid());

  ASSERT_EQ(10, mol.bondCount());

  EXPECT_TRUE(mol.removeAtom(2));
  EXPECT_EQ(4, mol.atomCount());
  EXPECT_EQ(6, mol.bondCount());
  EXPECT_EQ("HHeBeB"s, formula(mol));
  EXPECT_FALSE(mol.atomByUniqueId(2).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(1).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(2).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(4).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(6).isValid());

  EXPECT_TRUE(mol.removeAtom(0));
  EXPECT_EQ(3, mol.atomCount());
  EXPECT_EQ(3, mol.bondCount());
  EXPECT_EQ("HeBeB"s, formula(mol));
  EXPECT_FALSE(mol.atomByUniqueId(0).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(0).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(7).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(9).isValid());

  // atom 0 was the only one with a position, so all positions should be 0,0,0:
  for (Index i = 0; i < mol.atomCount(); ++i) {
    EXPECT_EQ(Real(0), mol.atomPosition3d(i).x()) << " for atom index " << i;
    EXPECT_EQ(Real(0), mol.atomPosition3d(i).y()) << " for atom index " << i;
    EXPECT_EQ(Real(0), mol.atomPosition3d(i).z()) << " for atom index " << i;
  }

  mol.undoStack().undo();

  EXPECT_EQ(4, mol.atomCount());
  EXPECT_EQ(6, mol.bondCount());
  EXPECT_EQ("HHeBeB"s, formula(mol));
  EXPECT_FALSE(mol.atomByUniqueId(2).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(1).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(2).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(4).isValid());
  EXPECT_FALSE(mol.bondByUniqueId(6).isValid());

  EXPECT_TRUE(mol.atomByUniqueId(0).isValid());
  EXPECT_TRUE(mol.bondByUniqueId(0).isValid());
  EXPECT_TRUE(mol.bondByUniqueId(7).isValid());
  EXPECT_TRUE(mol.bondByUniqueId(9).isValid());

  EXPECT_EQ(pos.x(), mol.atomPosition3d(0).x());
  EXPECT_EQ(pos.y(), mol.atomPosition3d(0).y());
  EXPECT_EQ(pos.z(), mol.atomPosition3d(0).z());

  mol.undoStack().undo();

  ASSERT_EQ(5, mol.atomCount());
  ASSERT_EQ(10, mol.bondCount());
  ASSERT_EQ("HHeLiBeB"s, formula(mol));

  for (Index i = 0; i < mol.atomCount(); ++i) {
    EXPECT_EQ(static_cast<unsigned char>(i + 1), mol.atomicNumber(i));
    EXPECT_EQ(i, mol.atomUniqueId(i));
  }

#define VALIDATE_BOND(ind, atom1, atom2, order, uid)                           \
  EXPECT_EQ(std::make_pair(Index(atom1), Index(atom2)), mol.bondPair(ind));    \
  EXPECT_EQ(static_cast<unsigned char>(order), mol.bondOrder(ind));            \
  EXPECT_EQ(uid, mol.bondUniqueId(ind))

  VALIDATE_BOND(0, 0, 1, 0, 0);
  VALIDATE_BOND(1, 1, 2, 1, 1);
  VALIDATE_BOND(2, 2, 3, 2, 2);
  VALIDATE_BOND(3, 3, 4, 3, 3);
  VALIDATE_BOND(4, 0, 2, 4, 4);
  VALIDATE_BOND(5, 1, 3, 5, 5);
  VALIDATE_BOND(6, 2, 4, 6, 6);
  VALIDATE_BOND(7, 0, 3, 7, 7);
  VALIDATE_BOND(8, 1, 4, 8, 8);
  VALIDATE_BOND(9, 0, 4, 9, 9);
#undef VALIDATE_BOND
}

TEST(RWMoleculeTest, clearAtoms)
{
  Molecule m;
  RWMolecule mol(m);
  using Atom = RWMolecule::AtomType;

  Atom a0 = mol.addAtom(1); // H
  Atom a1 = mol.addAtom(2); // He
  Atom a2 = mol.addAtom(3); // Li
  Atom a3 = mol.addAtom(4); // Be
  Atom a4 = mol.addAtom(5); // B

  const Vector3 pos(Real(1), Real(2), Real(3));
  mol.setAtomPosition3d(0, pos);

  ASSERT_EQ(5, mol.atomCount());
  ASSERT_EQ("HHeLiBeB"s, formula(mol));

  // Add some bonds to ensure that they are properly added/removed when a bonded
  // atom is removed.
  ASSERT_TRUE(mol.addBond(a0, a1, 0).isValid());
  ASSERT_TRUE(mol.addBond(a1, a2, 1).isValid());
  ASSERT_TRUE(mol.addBond(a2, a3, 2).isValid());
  ASSERT_TRUE(mol.addBond(a3, a4, 3).isValid());
  ASSERT_TRUE(mol.addBond(a0, a2, 4).isValid());
  ASSERT_TRUE(mol.addBond(a1, a3, 5).isValid());
  ASSERT_TRUE(mol.addBond(a2, a4, 6).isValid());
  ASSERT_TRUE(mol.addBond(a0, a3, 7).isValid());
  ASSERT_TRUE(mol.addBond(a1, a4, 8).isValid());
  ASSERT_TRUE(mol.addBond(a0, a4, 9).isValid());

  ASSERT_EQ(10, mol.bondCount());

  mol.clearAtoms();

  EXPECT_EQ(0, mol.atomCount());
  EXPECT_EQ(0, mol.bondCount());

  mol.undoStack().undo();

  ASSERT_EQ(5, mol.atomCount());
  ASSERT_EQ(10, mol.bondCount());
  ASSERT_EQ("HHeLiBeB"s, formula(mol));

  for (Index i = 0; i < mol.atomCount(); ++i) {
    EXPECT_EQ(static_cast<unsigned char>(i + 1), mol.atomicNumber(i));
    EXPECT_EQ(i, mol.atomUniqueId(i));
  }

#define VALIDATE_BOND(ind, atom1, atom2, order, uid)                           \
  EXPECT_EQ(static_cast<unsigned char>(order), mol.bondOrder(ind));            \
  EXPECT_EQ(uid, mol.bondUniqueId(ind))

  // This is disabled because the pair may come in any order
  //   EXPECT_EQ(std::make_pair(Index(atom1), Index(atom2)), mol.bondPair(ind));

  VALIDATE_BOND(0, 0, 1, 0, 0);
  VALIDATE_BOND(1, 1, 2, 1, 1);
  VALIDATE_BOND(2, 2, 3, 2, 2);
  VALIDATE_BOND(3, 3, 4, 3, 3);
  VALIDATE_BOND(4, 0, 2, 4, 4);
  VALIDATE_BOND(5, 1, 3, 5, 5);
  VALIDATE_BOND(6, 2, 4, 6, 6);
  VALIDATE_BOND(7, 0, 3, 7, 7);
  VALIDATE_BOND(8, 1, 4, 8, 8);
  VALIDATE_BOND(9, 0, 4, 9, 9);
#undef VALIDATE_BOND
}

TEST(RWMoleculeTest, setAtomicNumbers)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addAtom(5);

  Array<unsigned char> orig(mol.atomicNumbers());
  Array<unsigned char> rep(5);
  rep[0] = 6;
  rep[0] = 7;
  rep[0] = 8;
  rep[0] = 9;
  rep[0] = 10;

  mol.setAtomicNumbers(rep);
  ASSERT_TRUE(std::equal(mol.atomicNumbers().begin(), mol.atomicNumbers().end(),
                         rep.begin(), rep.end()));

  mol.undoStack().undo();
  EXPECT_TRUE(std::equal(mol.atomicNumbers().begin(), mol.atomicNumbers().end(),
                         orig.begin(), orig.end()));
}

TEST(RWMoleculeTest, setAtomicNumber)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addAtom(5);

  mol.setAtomicNumber(0, 6);
  mol.setAtomicNumber(2, 7);
  mol.setAtomicNumber(4, 8);

  EXPECT_EQ(6, mol.atomicNumber(0));
  EXPECT_EQ(2, mol.atomicNumber(1));
  EXPECT_EQ(7, mol.atomicNumber(2));
  EXPECT_EQ(4, mol.atomicNumber(3));
  EXPECT_EQ(8, mol.atomicNumber(4));

  mol.undoStack().undo();
  EXPECT_EQ(5, mol.atomicNumber(4));
  mol.undoStack().undo();
  EXPECT_EQ(3, mol.atomicNumber(2));
  mol.undoStack().undo();
  EXPECT_EQ(1, mol.atomicNumber(0));
}

TEST(RWMoleculeTest, setAtomPositions3d)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addAtom(5);

  // These will all be (0, 0, 0)
  auto oldPositions = mol.atomPositions3d();
  mol.undoStack().clear();

  Array<Vector3> pos;
  Real gen = 1;
  pos.push_back(Vector3(gen, gen, gen));
  gen++;
  pos.push_back(Vector3(gen, gen, gen));
  gen++;
  pos.push_back(Vector3(gen, gen, gen));
  gen++;
  pos.push_back(Vector3(gen, gen, gen));
  gen++;
  pos.push_back(Vector3(gen, gen, gen));
  gen++;

  mol.setAtomPositions3d(pos);
  EXPECT_TRUE(std::equal(mol.atomPositions3d().begin(),
                         mol.atomPositions3d().end(), pos.begin(), pos.end()));
  mol.undoStack().undo();
  EXPECT_TRUE(std::equal(mol.atomPositions3d().begin(),
                         mol.atomPositions3d().end(), oldPositions.begin(),
                         oldPositions.end()));
  mol.undoStack().redo();
  EXPECT_TRUE(std::equal(mol.atomPositions3d().begin(),
                         mol.atomPositions3d().end(), pos.begin(), pos.end()));
  mol.undoStack().undo();

  // Test merging for interactive edits:
  mol.setInteractive(true);
  mol.setAtomPositions3d(pos);
  for (Array<Vector3>::iterator it = pos.begin(), itEnd = pos.end();
       it != itEnd; ++it) {
    it->x() += static_cast<Real>(pos.size());
    it->y() += static_cast<Real>(pos.size());
    it->z() += static_cast<Real>(pos.size());
  }
  mol.setAtomPositions3d(pos);
  mol.setInteractive(false);

  EXPECT_TRUE(std::equal(mol.atomPositions3d().begin(),
                         mol.atomPositions3d().end(), pos.begin(), pos.end()));
  EXPECT_EQ(1, mol.undoStack().count());
  mol.undoStack().undo();
  EXPECT_TRUE(std::equal(mol.atomPositions3d().begin(),
                         mol.atomPositions3d().end(), oldPositions.begin(),
                         oldPositions.end()));
  mol.undoStack().redo();
  EXPECT_TRUE(std::equal(mol.atomPositions3d().begin(),
                         mol.atomPositions3d().end(), pos.begin(), pos.end()));
}

TEST(RWMoleculeTest, setAtomPosition3d)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addAtom(5);
  mol.undoStack().clear();

  // The positions will not be empty here because they are added when
  // atoms are added.
  mol.setAtomPosition3d(0, Vector3(Real(1), Real(2), Real(3)));
  EXPECT_EQ(mol.atomicNumbers().size(), mol.atomPositions3d().size());
  EXPECT_EQ(Real(1), mol.atomPosition3d(0).x());
  EXPECT_EQ(Real(2), mol.atomPosition3d(0).y());
  EXPECT_EQ(Real(3), mol.atomPosition3d(0).z());
  for (Index i = 1; i < 5; ++i)
    EXPECT_EQ(Vector3::Zero(), mol.atomPosition3d(i));

  mol.undoStack().undo();
  for (Index i = 0; i < 5; ++i)
    EXPECT_EQ(Vector3::Zero(), mol.atomPosition3d(i));

  mol.undoStack().redo();
  EXPECT_EQ(Real(1), mol.atomPosition3d(0).x());
  EXPECT_EQ(Real(2), mol.atomPosition3d(0).y());
  EXPECT_EQ(Real(3), mol.atomPosition3d(0).z());
  for (Index i = 1; i < 5; ++i)
    EXPECT_EQ(Vector3::Zero(), mol.atomPosition3d(i));

  mol.undoStack().undo();
  mol.undoStack().clear();

  // Test command merging for interactive editing:
  mol.setInteractive(true);
  mol.setAtomPosition3d(0, Vector3(Real(1), Real(2), Real(3)));
  mol.setAtomPosition3d(3, Vector3(Real(4), Real(5), Real(6)));
  mol.setAtomPosition3d(0, Vector3(Real(7), Real(8), Real(9)));
  mol.setAtomPosition3d(1, Vector3(Real(6), Real(4), Real(2)));
  mol.setInteractive(false);

  Array<Vector3> pos(mol.atomPositions3d());
  EXPECT_EQ(Vector3(Real(7), Real(8), Real(9)), pos[0]);
  EXPECT_EQ(Vector3(Real(6), Real(4), Real(2)), pos[1]);
  EXPECT_EQ(Vector3::Zero(), pos[2]);
  EXPECT_EQ(Vector3(Real(4), Real(5), Real(6)), pos[3]);
  EXPECT_EQ(Vector3::Zero(), pos[4]);

  EXPECT_EQ(1, mol.undoStack().count());
  mol.undoStack().undo();
  for (Index i = 1; i < 5; ++i)
    EXPECT_EQ(Vector3::Zero(), mol.atomPosition3d(i));
  mol.undoStack().redo();
  EXPECT_TRUE(std::equal(pos.begin(), pos.end(), mol.atomPositions3d().begin(),
                         mol.atomPositions3d().end()));
}

TEST(RWMoleculeTest, addBond)
{
  Molecule m;
  RWMolecule mol(m);
  RWMolecule::AtomType a0 = mol.addAtom(1);
  RWMolecule::AtomType a1 = mol.addAtom(2);
  mol.addAtom(3);
  mol.undoStack().clear();

  ASSERT_EQ(0, mol.bondCount());

  EXPECT_TRUE(mol.addBond(a0, a1).isValid());
  EXPECT_TRUE(mol.addBond(1, 2, 2).isValid());
  EXPECT_FALSE(mol.addBond(1, 8, 2).isValid());

  EXPECT_EQ(2, mol.bondCount());
  mol.undoStack().undo();
  EXPECT_EQ(1, mol.bondCount());
  EXPECT_TRUE(mol.bond(a0, a1).isValid());
  EXPECT_TRUE(mol.bond(a1, a0).isValid());
  EXPECT_TRUE(mol.bond(1, 0).isValid());
  EXPECT_FALSE(mol.bond(1, 2).isValid());
  mol.undoStack().redo();
  EXPECT_EQ(2, mol.bondCount());
  EXPECT_TRUE(mol.bond(1, 0).isValid());
  EXPECT_TRUE(mol.bond(1, 2).isValid());
  EXPECT_EQ(1, mol.bondOrder(0));
  EXPECT_EQ(2, mol.bondOrder(1));
}

TEST(RWMoleculeTest, removeBond)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addBond(0, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);
  ASSERT_EQ(3, mol.bondCount());
  mol.undoStack().clear();

#define VALIDATE_BOND(ind, atom1, atom2, order, uid)                           \
  EXPECT_EQ(std::make_pair(Index(atom1), Index(atom2)), mol.bondPair(ind));    \
  EXPECT_EQ(static_cast<unsigned char>(order), mol.bondOrder(ind));            \
  EXPECT_EQ(uid, mol.bondUniqueId(ind))

  VALIDATE_BOND(0, 0, 1, 1, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 3, 3, 2);

  mol.removeBond(mol.atom(1), mol.atom(2));
  VALIDATE_BOND(0, 0, 1, 1, 0);
  VALIDATE_BOND(1, 2, 3, 3, 2);

  mol.removeBond(1);
  VALIDATE_BOND(0, 0, 1, 1, 0);

  mol.undoStack().undo();
  VALIDATE_BOND(0, 0, 1, 1, 0);
  VALIDATE_BOND(1, 2, 3, 3, 2);

  mol.removeBond(mol.bond(0));
  VALIDATE_BOND(0, 2, 3, 3, 2);

  mol.undoStack().undo();
  mol.undoStack().undo();

  VALIDATE_BOND(0, 0, 1, 1, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 3, 3, 2);

#undef VALIDATE_BOND
}

TEST(RWMoleculeTest, clearBonds)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addBond(0, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);
  ASSERT_EQ(3, mol.bondCount());
  mol.undoStack().clear();

  Array<std::pair<Index, Index>> pairs(mol.bondPairs());
  Array<unsigned char> ords(mol.bondOrders());

  mol.clearBonds();
  EXPECT_EQ(0, mol.bondCount());

  mol.undoStack().undo();
  EXPECT_EQ(3, mol.bondCount());
  EXPECT_TRUE(std::equal(pairs.begin(), pairs.end(), mol.bondPairs().begin(),
                         mol.bondPairs().end()));
  EXPECT_TRUE(std::equal(ords.begin(), ords.end(), mol.bondOrders().begin(),
                         mol.bondOrders().end()));
}

TEST(RWMoleculeTest, setBondOrders)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addBond(0, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);
  ASSERT_EQ(3, mol.bondCount());
  ASSERT_EQ(1, mol.bondOrder(0));
  ASSERT_EQ(2, mol.bondOrder(1));
  ASSERT_EQ(3, mol.bondOrder(2));
  mol.undoStack().clear();

  Array<unsigned char> old(mol.bondOrders());
  Array<unsigned char> rep(old);
  for (Array<unsigned char>::iterator it = rep.begin(), itEnd = rep.end();
       it != itEnd; ++it) {
    *it += rep.size();
  }

  mol.setBondOrders(rep);
  EXPECT_TRUE(std::equal(rep.begin(), rep.end(), mol.bondOrders().begin(),
                         mol.bondOrders().end()));
  mol.undoStack().undo();
  EXPECT_TRUE(std::equal(old.begin(), old.end(), mol.bondOrders().begin(),
                         mol.bondOrders().end()));
  mol.undoStack().redo();
  EXPECT_TRUE(std::equal(rep.begin(), rep.end(), mol.bondOrders().begin(),
                         mol.bondOrders().end()));
}

TEST(RWMoleculeTest, setBondOrder)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addBond(0, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);
  ASSERT_EQ(3, mol.bondCount());
  ASSERT_EQ(1, mol.bondOrder(0));
  ASSERT_EQ(2, mol.bondOrder(1));
  ASSERT_EQ(3, mol.bondOrder(2));
  mol.undoStack().clear();

  // This undo behavior is a little different -- sequential changes to the
  // same bond's bond order are always merged.
  mol.setBondOrder(0, 2);
  mol.setBondOrder(0, 3);
  EXPECT_EQ(1, mol.undoStack().count());

  mol.setBondOrder(2, 2);
  mol.setBondOrder(2, 1);
  EXPECT_EQ(2, mol.undoStack().count());

#define VALIDATE_BOND(ind, atom1, atom2, order, uid)                           \
  EXPECT_EQ(std::make_pair(Index(atom1), Index(atom2)), mol.bondPair(ind));    \
  EXPECT_EQ(static_cast<unsigned char>(order), mol.bondOrder(ind));            \
  EXPECT_EQ(uid, mol.bondUniqueId(ind))

  VALIDATE_BOND(0, 0, 1, 3, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 3, 1, 2);

  mol.undoStack().undo();
  VALIDATE_BOND(0, 0, 1, 3, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 3, 3, 2);

  mol.undoStack().undo();
  VALIDATE_BOND(0, 0, 1, 1, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 3, 3, 2);

  mol.undoStack().redo();
  mol.undoStack().redo();
  VALIDATE_BOND(0, 0, 1, 3, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 3, 1, 2);
#undef VALIDATE_BOND
}

TEST(RWMoleculeTest, setBondPairs)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addAtom(5);
  mol.addBond(0, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);
  ASSERT_EQ(3, mol.bondCount());
  ASSERT_EQ(Molecule::makeBondPair(0, 1), mol.bondPair(0));
  ASSERT_EQ(Molecule::makeBondPair(1, 2), mol.bondPair(1));
  ASSERT_EQ(Molecule::makeBondPair(2, 3), mol.bondPair(2));
  mol.undoStack().clear();

  using BondPair = std::pair<Index, Index>;
  Array<BondPair> old(mol.bondPairs());
  Array<BondPair> rep(old);
  for (Array<BondPair>::iterator it = rep.begin(), itEnd = rep.end();
       it != itEnd; ++it) {
    ++it->second;
  }

  mol.setBondPairs(rep);
  EXPECT_TRUE(std::equal(rep.begin(), rep.end(), mol.bondPairs().begin(),
                         mol.bondPairs().end()));
  mol.undoStack().undo();
  EXPECT_TRUE(std::equal(old.begin(), old.end(), mol.bondPairs().begin(),
                         mol.bondPairs().end()));
  mol.undoStack().redo();
  EXPECT_TRUE(std::equal(rep.begin(), rep.end(), mol.bondPairs().begin(),
                         mol.bondPairs().end()));
}

TEST(RWMoleculeTest, setBondPairsPermutationUndoRedo)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6);
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);
  mol.undoStack().clear();

  using BondPair = std::pair<Index, Index>;
  const Array<BondPair> old(mol.bondPairs());
  Array<BondPair> rotated;
  rotated.push_back(Molecule::makeBondPair(1, 2));
  rotated.push_back(Molecule::makeBondPair(2, 3));
  rotated.push_back(Molecule::makeBondPair(0, 1));
  ASSERT_TRUE(mol.setBondPairs(rotated));
  EXPECT_EQ(mol.undoStack().count(), 1);
  EXPECT_EQ(mol.bondOrder(0), 1);
  EXPECT_EQ(mol.bondPair(0), Molecule::makeBondPair(1, 2));
  mol.undoStack().undo();
  EXPECT_TRUE(std::equal(old.begin(), old.end(), mol.bondPairs().begin(),
                         mol.bondPairs().end()));
  mol.undoStack().redo();
  EXPECT_TRUE(std::equal(rotated.begin(), rotated.end(),
                         mol.bondPairs().begin(), mol.bondPairs().end()));
  ASSERT_TRUE(mol.removeAtom(1)); // must terminate with consistent bonds
}

TEST(RWMoleculeTest, setBondPairRefusalsPushNothing)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6);
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 2);
  mol.undoStack().clear();

  EXPECT_FALSE(mol.setBondPair(0, Molecule::makeBondPair(2, 2)));
  EXPECT_FALSE(mol.setBondPair(0, std::make_pair(Index(0), Index(9))));
  EXPECT_FALSE(mol.setBondPair(0, std::make_pair(Index(2), Index(1))));
  EXPECT_FALSE(mol.setBondPair(7, Molecule::makeBondPair(0, 3)));
  // Setting a bond to the pair it already has succeeds without an undo step.
  EXPECT_TRUE(mol.setBondPair(0, std::make_pair(Index(1), Index(0))));

  using BondPair = std::pair<Index, Index>;
  Array<BondPair> dup(mol.bondPairs());
  dup[0] = dup[1];
  EXPECT_FALSE(mol.setBondPairs(dup));
  Array<BondPair> bad(mol.bondPairs());
  bad[0] = std::make_pair(Index(0), Index(9));
  EXPECT_FALSE(mol.setBondPairs(bad));

  EXPECT_EQ(mol.undoStack().count(), 0);
  EXPECT_EQ(mol.bondPair(0), Molecule::makeBondPair(0, 1));
  EXPECT_EQ(mol.bondPair(1), Molecule::makeBondPair(1, 2));
}

TEST(RWMoleculeTest, setBondPair)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(1);
  mol.addAtom(2);
  mol.addAtom(3);
  mol.addAtom(4);
  mol.addAtom(5);
  mol.addBond(0, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);
  ASSERT_EQ(3, mol.bondCount());
  ASSERT_EQ(Molecule::makeBondPair(0, 1), mol.bondPair(0));
  ASSERT_EQ(Molecule::makeBondPair(1, 2), mol.bondPair(1));
  ASSERT_EQ(Molecule::makeBondPair(2, 3), mol.bondPair(2));
  mol.undoStack().clear();

  mol.setBondPair(0, Molecule::makeBondPair(0, 2));
  mol.setBondPair(2, Molecule::makeBondPair(2, 4));

#define VALIDATE_BOND(ind, atom1, atom2, order, uid)                           \
  EXPECT_EQ(std::make_pair(Index(atom1), Index(atom2)), mol.bondPair(ind));    \
  EXPECT_EQ(static_cast<unsigned char>(order), mol.bondOrder(ind));            \
  EXPECT_EQ(uid, mol.bondUniqueId(ind))

  VALIDATE_BOND(0, 0, 2, 1, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 4, 3, 2);

  mol.undoStack().undo();
  VALIDATE_BOND(0, 0, 2, 1, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 3, 3, 2);

  mol.undoStack().undo();
  VALIDATE_BOND(0, 0, 1, 1, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 3, 3, 2);

  mol.undoStack().redo();
  mol.undoStack().redo();
  VALIDATE_BOND(0, 0, 2, 1, 0);
  VALIDATE_BOND(1, 1, 2, 2, 1);
  VALIDATE_BOND(2, 2, 4, 3, 2);
#undef VALIDATE_BOND
}

TEST(RWMoleculeTest, AtomType)
{
  Molecule m;
  RWMolecule mol(m);
  using Atom = RWMolecule::AtomType;
  Atom a0 = mol.addAtom(1);
  Atom a1 = mol.addAtom(2);

  EXPECT_TRUE(a0.isValid());
  EXPECT_FALSE(Atom().isValid());
  EXPECT_FALSE(Atom(&mol, 2).isValid());

  EXPECT_EQ(&mol, a0.molecule());
  EXPECT_EQ(0, a0.index());

  EXPECT_EQ(1, a0.atomicNumber());
  EXPECT_EQ(1, mol.atomicNumber(0));
  EXPECT_EQ(2, a1.atomicNumber());
  EXPECT_EQ(2, mol.atomicNumber(1));

  a0.setPosition3d(Vector3(Real(3), Real(4), Real(5)));
  a1.setPosition3d(Vector3(Real(6), Real(7), Real(8)));

  EXPECT_EQ(Vector3(Real(3), Real(4), Real(5)), a0.position3d());
  EXPECT_EQ(Vector3(Real(3), Real(4), Real(5)), mol.atomPosition3d(0));
  EXPECT_EQ(Vector3(Real(6), Real(7), Real(8)), a1.position3d());
  EXPECT_EQ(Vector3(Real(6), Real(7), Real(8)), mol.atomPosition3d(1));

  Atom other(&mol, 0);
  EXPECT_EQ(a0, other);
  EXPECT_NE(a1, other);
}

TEST(RWMoleculeTest, BondType)
{
  Molecule m;
  RWMolecule mol(m);
  using Atom = RWMolecule::AtomType;
  using Bond = RWMolecule::BondType;
  Atom a0 = mol.addAtom(1);
  Atom a1 = mol.addAtom(2);
  Atom a2 = mol.addAtom(3);

  Bond b0 = mol.addBond(a0, a1);
  Bond b1 = mol.addBond(1, 2);
  Bond invalid = mol.addBond(0, 9);

  EXPECT_TRUE(b0.isValid());
  EXPECT_FALSE(invalid.isValid());
  EXPECT_FALSE(Bond().isValid());
  EXPECT_FALSE(Bond(&mol, 3).isValid());

  EXPECT_EQ(&mol, b0.molecule());
  EXPECT_EQ(0, b0.index());

  EXPECT_EQ(a0, b0.atom1());
  EXPECT_EQ(a2, b1.atom2());

  b1.setOrder(2);
  EXPECT_EQ(2, b1.order());
  EXPECT_EQ(2, mol.bondOrder(1));

  Bond other(&mol, 0);
  EXPECT_EQ(b0, other);
  EXPECT_NE(b1, other);
}

TEST(RWMoleculeTest, MoleculeToRWMolecule)
{
  Molecule mol;
  using Atom = Molecule::AtomType;
  using Bond = Molecule::BondType;
  Atom a0 = mol.addAtom(1);
  Atom a1 = mol.addAtom(6);
  Atom a2 = mol.addAtom(9);
  Bond b0 = mol.addBond(a0, a2);
  a1.setPosition3d(Vector3(0, 6, 9));
  b0.setOrder(3);

  RWMolecule rwmol(mol, nullptr);
  EXPECT_EQ(rwmol.atomCount(), mol.atomCount());
  EXPECT_EQ(rwmol.bondCount(), mol.bondCount());
  EXPECT_EQ(rwmol.atom(2).atomicNumber(), mol.atom(2).atomicNumber());
  EXPECT_EQ(rwmol.bond(0).order(), mol.bond(0).order());
}

namespace {

// A small molecule whose atoms are each distinguishable by every atom-indexed
// property the reorder has to carry along.
void buildDistinctAtoms(RWMolecule& mol, Index count)
{
  for (Index i = 0; i < count; ++i) {
    mol.addAtom(static_cast<unsigned char>(i + 1));
    mol.setAtomPosition3d(i, Vector3(Real(i), Real(10 * i), Real(100 * i)));
    mol.setAtomLabel(i, "atom" + std::to_string(i));
    mol.setFormalCharge(i, static_cast<signed char>(i));
  }
}

// Assert that atom @p at holds the properties originally given to atom
// @p from by buildDistinctAtoms().
void expectAtomIs(const RWMolecule& mol, Index at, Index from)
{
  EXPECT_EQ(static_cast<unsigned char>(from + 1), mol.atomicNumber(at))
    << "atom " << at;
  EXPECT_EQ(Vector3(Real(from), Real(10 * from), Real(100 * from)),
            mol.atomPosition3d(at))
    << "atom " << at;
  EXPECT_EQ("atom" + std::to_string(from), mol.atomLabel(at)) << "atom " << at;
  EXPECT_EQ(static_cast<signed char>(from), mol.formalCharge(at))
    << "atom " << at;
}

} // namespace

TEST(RWMoleculeTest, reorderAtomsIdentity)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 4);
  const int before = mol.undoStack().count();

  Array<Index> order(4);
  for (Index i = 0; i < 4; ++i)
    order[i] = i;

  EXPECT_TRUE(mol.reorderAtoms(order));
  for (Index i = 0; i < 4; ++i)
    expectAtomIs(mol, i, i);

  // Nothing moved, so nothing should be sitting on the undo stack waiting to
  // be undone.
  EXPECT_EQ(before, mol.undoStack().count());
}

TEST(RWMoleculeTest, reorderAtomsTransposition)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 4);

  Array<Index> order(4);
  order[0] = 0;
  order[1] = 3;
  order[2] = 2;
  order[3] = 1;

  ASSERT_TRUE(mol.reorderAtoms(order));
  expectAtomIs(mol, 0, 0);
  expectAtomIs(mol, 1, 3);
  expectAtomIs(mol, 2, 2);
  expectAtomIs(mol, 3, 1);
}

TEST(RWMoleculeTest, reorderAtomsMultiCycle)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 6);

  // Two disjoint 3-cycles, so a single pass of transpositions is not enough
  // unless the bookkeeping is right.
  Array<Index> order(6);
  order[0] = 2;
  order[1] = 0;
  order[2] = 1;
  order[3] = 5;
  order[4] = 3;
  order[5] = 4;

  ASSERT_TRUE(mol.reorderAtoms(order));
  for (Index i = 0; i < 6; ++i)
    expectAtomIs(mol, i, order[i]);
}

TEST(RWMoleculeTest, reorderAtomsCarriesBondsAndSelection)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 4);
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);
  mol.setAtomSelected(1, true);

  // Reverse the atoms.
  Array<Index> order(4);
  for (Index i = 0; i < 4; ++i)
    order[i] = 3 - i;
  ASSERT_TRUE(mol.reorderAtoms(order));

  // The same three bonds, with the same orders, between the same atoms --
  // which are now numbered the other way round.
  ASSERT_EQ(static_cast<Index>(3), mol.bondCount());
  EXPECT_TRUE(mol.bond(3, 2).isValid());
  EXPECT_EQ(1, mol.bond(3, 2).order());
  EXPECT_TRUE(mol.bond(2, 1).isValid());
  EXPECT_EQ(2, mol.bond(2, 1).order());
  EXPECT_TRUE(mol.bond(1, 0).isValid());
  EXPECT_EQ(3, mol.bond(1, 0).order());

  // The selected atom is still the one that was selected.
  EXPECT_TRUE(mol.atomSelected(2));
  EXPECT_FALSE(mol.atomSelected(0));
  EXPECT_FALSE(mol.atomSelected(1));
  EXPECT_FALSE(mol.atomSelected(3));
}

TEST(RWMoleculeTest, reorderAtomsKeepsUniqueIds)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 4);

  Array<Index> uids(4);
  for (Index i = 0; i < 4; ++i)
    uids[i] = mol.atomUniqueId(i);

  Array<Index> order(4);
  order[0] = 2;
  order[1] = 3;
  order[2] = 0;
  order[3] = 1;
  ASSERT_TRUE(mol.reorderAtoms(order));

  // A unique id is a handle held across edits, so it must still resolve to
  // the same atom rather than to whatever now occupies that index.
  for (Index i = 0; i < 4; ++i) {
    RWMolecule::AtomType atom = mol.atomByUniqueId(uids[order[i]]);
    ASSERT_TRUE(atom.isValid()) << "unique id for original atom " << order[i];
    EXPECT_EQ(i, atom.index()) << "original atom " << order[i];
  }
}

TEST(RWMoleculeTest, reorderAtomsUndoRedo)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 5);
  mol.addBond(0, 4, 2);

  Array<Index> order(5);
  order[0] = 4;
  order[1] = 2;
  order[2] = 0;
  order[3] = 3;
  order[4] = 1;
  ASSERT_TRUE(mol.reorderAtoms(order));

  mol.undoStack().undo();
  for (Index i = 0; i < 5; ++i)
    expectAtomIs(mol, i, i);
  EXPECT_TRUE(mol.bond(0, 4).isValid());
  EXPECT_EQ(2, mol.bond(0, 4).order());

  mol.undoStack().redo();
  for (Index i = 0; i < 5; ++i)
    expectAtomIs(mol, i, order[i]);
  EXPECT_TRUE(mol.bond(0, 2).isValid());
  EXPECT_EQ(2, mol.bond(0, 2).order());
}

TEST(RWMoleculeTest, reorderAtomsRejectsNonPermutations)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 3);
  const int before = mol.undoStack().count();

  Array<Index> tooShort(2);
  tooShort[0] = 0;
  tooShort[1] = 1;
  EXPECT_FALSE(mol.reorderAtoms(tooShort));

  Array<Index> outOfRange(3);
  outOfRange[0] = 0;
  outOfRange[1] = 1;
  outOfRange[2] = 7;
  EXPECT_FALSE(mol.reorderAtoms(outOfRange));

  Array<Index> duplicated(3);
  duplicated[0] = 2;
  duplicated[1] = 2;
  duplicated[2] = 0;
  EXPECT_FALSE(mol.reorderAtoms(duplicated));

  // A rejected order must leave the molecule and the undo stack untouched.
  for (Index i = 0; i < 3; ++i)
    expectAtomIs(mol, i, i);
  EXPECT_EQ(before, mol.undoStack().count());
}

TEST(RWMoleculeTest, reorderAtomsEmptyMolecule)
{
  Molecule m;
  RWMolecule mol(m);
  Array<Index> order(0);
  EXPECT_TRUE(mol.reorderAtoms(order));
  EXPECT_EQ(static_cast<Index>(0), mol.atomCount());
}

TEST(RWMoleculeTest, reorderAtomsCarriesResidues)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 4);

  std::string resName = "ALA";
  Index resNumber = 1;
  char chain = 'A';
  Avogadro::Core::Residue& residue = m.addResidue(resName, resNumber, chain);
  residue.addResidueAtom("N", m.atom(0));
  residue.addResidueAtom("CA", m.atom(1));
  residue.addResidueAtom("C", m.atom(2));

  // A 3-cycle over the residue's atoms, leaving the fourth atom outside it.
  Array<Index> order(4);
  order[0] = 2;
  order[1] = 0;
  order[2] = 1;
  order[3] = 3;
  ASSERT_TRUE(mol.reorderAtoms(order));

  // Each name still names the atom it was given: buildDistinctAtoms() sets
  // atomic number i + 1, so the original atom is identifiable after the move.
  const Avogadro::Core::Residue& moved = m.residue(0);
  EXPECT_EQ(1, m.atom(moved.atomIndexByName("N")).atomicNumber());
  EXPECT_EQ(2, m.atom(moved.atomIndexByName("CA")).atomicNumber());
  EXPECT_EQ(3, m.atom(moved.atomIndexByName("C")).atomicNumber());
  EXPECT_EQ(static_cast<size_t>(3), moved.atomIndices().size());

  // And undo puts the membership back where it started.
  mol.undoStack().undo();
  const Avogadro::Core::Residue& restored = m.residue(0);
  EXPECT_EQ(static_cast<Index>(0), restored.atomIndexByName("N"));
  EXPECT_EQ(static_cast<Index>(1), restored.atomIndexByName("CA"));
  EXPECT_EQ(static_cast<Index>(2), restored.atomIndexByName("C"));
}

// The occupancies and disorder labels of appended atoms are set in the same
// undo step as the atoms, and undo leaves the molecule without them.
TEST(RWMoleculeTest, appendMoleculeOccupancyDisorderUndoRedo)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 2);

  Molecule source;
  source.addAtom(6);
  source.addAtom(8);
  source.setOccupancy(1, 0.5);
  source.setDisorder(1, "A", "2");

  mol.appendMolecule(source, "Append");
  ASSERT_EQ(static_cast<Index>(4), m.atomCount());
  EXPECT_EQ(m.occupancies().size(), 4u);
  EXPECT_DOUBLE_EQ(m.occupancy(0), 1.0);
  EXPECT_DOUBLE_EQ(m.occupancy(2), 1.0);
  EXPECT_DOUBLE_EQ(m.occupancy(3), 0.5);
  EXPECT_EQ(m.disorderAssembly(3), "A");
  EXPECT_EQ(m.disorderGroup(3), "2");
  EXPECT_EQ(m.disorderGroup(0), "");

  mol.undoStack().undo();
  EXPECT_EQ(m.atomCount(), static_cast<Index>(2));
  EXPECT_TRUE(m.occupancies().empty());
  EXPECT_FALSE(m.hasDisorder());

  mol.undoStack().redo();
  EXPECT_EQ(m.atomCount(), static_cast<Index>(4));
  EXPECT_DOUBLE_EQ(m.occupancy(3), 0.5);
  EXPECT_EQ(m.disorderGroup(3), "2");
  EXPECT_EQ(m.disorderGroup(1), "");
}

// Undoing the atoms that appendMolecule() added removes the residues that
// name them; redoing the atoms has to bring the residues back, as the other
// undo commands restore what removeAtom() drops. appendMolecule() copies the
// name, id, chain, heterogen flag, secondary structure and atom names of a
// residue, not its label or custom properties.
TEST(RWMoleculeTest, appendMoleculeUndoRedoRestoresResidues)
{
  // Molecule::addResidue() takes lvalues.
  auto addResidue = [](Molecule& molecule, std::string name, Index number,
                       char chain) -> Avogadro::Core::Residue& {
    return molecule.addResidue(name, number, chain);
  };

  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 3);
  Avogadro::Core::Residue& original = addResidue(m, "GLY", 1, 'A');
  original.addResidueAtom("N", m.atom(0));
  original.addResidueAtom("CA", m.atom(1));
  m.setResidueLabel(0, "original");
  m.residueProperties().setDouble("value", 0, 42.0);

  Molecule source;
  for (unsigned char z = 6; z <= 10; ++z)
    source.addAtom(z);
  Avogadro::Core::Residue& first = addResidue(source, "ALA", 7, 'B');
  first.addResidueAtom("N", source.atom(0));
  first.addResidueAtom("CA", source.atom(1));
  first.setHeterogen(true);
  Avogadro::Core::Residue& second = addResidue(source, "SER", 8, 'C');
  second.addResidueAtom("N", source.atom(2));
  second.addResidueAtom("OG", source.atom(4));
  // The atom outside the residues is not named by any.

  mol.appendMolecule(source, "Append");
  ASSERT_EQ(static_cast<Index>(8), mol.atomCount());

  // Everything about the residues that the test compares.
  auto state = [&m]() {
    std::string text;
    for (Index r = 0; r < m.residueCount(); ++r) {
      const Avogadro::Core::Residue& residue = m.residue(r);
      text += residue.residueName() + "/" +
              std::to_string(residue.residueId()) + "/" + residue.chainId() +
              "/" + std::to_string(residue.isHeterogen()) + "/" +
              m.residueLabel(r) + "/";
      const auto value = m.residueProperties().getDouble("value", r);
      text += value ? std::to_string(*value) : "unset";
      for (Index atomIndex : residue.atomIndices()) {
        text +=
          " " + residue.atomName(atomIndex) + "=" + std::to_string(atomIndex);
      }
      text += "\n";
    }
    return text;
  };

  const std::string appended = state();
  ASSERT_EQ(static_cast<Index>(3), m.residueCount());
  EXPECT_EQ(static_cast<Index>(3), m.residue(1).atomIndexByName("N"));
  EXPECT_EQ(static_cast<Index>(7), m.residue(2).atomIndexByName("OG"));
  EXPECT_EQ("original", m.residueLabel(0));

  for (int cycle = 0; cycle < 2; ++cycle) {
    SCOPED_TRACE("cycle " + std::to_string(cycle));
    mol.undoStack().undo();
    ASSERT_EQ(static_cast<Index>(3), mol.atomCount());
    ASSERT_EQ(static_cast<Index>(1), m.residueCount());
    EXPECT_EQ("GLY", m.residue(0).residueName());
    EXPECT_EQ(static_cast<Index>(0), m.residue(0).atomIndexByName("N"));
    EXPECT_EQ(static_cast<Index>(1), m.residue(0).atomIndexByName("CA"));
    EXPECT_EQ("original", m.residueLabel(0));
    EXPECT_EQ(42.0, m.residueProperties().getDouble("value", 0));

    mol.undoStack().redo();
    ASSERT_EQ(static_cast<Index>(8), mol.atomCount());
    EXPECT_EQ(appended, state());
  }
}

// An index from before an atom was removed used to be written straight into
// a std::vector<bool> sized to the current atom count, corrupting the heap
// and crashing somewhere unrelated later. It has to be ignored instead.
TEST(RWMoleculeTest, setAtomSelectedIgnoresOutOfRangeIndices)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 5);
  mol.setAtomSelected(2, true);
  const int before = mol.undoStack().count();

  // Past the end, and the sentinel an invalid lookup returns.
  mol.setAtomSelected(5, true);
  mol.setAtomSelected(7, true);
  mol.setAtomSelected(Avogadro::MaxIndex, true);

  // The molecule is untouched and no command was pushed for a write that
  // could not land anywhere.
  EXPECT_EQ(before, mol.undoStack().count());
  EXPECT_EQ(static_cast<Index>(5), mol.atomCount());
  for (Index i = 0; i < mol.atomCount(); ++i)
    EXPECT_EQ(i == 2, mol.atomSelected(i)) << "atom " << i;

  // And the atoms themselves still hold what they were given.
  for (Index i = 0; i < 5; ++i)
    expectAtomIs(mol, i, i);
}

namespace {
std::vector<bool> selectionOf(const RWMolecule& mol)
{
  std::vector<bool> sel;
  for (Index i = 0; i < mol.atomCount(); ++i)
    sel.push_back(mol.atomSelected(i));
  return sel;
}
} // namespace

// A selection change that changes nothing must not leave an undo step behind:
// "select all" on an all-selected molecule, or a select-by-element that
// matches no atom, used to push one command per atom visited.
TEST(RWMoleculeTest, setAtomSelectedNoOpPushesNothing)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 4);
  const int count = mol.undoStack().count();
  const int index = mol.undoStack().index();

  // Deselecting atoms that are not selected.
  for (Index i = 0; i < mol.atomCount(); ++i)
    mol.setAtomSelected(i, false);

  EXPECT_EQ(count, mol.undoStack().count());
  EXPECT_EQ(index, mol.undoStack().index());
  EXPECT_EQ(std::vector<bool>(4, false), selectionOf(mol));

  // Selecting an atom, then a non-selection edit (which ends merging), then
  // selecting the same atom again: the second select is a no-op.
  mol.setAtomSelected(2, true);
  mol.setAtomicNumber(0, 8);
  const int afterEdit = mol.undoStack().count();
  mol.setAtomSelected(2, true);
  EXPECT_EQ(afterEdit, mol.undoStack().count());
  EXPECT_EQ(afterEdit, mol.undoStack().index());
}

// A real change is still exactly one undoable step, which undo and redo
// reverse and replay.
TEST(RWMoleculeTest, setAtomSelectedRealChangeUndoRedo)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 3);
  const int count = mol.undoStack().count();

  mol.setAtomSelected(1, true);
  EXPECT_EQ(count + 1, mol.undoStack().count());
  EXPECT_EQ((std::vector<bool>{ false, true, false }), selectionOf(mol));

  mol.undoStack().undo();
  EXPECT_EQ(std::vector<bool>(3, false), selectionOf(mol));
  EXPECT_EQ(count, mol.undoStack().index());
  // The atom itself was not touched by undoing the selection.
  for (Index i = 0; i < 3; ++i)
    expectAtomIs(mol, i, i);

  mol.undoStack().redo();
  EXPECT_EQ((std::vector<bool>{ false, true, false }), selectionOf(mol));
  EXPECT_EQ(count + 1, mol.undoStack().index());
}

// A batch mixing real changes and no-ops (e.g. "select all" with some atoms
// already selected) is one merged step that restores the exact prior
// selection on undo; repeating the batch adds nothing.
TEST(RWMoleculeTest, setAtomSelectedMixedBatchIsOneStep)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 5);
  mol.setAtomSelected(1, true);
  mol.setAtomSelected(3, true);
  // End the merge chain so the batch below starts a step of its own.
  mol.setAtomicNumber(0, 8);
  const int count = mol.undoStack().count();
  const std::vector<bool> before{ false, true, false, true, false };
  ASSERT_EQ(before, selectionOf(mol));

  for (Index i = 0; i < mol.atomCount(); ++i)
    mol.setAtomSelected(i, true);
  EXPECT_EQ(count + 1, mol.undoStack().count());
  EXPECT_EQ(std::vector<bool>(5, true), selectionOf(mol));

  // Selecting everything again is a pure no-op.
  mol.setAtomicNumber(0, 6);
  const int afterEdit = mol.undoStack().count();
  for (Index i = 0; i < mol.atomCount(); ++i)
    mol.setAtomSelected(i, true);
  EXPECT_EQ(afterEdit, mol.undoStack().count());

  mol.undoStack().undo(); // atomic number back to 8
  mol.undoStack().undo(); // the select-all batch
  EXPECT_EQ(before, selectionOf(mol));
  EXPECT_EQ(8, mol.atomicNumber(0));

  mol.undoStack().redo();
  EXPECT_EQ(std::vector<bool>(5, true), selectionOf(mol));
}

// Renumbering swaps atoms that are bonded to each other, which used to leave
// Graph's adjacency list naming those vertices as their own neighbors. The
// edge between them could then no longer be found, so removeEdge() returned
// without removing anything while the caller dropped the matching bond
// order -- and the molecule crashed later, in unrelated bond bookkeeping.
TEST(RWMoleculeTest, reorderThenRemoveABondedAtom)
{
  Molecule m;
  RWMolecule mol(m);

  // A central atom whose index is not first, so the renumbering has to swap
  // it with one of the atoms bonded to it.
  mol.addAtom(1, Vector3(1.0, 0.0, 0.0));
  mol.addAtom(1, Vector3(-0.333, 0.943, 0.0));
  mol.addAtom(6, Vector3(0.0, 0.0, 0.0));
  mol.addAtom(1, Vector3(-0.333, -0.471, 0.816));
  mol.addAtom(1, Vector3(-0.333, -0.471, -0.816));
  mol.addBond(2, 0, 1);
  mol.addBond(2, 1, 1);
  mol.addBond(2, 3, 1);
  mol.addBond(2, 4, 1);

  // Swap the carbon with a hydrogen it is bonded to.
  Array<Index> order(5);
  order[0] = 0;
  order[1] = 2;
  order[2] = 1;
  order[3] = 3;
  order[4] = 4;
  ASSERT_TRUE(mol.reorderAtoms(order));

  // The carbon is at index 1 now, still with four bonds, and each of them is
  // reachable from both ends.
  ASSERT_EQ(static_cast<Index>(4), mol.bondCount());
  EXPECT_EQ(static_cast<size_t>(4), mol.bonds(1).size());
  for (Index b = 0; b < mol.bondCount(); ++b) {
    const RWMolecule::BondType bond = mol.bond(b);
    EXPECT_TRUE(mol.bond(bond.atom1(), bond.atom2()).isValid())
      << "bond " << b << " cannot be found from its own atoms";
  }

  // Removing the multiply-bonded atom is what used to take it down.
  EXPECT_TRUE(mol.removeAtom(1));
  EXPECT_EQ(static_cast<Index>(4), mol.atomCount());
  EXPECT_EQ(static_cast<Index>(0), mol.bondCount());
}

namespace {
// A removed bond's unique id is tombstoned with MaxIndex and never recycled,
// so m_bondUniqueIds is allowed to be longer than the bond list. What must
// hold is that the live slots name the bonds, each exactly once: a unique id
// pointing at a bond index that does not exist is what let an undo command
// swap past the end of the bond list.
void expectUniqueIdsMatchBonds(Molecule& molecule)
{
  const Index bondCount = molecule.bondCount();
  std::vector<int> seen(bondCount, 0);
  Index live = 0;
  const Array<Index>& uids = molecule.bondUniqueIds();
  for (Index uid = 0; uid < static_cast<Index>(uids.size()); ++uid) {
    const Index index = uids[uid];
    if (index == Avogadro::MaxIndex)
      continue;
    ++live;
    ASSERT_LT(index, bondCount)
      << "unique id " << uid << " names bond " << index << ", which is not one";
    EXPECT_EQ(0, seen[index]++) << "bond " << index << " has two unique ids";
  }
  EXPECT_EQ(bondCount, live);
}
} // namespace

TEST(RWMoleculeTest, addBondOnAnAlreadyBondedPair)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);

  const RWMolecule::BondType first = mol.addBond(0, 1, 1);
  ASSERT_TRUE(first.isValid());

  // Core::Molecule::addBond() never gives a bonded pair a second bond: it
  // updates the order and returns the bond that is already there. The unique
  // id bookkeeping has to agree, or m_bondUniqueIds grows past the bond list
  // and findBondUniqueId() starts answering with an id whose bond does not
  // exist -- which is how an undo command came to swap a bond index that was
  // one past the end.
  const RWMolecule::BondType again = mol.addBond(0, 1, 2);
  EXPECT_TRUE(again.isValid());
  EXPECT_EQ(first.index(), again.index());
  EXPECT_EQ(static_cast<Index>(1), mol.bondCount());
  EXPECT_EQ(2, mol.bondOrder(first.index()));
  expectUniqueIdsMatchBonds(m);

  // The order change is undoable like any other, and undoing it does not
  // take the bond with it.
  mol.undoStack().undo();
  EXPECT_EQ(static_cast<Index>(1), mol.bondCount());
  EXPECT_EQ(1, mol.bondOrder(first.index()));

  // Undoing the original add does remove it, and redo brings it back once.
  mol.undoStack().undo();
  EXPECT_EQ(static_cast<Index>(0), mol.bondCount());
  mol.undoStack().redo();
  EXPECT_EQ(static_cast<Index>(1), mol.bondCount());
  expectUniqueIdsMatchBonds(m);
}

TEST(RWMoleculeTest, removeBondUndoAfterADuplicateAdd)
{
  // The sequence the fuzz target found: a duplicate bond used to leave a
  // unique id pointing at a bond index that did not exist, and the next
  // bond removal recorded that id. Undoing it then found the id taken,
  // skipped the re-add, and swapped bondCount() - 1 anyway.
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6);

  mol.addBond(0, 1, 1);
  mol.addBond(0, 1, 1); // already bonded
  mol.addBond(2, 3, 1);
  ASSERT_EQ(static_cast<Index>(2), mol.bondCount());

  ASSERT_TRUE(mol.removeBond(1));
  EXPECT_EQ(static_cast<Index>(1), mol.bondCount());

  mol.undoStack().undo();
  ASSERT_EQ(static_cast<Index>(2), mol.bondCount());

  // Both bonds are back where they were, and reachable from their atoms.
  EXPECT_TRUE(mol.bond(0, 1).isValid());
  EXPECT_TRUE(mol.bond(2, 3).isValid());
  expectUniqueIdsMatchBonds(m);
}

TEST(RWMoleculeTest, addAtomWithoutPositions)
{
  // RWMolecule::addAtom(num, false) routes to the unique-id overload with an
  // id one past the end, which used to be refused outright: no atom was added
  // while an AtomType was handed back saying one had been, and the undo that
  // followed removed whatever atom later took that index.
  Molecule m;
  RWMolecule mol(m);

  const RWMolecule::AtomType first = mol.addAtom(6, false);
  EXPECT_TRUE(first.isValid());
  ASSERT_EQ(static_cast<Index>(1), mol.atomCount());
  EXPECT_EQ(6, mol.atomicNumber(0));

  const RWMolecule::AtomType second = mol.addAtom(8, false);
  EXPECT_TRUE(second.isValid());
  ASSERT_EQ(static_cast<Index>(2), mol.atomCount());
  EXPECT_EQ(8, mol.atomicNumber(1));

  // Undo takes the atoms it added, and only those.
  mol.undoStack().undo();
  ASSERT_EQ(static_cast<Index>(1), mol.atomCount());
  EXPECT_EQ(6, mol.atomicNumber(0));
  mol.undoStack().redo();
  ASSERT_EQ(static_cast<Index>(2), mol.atomCount());
  EXPECT_EQ(8, mol.atomicNumber(1));
}

TEST(RWMoleculeTest, setLayerToALayerThatDoesNotExistYet)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(8);
  ASSERT_EQ(static_cast<size_t>(1), m.layer().layerCount());

  // Moving an atom to a layer that has not been created yet creates it.
  EXPECT_TRUE(mol.setLayer(1, 2));
  EXPECT_EQ(static_cast<size_t>(2), m.layer().getLayerID(1));
  EXPECT_EQ(static_cast<size_t>(3), m.layer().layerCount());
  EXPECT_EQ(static_cast<size_t>(0), m.layer().getLayerID(0));

  // Undo puts the atom back in its old layer. The layers it grew stay --
  // nothing else keyed to them was created either, and an empty layer is
  // what Add Layer leaves behind too.
  mol.undoStack().undo();
  EXPECT_EQ(static_cast<size_t>(0), m.layer().getLayerID(1));
  mol.undoStack().redo();
  EXPECT_EQ(static_cast<size_t>(2), m.layer().getLayerID(1));
}

TEST(RWMoleculeTest, undoRedoKeepsTheBondUniqueId)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  ASSERT_TRUE(mol.addBond(0, 1, 1).isValid());

  const Index uid = m.bondUniqueId(m.bond(0, 1));
  ASSERT_NE(Avogadro::MaxIndex, uid);
  ASSERT_EQ(static_cast<size_t>(1), m.bondUniqueIds().size());

  // A bond that comes back from an undo has to come back as the same bond.
  // PersistentBond and everything else holding onto one resolves through
  // bondByUniqueId(), so the tombstoned slot has to be reclaimed rather than
  // a fresh id appended -- which also kept m_bondUniqueIds growing by one on
  // every undo/redo cycle.
  for (int cycle = 0; cycle < 3; ++cycle) {
    mol.undoStack().undo();
    ASSERT_EQ(static_cast<Index>(0), mol.bondCount());
    EXPECT_FALSE(m.bondByUniqueId(uid).isValid());

    mol.undoStack().redo();
    ASSERT_EQ(static_cast<Index>(1), mol.bondCount());
    EXPECT_TRUE(m.bondByUniqueId(uid).isValid()) << "cycle " << cycle;
    EXPECT_EQ(uid, m.bondUniqueId(m.bond(0, 1))) << "cycle " << cycle;
    EXPECT_EQ(static_cast<size_t>(1), m.bondUniqueIds().size())
      << "cycle " << cycle;
    expectUniqueIdsMatchBonds(m);
  }
}

// ---------------------------------------------------------------------------
// Snapshot helper: everything a user (or anything holding an atom index or
// unique id across an edit) can observe about a molecule. Bonds are recorded
// by their atoms' unique ids rather than by bond index, since removeBond()
// and reorderAtoms() are both free to renumber bonds and atoms.
// ---------------------------------------------------------------------------

namespace {

struct AtomSnapshot
{
  unsigned char atomicNumber = 0;
  Vector3 position = Vector3::Zero();
  bool selected = false;
  std::string label;
  signed char formalCharge = 0;
  size_t layerId = 0;
  Index uniqueId = Avogadro::MaxIndex;
};

struct MoleculeSnapshot
{
  Index atomCount = 0;
  std::vector<AtomSnapshot> atoms;
  // (loUid, hiUid, order) per bond, sorted, so bond index order never matters.
  std::vector<std::tuple<Index, Index, unsigned char>> bonds;
  size_t maxLayer = 0;
  size_t activeLayer = 0;
  size_t coordinateSetCount = 0;
};

MoleculeSnapshot snapshot(RWMolecule& mol)
{
  MoleculeSnapshot s;
  s.atomCount = mol.atomCount();
  s.atoms.reserve(s.atomCount);
  for (Index i = 0; i < s.atomCount; ++i) {
    AtomSnapshot a;
    a.atomicNumber = mol.atomicNumber(i);
    a.position = mol.atomPosition3d(i);
    a.selected = mol.atomSelected(i);
    a.label = mol.atomLabel(i);
    a.formalCharge = mol.formalCharge(i);
    a.layerId = mol.layer(i);
    a.uniqueId = mol.atomUniqueId(i);
    // A unique id is only useful as a handle if it resolves back to the
    // atom it names -- check the round trip every time a snapshot is taken.
    EXPECT_TRUE(mol.atomByUniqueId(a.uniqueId).isValid())
      << "atom " << i << " unique id " << a.uniqueId << " does not resolve";
    EXPECT_EQ(i, mol.atomByUniqueId(a.uniqueId).index())
      << "atom " << i << " unique id " << a.uniqueId << " resolves elsewhere";
    s.atoms.push_back(a);
  }

  for (Index b = 0; b < mol.bondCount(); ++b) {
    std::pair<Index, Index> pair = mol.bondPair(b);
    Index uid1 = mol.atomUniqueId(pair.first);
    Index uid2 = mol.atomUniqueId(pair.second);
    if (uid1 > uid2)
      std::swap(uid1, uid2);
    s.bonds.emplace_back(uid1, uid2, mol.bondOrder(b));
  }
  std::sort(s.bonds.begin(), s.bonds.end());

  s.maxLayer = mol.molecule().layer().maxLayer();
  s.activeLayer = mol.molecule().layer().activeLayer();
  s.coordinateSetCount = mol.molecule().coordinate3dCount();
  return s;
}

::testing::AssertionResult sameMoleculeState(const char* lhsExpr,
                                             const char* rhsExpr,
                                             const MoleculeSnapshot& lhs,
                                             const MoleculeSnapshot& rhs)
{
  if (lhs.atomCount != rhs.atomCount) {
    return ::testing::AssertionFailure()
           << lhsExpr << " has " << lhs.atomCount << " atoms, " << rhsExpr
           << " has " << rhs.atomCount;
  }
  for (Index i = 0; i < lhs.atomCount; ++i) {
    const AtomSnapshot& a = lhs.atoms[i];
    const AtomSnapshot& b = rhs.atoms[i];
    if (a.atomicNumber != b.atomicNumber)
      return ::testing::AssertionFailure()
             << "atom " << i
             << " atomic number: " << static_cast<int>(a.atomicNumber) << " ("
             << lhsExpr << ") vs " << static_cast<int>(b.atomicNumber) << " ("
             << rhsExpr << ")";
    if (a.position != b.position)
      return ::testing::AssertionFailure()
             << "atom " << i << " position differs";
    if (a.selected != b.selected)
      return ::testing::AssertionFailure()
             << "atom " << i << " selected: " << a.selected << " vs "
             << b.selected;
    if (a.label != b.label)
      return ::testing::AssertionFailure()
             << "atom " << i << " label: '" << a.label << "' vs '" << b.label
             << "'";
    if (a.formalCharge != b.formalCharge)
      return ::testing::AssertionFailure()
             << "atom " << i
             << " formal charge: " << static_cast<int>(a.formalCharge) << " vs "
             << static_cast<int>(b.formalCharge);
    if (a.layerId != b.layerId)
      return ::testing::AssertionFailure()
             << "atom " << i << " layer: " << a.layerId << " vs " << b.layerId;
    if (a.uniqueId != b.uniqueId)
      return ::testing::AssertionFailure()
             << "atom " << i << " unique id: " << a.uniqueId << " vs "
             << b.uniqueId;
  }
  if (lhs.bonds != rhs.bonds) {
    return ::testing::AssertionFailure()
           << lhsExpr << " has " << lhs.bonds.size() << " bonds, " << rhsExpr
           << " has " << rhs.bonds.size()
           << " (or the (atom uid, atom uid, order) "
           << "triples differ)";
  }
  if (lhs.maxLayer != rhs.maxLayer)
    return ::testing::AssertionFailure()
           << "maxLayer: " << lhs.maxLayer << " vs " << rhs.maxLayer;
  if (lhs.activeLayer != rhs.activeLayer)
    return ::testing::AssertionFailure()
           << "activeLayer: " << lhs.activeLayer << " vs " << rhs.activeLayer;
  if (lhs.coordinateSetCount != rhs.coordinateSetCount)
    return ::testing::AssertionFailure()
           << "coordinate set count: " << lhs.coordinateSetCount << " vs "
           << rhs.coordinateSetCount;
  return ::testing::AssertionSuccess();
}

#define EXPECT_SAME_STATE(a, b) EXPECT_PRED_FORMAT2(sameMoleculeState, a, b)

} // namespace

TEST(RWMoleculeTest, snapshotRoundTripHandWrittenSequence)
{
  Molecule m;
  RWMolecule mol(m);

  mol.addAtom(6);
  mol.addAtom(6);
  mol.addAtom(8);
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 2);
  mol.setAtomLabel(2, "carbonyl O");
  mol.setAtomSelected(1, true);
  // Create a second layer up front: layer creation itself is not part of what
  // undo reverts (setLayerToALayerThatDoesNotExistYet above documents this),
  // so it has to already exist before `start` is captured for setLayer()
  // below to round-trip cleanly.
  mol.setLayer(0, 1);
  mol.setLayer(0, 0);

  const MoleculeSnapshot start = snapshot(mol);
  const int startIndex = mol.undoStack().index();

  // One of each kind of edit the brief asks for, in one pass: addAtom,
  // addBond, setAtomPosition3d, setAtomicNumber, setBondOrder,
  // setAtomSelected, setLayer, removeBond, removeAtom and reorderAtoms
  // (the closest thing RWMolecule has to a public "swap" primitive).
  mol.addAtom(1);
  mol.addBond(0, 3, 1);
  mol.setAtomPosition3d(3, Vector3(Real(1), Real(2), Real(3)));
  mol.setAtomicNumber(2, 7);
  mol.setBondOrder(1, 1);
  mol.setAtomSelected(0, true);
  mol.setAtomSelected(1, false);
  mol.setLayer(3, 1); // layer 1 already exists, so this fully round-trips
  ASSERT_TRUE(mol.removeBond(0, 3));
  ASSERT_TRUE(mol.removeAtom(3));
  Array<Index> order(3);
  order[0] = 2;
  order[1] = 0;
  order[2] = 1;
  ASSERT_TRUE(mol.reorderAtoms(order));

  const MoleculeSnapshot end = snapshot(mol);
  const int endIndex = mol.undoStack().index();
  ASSERT_GT(endIndex, startIndex);

  while (mol.undoStack().index() > startIndex)
    mol.undoStack().undo();
  EXPECT_SAME_STATE(start, snapshot(mol));

  while (mol.undoStack().index() < endIndex)
    mol.undoStack().redo();
  EXPECT_SAME_STATE(end, snapshot(mol));
}

// RemoveAtomCommand (rwmolecule_undo.h) only ever stashes the removed atom's
// atomic number, position and bonds before calling Molecule::removeAtom() --
// see its constructor and redo(). Nothing captures the label or selection
// state, so undo() re-adds a bare atom (via addAtom(number, position, uid))
// and never restores either.
TEST(RWMoleculeTest, removeAtomWithBondsSelectionAndLabelUndoRedo)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(7);
  mol.addAtom(8);
  mol.addAtom(9);
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(1, 3, 1);
  mol.setAtomSelected(1, true);
  mol.setAtomLabel(1, "central");
  mol.setFormalCharge(1, -1);

  const MoleculeSnapshot before = snapshot(mol);
  const int beforeIndex = mol.undoStack().index();

  ASSERT_TRUE(mol.removeAtom(1));
  EXPECT_EQ(static_cast<Index>(3), mol.atomCount());
  EXPECT_EQ(static_cast<Index>(0), mol.bondCount());

  const MoleculeSnapshot after = snapshot(mol);

  mol.undoStack().undo();
  EXPECT_EQ(beforeIndex, mol.undoStack().index());
  EXPECT_EQ(static_cast<Index>(4), mol.atomCount());
  EXPECT_EQ(static_cast<Index>(3), mol.bondCount());
  // RemoveAtomCommand restores the atom's captured state, so undo must
  // reproduce the snapshot exactly: label, selection and formal charge
  // included. removeAtomUndoRestoresEveryOptionalPerAtomField below covers
  // the fields the snapshot doesn't.
  EXPECT_SAME_STATE(before, snapshot(mol));

  mol.undoStack().redo();
  EXPECT_SAME_STATE(after, snapshot(mol));
}

// RemoveAtomCommand (rwmolecule_undo.h) must capture every per-atom optional
// value molecule.h exposes -- not just what the snapshot helper above already
// covers (label, selection, formal charge) -- and restore each once the atom
// is back at its index: color, isotope, hybridization, 2D position and
// frozen-atom state too. Calculated results (partial charges, force vectors)
// are not restored: removeAtom() clears them for every atom on purpose, since
// they describe a molecule that no longer exists once an atom is gone.
TEST(RWMoleculeTest, removeAtomUndoRestoresEveryOptionalPerAtomField)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6); // atom 0: kept, never given any of these values
  mol.addAtom(7); // atom 1: removed and restored

  mol.setAtomSelected(1, true);
  mol.setAtomLabel(1, "central");
  mol.setFormalCharge(1, -1);
  m.setColor(1, Avogadro::Vector3ub(10, 20, 30));
  m.setIsotope(1, 15);
  m.setHybridization(1, Avogadro::Core::SP3);
  m.setAtomPosition2d(1, Avogadro::Vector2(Real(4), Real(5)));
  m.setForceVector(1, Vector3(Real(1), Real(2), Real(3)));
  m.setFrozenAtomAxis(1, 0, true);
  m.setFrozenAtomAxis(1, 2, true);
  // Axis 1 is deliberately left unfrozen, so a restore that just copied
  // "frozen" for the whole atom rather than per axis would be caught too.

  ASSERT_TRUE(mol.removeAtom(1));
  mol.undoStack().undo();

  ASSERT_EQ(static_cast<Index>(2), mol.atomCount());
  EXPECT_TRUE(m.atomSelected(1));
  EXPECT_EQ("central", m.atomLabel(1));
  EXPECT_EQ(static_cast<signed char>(-1), m.formalCharge(1));
  EXPECT_EQ(Avogadro::Vector3ub(10, 20, 30), m.color(1));
  EXPECT_EQ(static_cast<unsigned short>(15), m.isotope(1));
  EXPECT_EQ(Avogadro::Core::SP3, m.hybridization(1));
  EXPECT_EQ(Avogadro::Vector2(Real(4), Real(5)), m.atomPosition2d(1));
  // Cleared for every atom by the removal, and not partially restored.
  EXPECT_TRUE(m.forceVectors().empty());
  EXPECT_TRUE(m.frozenAtomAxis(1, 0));
  EXPECT_FALSE(m.frozenAtomAxis(1, 1));
  EXPECT_TRUE(m.frozenAtomAxis(1, 2));

  // Atom 0 never had any of these set either, and restoring atom 1's values
  // must not have manufactured entries for it.
  EXPECT_EQ("", m.atomLabel(0));
  EXPECT_FALSE(m.atomSelected(0));
  EXPECT_EQ(static_cast<signed char>(0), m.formalCharge(0));
  EXPECT_EQ(static_cast<unsigned short>(0), m.isotope(0));
  EXPECT_EQ(Avogadro::Core::HybridizationUnknown, m.hybridization(0));
  EXPECT_EQ(Avogadro::Vector2::Zero(), m.atomPosition2d(0));
  EXPECT_FALSE(m.frozenAtomAxis(0, 0));

  // redo() re-applies the removal (redo() re-captures from the just-restored
  // atom before removing it again), and a second undo() must restore
  // everything again from that fresh capture -- not just the first time.
  mol.undoStack().redo();
  ASSERT_EQ(static_cast<Index>(1), mol.atomCount());
  mol.undoStack().undo();

  ASSERT_EQ(static_cast<Index>(2), mol.atomCount());
  EXPECT_TRUE(m.atomSelected(1));
  EXPECT_EQ("central", m.atomLabel(1));
  EXPECT_EQ(Avogadro::Vector3ub(10, 20, 30), m.color(1));
}

// An atom that never had any of these optional values set must not gain any
// after a remove/undo round trip -- the arrays stay exactly as short (empty,
// here) as they started. RemoveAtomCommand::undo() guards each restore on
// whether the atom actually had the value, since the setters below would
// otherwise grow the whole array to atomCount() on first write, handing
// every other atom an explicit default entry it never had either.
TEST(RWMoleculeTest, removeAtomUndoWithNoOptionalValuesDoesNotGrowArrays)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);

  ASSERT_TRUE(mol.removeAtom(0));
  mol.undoStack().undo();

  ASSERT_EQ(static_cast<Index>(1), mol.atomCount());
  EXPECT_TRUE(m.atomLabels().empty());
  EXPECT_TRUE(m.formalCharges().empty());
  EXPECT_TRUE(m.colors().empty());
  EXPECT_TRUE(m.isotopes().empty());
  EXPECT_TRUE(m.hybridizations().empty());
  EXPECT_TRUE(m.atomPositions2d().empty());
  EXPECT_TRUE(m.forceVectors().empty());
  EXPECT_EQ(static_cast<Eigen::Index>(0), m.frozenAtomMask().rows());
}

TEST(RWMoleculeTest, removeLastAtomUndoRedo)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(7);
  mol.addAtom(8);
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 2);
  mol.setAtomPosition3d(2, Vector3(Real(4), Real(5), Real(6)));

  const MoleculeSnapshot before = snapshot(mol);

  ASSERT_TRUE(mol.removeAtom(2)); // already the last atom: no swap needed
  EXPECT_EQ(static_cast<Index>(2), mol.atomCount());
  EXPECT_EQ(static_cast<Index>(1), mol.bondCount());

  const MoleculeSnapshot after = snapshot(mol);

  mol.undoStack().undo();
  EXPECT_SAME_STATE(before, snapshot(mol));

  mol.undoStack().redo();
  EXPECT_SAME_STATE(after, snapshot(mol));
}

// After undoing the removal of an atom in the middle of the index range, the
// bond graph, bondPairs() and every atom's unique id have to agree with each
// other again -- this is the scenario rwmolecule_unique_id_desync.md and the
// fuzz target (fuzz-rwmolecule.cpp) were written against.
TEST(RWMoleculeTest, consistencyAfterUndoOfMiddleAtomRemoval)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 5; ++i)
    mol.addAtom(static_cast<unsigned char>(6 + i));
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 1);
  mol.addBond(2, 3, 1);
  mol.addBond(3, 4, 1);
  mol.addBond(0, 4, 1);

  const MoleculeSnapshot before = snapshot(mol);

  ASSERT_TRUE(mol.removeAtom(2)); // a middle atom, with two bonds
  mol.undoStack().undo();

  EXPECT_SAME_STATE(before, snapshot(mol));
  expectUniqueIdsMatchBonds(m);

  // Every unique id round-trips to the atom that names it...
  for (Index i = 0; i < mol.atomCount(); ++i)
    EXPECT_EQ(i, mol.atomByUniqueId(mol.atomUniqueId(i)).index())
      << "atom " << i;

  // ...and bondPairs() agrees with the bond graph from both ends.
  const Array<std::pair<Index, Index>>& pairs = mol.bondPairs();
  ASSERT_EQ(mol.bondCount(), static_cast<Index>(pairs.size()));
  for (Index b = 0; b < mol.bondCount(); ++b) {
    EXPECT_TRUE(mol.bond(pairs[b].first, pairs[b].second).isValid())
      << "bond " << b << " not reachable from its own bondPairs() entry";
    EXPECT_TRUE(mol.bond(b).atom1().isValid() && mol.bond(b).atom2().isValid())
      << "bond " << b;
  }
}

// A seeded random walk of ~300 operations, checked at regular checkpoints and
// at the very start and end, jumping around with QUndoStack::setIndex()
// rather than only ever stepping one at a time.
TEST(RWMoleculeTest, randomSequenceUndoRedoRoundTrip)
{
  Molecule m;
  RWMolecule mol(m);

  std::mt19937 rng(20260922u);
  std::uniform_int_distribution<int> opPick(0, 8);
  std::uniform_int_distribution<int> elementPick(1, 30);
  std::uniform_int_distribution<int> orderPick(1, 3);
  std::uniform_int_distribution<int> coordPick(-5, 5);

  std::vector<int> checkpointIndex;
  std::vector<MoleculeSnapshot> checkpointSnapshot;
  auto checkpoint = [&]() {
    // QUndoStack never merges into the command at the clean index, so the
    // next mergeable edit can't change the state recorded here.
    mol.undoStack().setClean();
    checkpointIndex.push_back(mol.undoStack().index());
    checkpointSnapshot.push_back(snapshot(mol));
  };
  checkpoint(); // index 0: the empty molecule

  for (int step = 0; step < 300; ++step) {
    const Index atomCount = mol.atomCount();
    const Index bondCount = mol.bondCount();
    switch (opPick(rng)) {
      case 0:
      case 1: // addAtom is weighted higher so the molecule tends to grow
        mol.addAtom(static_cast<unsigned char>(elementPick(rng)));
        break;
      case 2:
        if (atomCount >= 2) {
          std::uniform_int_distribution<Index> pick(0, atomCount - 1);
          Index a = pick(rng), b = pick(rng);
          if (a != b)
            mol.addBond(a, b, static_cast<unsigned char>(orderPick(rng)));
        }
        break;
      case 3:
        if (atomCount > 0) {
          std::uniform_int_distribution<Index> pick(0, atomCount - 1);
          mol.removeAtom(pick(rng));
        }
        break;
      case 4:
        if (bondCount > 0) {
          std::uniform_int_distribution<Index> pick(0, bondCount - 1);
          mol.removeBond(pick(rng));
        }
        break;
      case 5:
        if (atomCount > 0) {
          std::uniform_int_distribution<Index> pick(0, atomCount - 1);
          mol.setAtomSelected(pick(rng), (rng() & 1) != 0);
        }
        break;
      case 6:
        if (atomCount > 0) {
          std::uniform_int_distribution<Index> pick(0, atomCount - 1);
          mol.setAtomPosition3d(pick(rng), Vector3(Real(coordPick(rng)),
                                                   Real(coordPick(rng)),
                                                   Real(coordPick(rng))));
        }
        break;
      case 7:
        if (bondCount > 0) {
          std::uniform_int_distribution<Index> pick(0, bondCount - 1);
          mol.setBondOrder(pick(rng),
                           static_cast<unsigned char>(orderPick(rng)));
        }
        break;
      case 8:
      default:
        if (atomCount >= 2) {
          Array<Index> order(atomCount);
          for (Index i = 0; i < atomCount; ++i)
            order[i] = i;
          std::shuffle(order.begin(), order.end(), rng);
          mol.reorderAtoms(order);
        }
        break;
    }
    if ((step + 1) % 30 == 0)
      checkpoint();
  }
  checkpoint(); // the final state

  // Jump to a few checkpoints out of sequence: exercises setIndex() picking
  // its own path of undo()/redo() calls, not just single steps.
  const std::vector<size_t> toVisit = { checkpointIndex.size() / 2, 1,
                                        checkpointIndex.size() - 1, 0 };
  for (size_t c : toVisit) {
    mol.undoStack().setIndex(checkpointIndex[c]);
    EXPECT_SAME_STATE(checkpointSnapshot[c], snapshot(mol))
      << "checkpoint " << c;
  }

  // Undo the entire stack one command at a time and land back on the start.
  while (mol.undoStack().canUndo())
    mol.undoStack().undo();
  EXPECT_SAME_STATE(checkpointSnapshot.front(), snapshot(mol));

  // Redo the entire stack and land back on the end.
  while (mol.undoStack().canRedo())
    mol.undoStack().redo();
  EXPECT_SAME_STATE(checkpointSnapshot.back(), snapshot(mol));
}

// ---------------------------------------------------------------------------
// Shadow-model test with undo and redo. randomSequenceUndoRedoRoundTrip above
// compares a handful of properties at checkpoints; this keeps a plain shadow
// of every atom and bond (tests/core/shadowmolecule.h), snapshots it after
// each edit keyed by the undo stack's index, and after every undo, redo or
// jump checks that the molecule matches the snapshot for the index it landed
// on, property by property, atom by atom. Atoms and bonds are matched by the
// unique ids RWMolecule hands out, so a value on the wrong atom and a unique
// id on the wrong atom are both caught.
//
// Calculated results (forces, partial charges) are not compared: removing or
// adding an atom discards them by design, and undo does not bring them back.
// The order in which a removed atom's bonds are listed afterwards is
// unspecified, so bonds are matched by their endpoints' unique ids.
//
// Everything else is compared exactly after every undo, redo and jump:
// removing an atom or bond and undoing it restores the custom atom and bond
// properties, the bond label, the atom's position in every coordinate set,
// the constraints and scan coordinates that named the atom, and the residues
// (decision R4; plan sections 4.4 and 4.6). RWMolecule has no undoable API for
// constraints, scan coordinates, custom properties, coordinate sets or
// residues, so the test pushes commands of its own (SetExtrasCommand,
// AddResidueCommand), which makes them part of each undo state.
// ---------------------------------------------------------------------------

namespace {

using ShadowModel::Model;

// Adds a residue (with an optional label and custom property) on redo and
// removes it again on undo. RWMolecule::addResidue() is not undoable yet.
class AddResidueCommand : public QUndoCommand
{
public:
  AddResidueCommand(Molecule& m, const Avogadro::Core::Residue& residue,
                    const std::string& label, std::optional<double> property)
    : m_molecule(m), m_residue(residue), m_label(label), m_property(property)
  {
  }

  void redo() override
  {
    Avogadro::Core::Residue copy(m_residue);
    m_molecule.addResidue(copy);
    const Index index = m_molecule.residueCount() - 1;
    if (!m_label.empty())
      m_molecule.setResidueLabel(index, m_label);
    if (m_property) {
      m_molecule.residueProperties().setDouble(
        ShadowModel::kResidueDoubleProperty, index, *m_property);
    }
  }

  void undo() override
  {
    m_molecule.removeResidue(m_molecule.residueCount() - 1);
  }

private:
  Molecule& m_molecule;
  Avogadro::Core::Residue m_residue;
  std::string m_label;
  std::optional<double> m_property;
};

// What RWMolecule has no undoable edit for: constraints, scan coordinates,
// custom atom and bond properties and coordinate sets. An edit made on the
// molecule directly is wrapped in a SetExtrasCommand holding all of them
// before and after, so that it is part of the undo history. The molecule is
// in the same state each time the command is redone or undone, so storing the
// whole of each is exact.
struct Extras
{
  std::vector<Avogadro::Core::Constraint> constraints;
  std::vector<Avogadro::Core::Constraint> scanCoordinates;
  Avogadro::Core::PropertyMap atomProperties;
  Avogadro::Core::PropertyMap bondProperties;
  std::vector<Array<Vector3>> coordinateSets;
};

Extras captureExtras(Molecule& m)
{
  Extras extras;
  extras.constraints = m.constraints();
  extras.scanCoordinates = m.scanCoordinates();
  extras.atomProperties = m.atomProperties();
  extras.bondProperties = m.bondProperties();
  for (size_t i = 0; i < m.coordinate3dCount(); ++i)
    extras.coordinateSets.push_back(m.coordinate3dRef(i));
  return extras;
}

void applyExtras(Molecule& m, const Extras& extras)
{
  m.constraints() = extras.constraints;
  m.setScanCoordinates(extras.scanCoordinates);
  m.atomProperties() = extras.atomProperties;
  m.bondProperties() = extras.bondProperties;
  m.clearCoordinate3d();
  for (size_t i = 0; i < extras.coordinateSets.size(); ++i)
    m.setCoordinate3d(extras.coordinateSets[i], i);
}

class SetExtrasCommand : public QUndoCommand
{
public:
  SetExtrasCommand(Molecule& m, Extras before, Extras after)
    : m_molecule(m), m_before(std::move(before)), m_after(std::move(after))
  {
  }

  void redo() override { applyExtras(m_molecule, m_after); }
  void undo() override { applyExtras(m_molecule, m_before); }

private:
  Molecule& m_molecule;
  Extras m_before;
  Extras m_after;
};

std::string compareWithShadow(RWMolecule& mol, Model expected)
{
  std::string error = ShadowModel::verify(mol.molecule(), expected, false);
  if (!error.empty())
    return error;

  std::ostringstream out;
  for (Index i = 0; i < expected.atomCount(); ++i) {
    const Index id = expected.atoms[i].id;
    if (mol.atomUniqueId(i) != id) {
      out << "atom index " << i << ": expected unique id " << id << " got "
          << mol.atomUniqueId(i);
      return out.str();
    }
    if (mol.atomByUniqueId(id).index() != i) {
      out << "atom unique id " << id << " resolves to index "
          << mol.atomByUniqueId(id).index() << ", expected " << i;
      return out.str();
    }
  }
  for (Index b = 0; b < expected.bondCount(); ++b) {
    const Index id = expected.bonds[b].id;
    if (mol.bondUniqueId(b) != id) {
      out << "bond index " << b << ": expected unique id " << id << " got "
          << mol.bondUniqueId(b);
      return out.str();
    }
    if (mol.bondByUniqueId(id).index() != b) {
      out << "bond unique id " << id << " resolves to index "
          << mol.bondByUniqueId(id).index() << ", expected " << b;
      return out.str();
    }
  }
  return std::string();
}

} // namespace

TEST(RWMoleculeTest, shadowModelSurvivesUndoRedo)
{
  const unsigned seeds = ShadowModel::seedCount(8);
  for (unsigned seed = 1; seed <= seeds; ++seed) {
    Molecule m;
    RWMolecule mol(m);
    std::mt19937 rng(seed * 104729u);
    auto pickInt = [&rng](int lo, int hi) {
      return std::uniform_int_distribution<int>(lo, hi)(rng);
    };
    auto chance = [&pickInt](int percent) { return pickInt(0, 99) < percent; };
    auto pickIndex = [&pickInt](Index count) {
      return static_cast<Index>(pickInt(0, static_cast<int>(count) - 1));
    };
    auto pickVector = [&pickInt]() {
      return Vector3(Real(pickInt(-50, 50)), Real(pickInt(-50, 50)),
                     Real(pickInt(-50, 50)));
    };

    Model model;
    // states[k] is the shadow after k commands have been applied.
    std::vector<Model> states{ model };
    const char* op = "start";
    int step = 0;
    std::string recent; // the last few operations, for a failure message

    auto check = [&](const char* what, const Model& expected) {
      const std::string entry = std::to_string(step) + ":" + op + ";";
      if (recent.compare(std::max<size_t>(recent.size(), entry.size()) -
                           entry.size(),
                         std::string::npos, entry) != 0)
        recent += " " + entry;
      if (recent.size() > 500)
        recent.erase(0, recent.size() - 500);
      const std::string error = compareWithShadow(mol, expected);
      if (error.empty())
        return true;
      ADD_FAILURE() << "seed " << seed << ", step " << step << ", op " << op
                    << " [" << what << ", undo index "
                    << mol.undoStack().index() << "]: " << error
                    << "\n  recent operations:" << recent;
      return false;
    };
    // Distinct atom indices, MaxIndex for the unused references.
    auto pickAtoms = [&](Index count, int fewest, int most) {
      std::array<Index, 4> atoms = { Avogadro::MaxIndex, Avogadro::MaxIndex,
                                     Avogadro::MaxIndex, Avogadro::MaxIndex };
      const int wanted =
        std::min<int>(pickInt(fewest, most), static_cast<int>(count));
      for (int k = 0; k < wanted; ++k) {
        Index index = pickIndex(count);
        while (std::find(atoms.begin(), atoms.end(), index) != atoms.end())
          index = (index + 1) % count;
        atoms[static_cast<size_t>(k)] = index;
      }
      return atoms;
    };
    auto atIndex = [&]() {
      return static_cast<size_t>(mol.undoStack().index());
    };
    // An edit made on the molecule directly is undone and redone by a command
    // holding what the molecule had before and has now.
    auto pushExtras = [&](const Extras& before) {
      Extras after = captureExtras(m);
      applyExtras(m, before);
      mol.undoStack().push(new SetExtrasCommand(m, before, std::move(after)));
    };
    // Every undo index, one command at a time, down and back up.
    auto walkWholeStack = [&]() {
      while (mol.undoStack().canUndo()) {
        mol.undoStack().undo();
        if (!check("undo", states[atIndex()]))
          return false;
      }
      while (mol.undoStack().canRedo()) {
        mol.undoStack().redo();
        if (!check("redo", states[atIndex()]))
          return false;
      }
      return true;
    };

    for (step = 0; step < 2000; ++step) {
      const Index n = mol.atomCount();
      const Index bonds = mol.bondCount();
      int pick = pickInt(0, 99);
      // Navigation, about a fifth of the steps.
      if (pick < 20) {
        if (pick < 6 && mol.undoStack().canUndo()) {
          op = "undo";
          mol.undoStack().undo();
        } else if (pick < 12 && mol.undoStack().canRedo()) {
          op = "redo";
          mol.undoStack().redo();
        } else if (pick < 19) {
          op = "setIndex";
          mol.undoStack().setIndex(pickInt(0, mol.undoStack().count()));
        } else {
          op = "undo all, redo all";
          if (!walkWholeStack())
            return;
          model = states[atIndex()];
          continue;
        }
        if (!check("after navigating", states[atIndex()]))
          return;
        // Edits carry on from wherever the stack now stands.
        model = states[atIndex()];
        continue;
      }

      // The edits. A new edit discards whatever could still be redone.
      pick = pickInt(0, 17);
      // Constraints, scan coordinates, residues, custom properties and
      // coordinate sets, which RWMolecule has no undoable edits for.
      if (chance(18))
        pick = pickInt(18, 24);
      // 13 is setOccupancy(), and half of those are setDisorder() instead.
      // setIsotope() is left out: it has no case here.
      if (pick == 13 && chance(50))
        pick = 25;
      if (n == 0 && pick != 0 && pick != 1)
        pick = 0;
      if ((pick == 2 || pick == 3) && (n < 2 || (pick == 3 && bonds == 0)))
        pick = 0;
      if ((pick == 4 || pick == 5) && bonds == 0)
        pick = 0;
      if (pick == 17 && (n < 2 || bonds == 0))
        pick = 0;
      if (pick >= 18 && n < 2)
        pick = 0;
      if (pick == 23 && bonds == 0)
        pick = 0;
      if (pick == 18 && model.constraints.size() >= 6)
        pick = 19;
      if (pick == 19 && model.constraints.empty())
        pick = 18;
      if (pick == 21 && model.residues.size() >= 4)
        pick = 20;

      switch (pick) {
        case 0:
        case 1: {
          // Kept small, so that removals land on index 0, the last atom and
          // an emptied molecule.
          if (n >= 9) {
            op = "removeAtom (instead of adding)";
            mol.removeAtom(0);
            model.removeAtom(0);
            // The order the removal leaves the bonds in is its own.
            model.syncBondOrder(mol.molecule());
            break;
          }
          const auto z = static_cast<unsigned char>(pickInt(1, 10));
          if (pick == 0) {
            op = "addAtom";
            mol.addAtom(z);
            model.addAtom(z);
          } else {
            op = "addAtom(position)";
            const Vector3 p = pickVector();
            // The position goes into the coordinate sets that have an entry
            // for every atom, and only if the positions did too.
            const bool covered = mol.molecule().atomPositions3d().size() == n;
            std::vector<bool> fullFrames(model.frameCount);
            for (size_t f = 0; f < model.frameCount; ++f)
              fullFrames[f] = mol.molecule().coordinate3dRef(f).size() == n;
            mol.addAtom(z, p);
            model.addAtom(z, &p, covered, fullFrames);
            model.atoms.back().position3d = p;
          }
          model.atoms.back().id = mol.atomUniqueId(mol.atomCount() - 1);
          break;
        }
        case 2: {
          op = "addBond";
          const Index a = pickIndex(n);
          Index b = pickIndex(n);
          if (a == b)
            b = (a + 1) % n;
          const auto order = static_cast<unsigned char>(pickInt(1, 3));
          const Index count = mol.bondCount();
          mol.addBond(a, b, order);
          model.addBond(a, b, order);
          if (mol.bondCount() != count)
            model.bonds.back().id = mol.bondUniqueId(mol.bondCount() - 1);
          break;
        }
        case 3: {
          op = "removeAtom";
          const Index i = chance(30) ? n - 1 : pickIndex(n);
          mol.removeAtom(i);
          model.removeAtom(i);
          const std::string error = model.syncBondOrder(mol.molecule());
          if (!error.empty()) {
            ADD_FAILURE() << "seed " << seed << ", step " << step
                          << ", op removeAtom(" << i << "): " << error;
            return;
          }
          break;
        }
        case 4: {
          op = "removeBond";
          const Index i = pickIndex(bonds);
          mol.removeBond(i);
          model.removeBond(i);
          break;
        }
        case 5: {
          op = "setBondOrder";
          const Index i = pickIndex(bonds);
          const auto order = static_cast<unsigned char>(pickInt(1, 3));
          mol.setBondOrder(i, order);
          model.bonds[i].order = order;
          break;
        }
        case 17: {
          // Includes self-bonds, out-of-range atoms and pairs another bond
          // already joins; those are refused without an undo command.
          op = "setBondPair";
          const Index i = pickIndex(bonds);
          Index a = pickIndex(n);
          Index b = pickIndex(n);
          if (chance(10))
            b = a;
          else if (chance(10))
            b = n + pickIndex(3);
          else if (chance(15)) {
            const auto existing = mol.bondPair(pickIndex(bonds));
            a = existing.first;
            b = existing.second;
          }
          if (chance(50))
            std::swap(a, b);
          bool expected = a != b && a < n && b < n;
          if (expected) {
            const Index ida = model.atoms[a].id;
            const Index idb = model.atoms[b].id;
            for (size_t k = 0; k < model.bonds.size(); ++k) {
              const auto& bond = model.bonds[k];
              const bool sameAtoms = (bond.atomA == ida && bond.atomB == idb) ||
                                     (bond.atomA == idb && bond.atomB == ida);
              if (sameAtoms && k != i)
                expected = false;
            }
          }
          const bool accepted = mol.setBondPair(i, std::make_pair(a, b));
          if (accepted != expected) {
            ADD_FAILURE() << "seed " << seed << ", step " << step
                          << ": setBondPair(" << i << ", " << a << ", " << b
                          << ") returned " << accepted << ", expected "
                          << expected;
            return;
          }
          if (expected) {
            model.bonds[i].atomA = model.atoms[a].id;
            model.bonds[i].atomB = model.atoms[b].id;
          }
          break;
        }
        case 6: {
          op = "setBondLabel";
          const Index i = bonds == 0 ? 0 : pickIndex(bonds);
          if (bonds == 0)
            break;
          const std::string label = "b" + std::to_string(step);
          mol.setBondLabel(i, label);
          model.bonds[i].label = label;
          break;
        }
        case 7: {
          op = "setAtomicNumber";
          const Index i = pickIndex(n);
          const auto z = static_cast<unsigned char>(pickInt(1, 10));
          mol.setAtomicNumber(i, z);
          model.atoms[i].atomicNumber = z;
          model.atoms[i].color.reset(); // setAtomicNumber() resets the color
          break;
        }
        case 8: {
          op = "setAtomPosition3d";
          const Index i = pickIndex(n);
          const Vector3 p = pickVector();
          mol.setAtomPosition3d(i, p);
          model.atoms[i].position3d = p;
          break;
        }
        case 9: {
          op = "setAtomLabel";
          const Index i = pickIndex(n);
          const std::string label = "a" + std::to_string(step);
          mol.setAtomLabel(i, label);
          model.atoms[i].label = label;
          break;
        }
        case 10: {
          op = "setAtomSelected";
          const Index i = pickIndex(n);
          const bool selected = chance(50);
          mol.setAtomSelected(i, selected);
          model.atoms[i].selected = selected;
          break;
        }
        case 11: {
          op = "setHybridization";
          const Index i = pickIndex(n);
          const auto hyb =
            static_cast<Avogadro::Core::AtomHybridization>(pickInt(-6, 6));
          mol.setHybridization(i, hyb);
          model.atoms[i].hybridization = hyb;
          break;
        }
        case 12: {
          op = "setFormalCharge";
          const Index i = pickIndex(n);
          const auto charge = static_cast<signed char>(pickInt(-3, 3));
          mol.setFormalCharge(i, charge);
          model.atoms[i].formalCharge = charge;
          break;
        }
        case 13: {
          op = "setOccupancy";
          const Index i = pickIndex(n);
          const double occupancy = 0.25 * pickInt(0, 4);
          mol.setOccupancy(i, occupancy);
          model.atoms[i].occupancy = occupancy;
          break;
        }
        case 25: {
          op = "setDisorder";
          // "" is the implicit assembly and an ordered atom
          static const char* const pool[] = { "", "1", "2", "-1", "A", "B" };
          const Index i = pickIndex(n);
          const std::string assembly = pool[pickInt(0, 5)];
          const std::string group = pool[pickInt(0, 5)];
          mol.setDisorder(i, assembly, group);
          model.atoms[i].disorderAssembly = assembly;
          model.atoms[i].disorderGroup = group;
          break;
        }
        case 14: {
          op = "setColor";
          const Index i = pickIndex(n);
          const Avogadro::Vector3ub c(pickInt(0, 255), pickInt(0, 255),
                                      pickInt(0, 255));
          mol.setColor(i, c);
          model.atoms[i].color = c;
          break;
        }
        case 15: {
          op = "setLayer";
          const Index i = pickIndex(n);
          const auto layer = static_cast<size_t>(pickInt(0, 2));
          mol.setLayer(i, layer);
          model.atoms[i].layer = layer;
          break;
        }
        case 18: {
          op = "addConstraint";
          const Extras before = captureExtras(m);
          const std::array<Index, 4> atoms = pickAtoms(n, 2, 4);
          const double value = pickInt(1, 180);
          m.addConstraint(value, atoms[0], atoms[1], atoms[2], atoms[3]);
          model.addConstraint(value, atoms);
          pushExtras(before);
          break;
        }
        case 19: {
          op = "removeConstraint";
          const Extras before = captureExtras(m);
          std::array<Index, 4> atoms =
            model.indicesOf(model.constraints[pickIndex(
              static_cast<Index>(model.constraints.size()))]);
          if (chance(50)) {
            size_t used = 0;
            while (used < 4 && atoms[used] != Avogadro::MaxIndex)
              ++used;
            std::reverse(atoms.begin(), atoms.begin() + used);
          }
          m.removeConstraint(atoms[0], atoms[1], atoms[2], atoms[3]);
          model.removeConstraint(atoms);
          pushExtras(before);
          break;
        }
        case 20: {
          op = "setScanCoordinates";
          const Extras before = captureExtras(m);
          std::vector<std::array<Index, 4>> coordinates;
          std::vector<Avogadro::Core::Constraint> constraints;
          const int count = pickInt(0, 3);
          for (int i = 0; i < count; ++i) {
            const std::array<Index, 4> atoms = pickAtoms(n, 2, 4);
            coordinates.push_back(atoms);
            constraints.emplace_back(atoms[0], atoms[1], atoms[2], atoms[3]);
          }
          m.setScanCoordinates(constraints);
          model.setScanCoordinates(coordinates);
          pushExtras(before);
          break;
        }
        case 22: {
          op = "atomProperties";
          const Extras before = captureExtras(m);
          const Index i = pickIndex(n);
          const double d = pickInt(1, 99);
          m.atomProperties().setDouble(ShadowModel::kAtomDoubleProperty, i, d);
          model.atoms[i].doubleProperty = d;
          if (chance(50)) {
            const std::string text = "p" + std::to_string(step);
            m.atomProperties().setString(ShadowModel::kAtomStringProperty, i,
                                         text);
            model.atoms[i].stringProperty = text;
          }
          pushExtras(before);
          break;
        }
        case 23: {
          op = "bondProperties";
          const Extras before = captureExtras(m);
          const Index i = pickIndex(bonds);
          const double d = pickInt(1, 99);
          m.bondProperties().setDouble(ShadowModel::kBondDoubleProperty, i, d);
          model.bonds[i].doubleProperty = d;
          if (chance(50)) {
            const int v = pickInt(1, 99);
            m.bondProperties().setInt(ShadowModel::kBondIntProperty, i, v);
            model.bonds[i].intProperty = v;
          }
          pushExtras(before);
          break;
        }
        case 24: {
          // A new coordinate set (at most three), or a replacement of one.
          // Sets usually have an entry for every atom, sometimes fewer.
          op = "setCoordinate3d";
          const Extras before = captureExtras(m);
          const size_t sets = m.coordinate3dCount();
          const size_t index =
            (sets == 0 || (sets < 3 && chance(40)))
              ? sets
              : static_cast<size_t>(pickInt(0, static_cast<int>(sets) - 1));
          const Index length = chance(70) ? n : pickIndex(n + 1);
          Array<Vector3> coords;
          std::vector<Vector3> values;
          for (Index i = 0; i < length; ++i) {
            values.push_back(pickVector());
            coords.push_back(values.back());
          }
          m.setCoordinate3d(coords, index);
          model.setCoordinateSet(index, values);
          pushExtras(before);
          break;
        }
        case 21: {
          op = "addResidue";
          std::string name = "R" + std::to_string(step);
          Index number = static_cast<Index>(pickInt(1, 99));
          char chain = static_cast<char>('A' + pickInt(0, 2));
          Avogadro::Core::Residue residue(name, number, chain);
          ShadowModel::ResidueRecord record;
          record.name = name;
          record.number = number;
          record.chain = chain;
          const std::array<Index, 4> chosen = pickAtoms(n, 1, 4);
          for (size_t i = 0;
               i < chosen.size() && chosen[i] != Avogadro::MaxIndex; ++i) {
            const std::string atomName = "A" + std::to_string(i);
            residue.addResidueAtom(atomName, m.atom(chosen[i]));
            record.members[atomName] = model.atoms[chosen[i]].id;
          }
          // Labels and a property on about half of them, so the arrays are
          // ragged.
          if (chance(50))
            record.label = "label" + std::to_string(step);
          if (chance(50))
            record.doubleProperty = static_cast<double>(pickInt(1, 99));
          mol.undoStack().push(new AddResidueCommand(m, residue, record.label,
                                                     record.doubleProperty));
          model.addResidue(record);
          break;
        }
        default: {
          op = "reorderAtoms";
          Array<Index> order(n);
          for (Index i = 0; i < n; ++i)
            order[i] = i;
          std::shuffle(order.begin(), order.end(), rng);
          mol.reorderAtoms(order);
          std::vector<ShadowModel::Atom> reordered;
          for (Index i = 0; i < n; ++i)
            reordered.push_back(model.atoms[order[i]]);
          model.atoms = reordered;
          break;
        }
      }

      // Pushing a command discards whatever could still be redone, so the
      // snapshots go with it; an edit that pushed nothing leaves them.
      const auto after = static_cast<size_t>(mol.undoStack().index());
      states.resize(static_cast<size_t>(mol.undoStack().count()) + 1);
      states[after] = model;
      if (!check("after the edit", model))
        return;

      // One step back and forth, so every edit's undo is checked against the
      // state before it, not only the ones a navigation step happens to hit.
      if (after > 0 && chance(35)) {
        op = "edit, undo, redo";
        mol.undoStack().undo();
        if (!check("undo of the edit", states[atIndex()]))
          return;
        mol.undoStack().redo();
        if (!check("redo of the edit", states[atIndex()]))
          return;
      }
    }

    op = "undo all, redo all";
    if (!walkWholeStack())
      return;
  }
}

// ---------------------------------------------------------------------------
// changed() flag semantics. molecule.h documents one explicit rule: the
// Conformer comment says switching the active coordinate set is view-state
// and "should pair with Moved (not Modified)". Everything else below is
// what RWMolecule/Molecule::changed() actually do today, captured with a
// connected lambda rather than QSignalSpy (QSignalSpy wants a
// QCoreApplication; a direct same-thread connection does not).
// ---------------------------------------------------------------------------

namespace {

std::vector<unsigned int> captureChanges(Molecule& m,
                                         const std::function<void()>& action)
{
  std::vector<unsigned int> seen;
  QMetaObject::Connection c =
    QObject::connect(&m, &Molecule::changed,
                     [&seen](unsigned int change) { seen.push_back(change); });
  action();
  QObject::disconnect(c);
  return seen;
}

} // namespace

// rwmolecule.h's doc comments say "Changes are emitted." on addUnitCell(),
// removeUnitCell(), modifyMolecule(), appendMolecule(), editUnitCell() and
// the other whole-molecule operations -- and only on those. addAtom(),
// removeAtom(), addBond(), removeBond(), setAtomicNumber(), setBondOrder()
// and setAtomPosition3d() carry no such note. What they do today: nothing.
// No Molecule::changed signal at all, from the call, from undo(), or from
// redo(). Callers are expected to call emitChanged() themselves once they
// are done (see qtplugins/editor/editor.cpp and
// qtplugins/manipulator/manipulator.cpp, which do exactly that after driving
// RWMolecule). Since nothing is emitted, Modified in particular never
// appears at this layer for any of these calls.
TEST(RWMoleculeTest, changedSignalStructuralEditsEmitNothingByThemselves)
{
  Molecule m;
  RWMolecule mol(m);

  auto changes = captureChanges(m, [&]() {
    mol.addAtom(6);
    mol.addAtom(6);
    mol.addBond(0, 1, 1);
    mol.setAtomicNumber(0, 7);
    mol.setAtomPosition3d(0, Vector3(Real(1), Real(2), Real(3)));
    mol.setBondOrder(0, 2);
    mol.removeBond(0);
    mol.removeAtom(1);
  });
  EXPECT_TRUE(changes.empty());

  // Undo and redo of those same edits are just as silent.
  changes = captureChanges(m, [&]() {
    while (mol.undoStack().canUndo())
      mol.undoStack().undo();
  });
  EXPECT_TRUE(changes.empty());

  changes = captureChanges(m, [&]() {
    while (mol.undoStack().canRedo())
      mol.undoStack().redo();
  });
  EXPECT_TRUE(changes.empty());
}

// molecule.h states the Moved-vs-Modified rule explicitly only for Conformer;
// there is no equivalent sentence for Selection. What holds today is
// stronger than "no Modified": setAtomSelected() does not call emitChanged()
// at all, so undocumented as it is, a selection change alone can never look
// like a document edit to something watching Molecule::changed (relevant to
// avogadroapp #476 -- MainWindow::markMoleculeDirty is connected straight to
// this signal).
TEST(RWMoleculeTest, changedSignalSelectionEmitsNothing)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);

  auto changes = captureChanges(m, [&]() {
    mol.setAtomSelected(0, true);
    mol.setAtomSelected(1, true);
    mol.setAtomSelected(0, false);
  });
  EXPECT_TRUE(changes.empty());

  changes = captureChanges(m, [&]() { mol.undoStack().undo(); });
  EXPECT_TRUE(changes.empty());
}

// reorderAtoms() is the one per-atom/per-bond mutator that does notify
// directly (see the comment on ReorderAtomsCommand in rwmolecule_undo.h):
// undo() and redo() through the stack each emit exactly once, carrying
// Reordered alongside Atoms | Bonds | Modified.
TEST(RWMoleculeTest, changedSignalReorderAtomsUndoRedoEmitOnceWithReorderedFlag)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 3);
  Array<Index> order(3);
  order[0] = 2;
  order[1] = 0;
  order[2] = 1;
  ASSERT_TRUE(mol.reorderAtoms(order));

  const unsigned int expected = Molecule::Atoms | Molecule::Bonds |
                                Molecule::Modified | Molecule::Reordered;

  auto changes = captureChanges(m, [&]() { mol.undoStack().undo(); });
  ASSERT_EQ(static_cast<size_t>(1), changes.size());
  EXPECT_EQ(expected, changes[0]);

  changes = captureChanges(m, [&]() { mol.undoStack().redo(); });
  ASSERT_EQ(static_cast<size_t>(1), changes.size());
  EXPECT_EQ(expected, changes[0]);
}

// reorderAtoms() must not double up on its own command's notification:
// ReorderAtomsCommand::redo() (run synchronously by push()) already emits
// Atoms|Bonds|Modified|Reordered once, so reorderAtoms() itself must not
// emit again afterward.
TEST(RWMoleculeTest, changedSignalReorderAtomsInitialCallEmitsOnce)
{
  Molecule m;
  RWMolecule mol(m);
  buildDistinctAtoms(mol, 3);

  Array<Index> order(3);
  order[0] = 2;
  order[1] = 0;
  order[2] = 1;

  auto changes =
    captureChanges(m, [&]() { ASSERT_TRUE(mol.reorderAtoms(order)); });

  const unsigned int expected = Molecule::Atoms | Molecule::Bonds |
                                Molecule::Modified | Molecule::Reordered;
  ASSERT_EQ(static_cast<size_t>(1), changes.size());
  EXPECT_EQ(expected, changes[0]);
}

// Regression test for a fuzzer-found out-of-bounds write: setAtomPosition3d()
// grows the position array before pushing its command, so redoing that command
// after the position-less AddAtomCommand was undone and redone wrote past the
// end of the array.
TEST(RWMoleculeTest, redoPositionAfterPositionlessAddAtom)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6, false);

  const Vector3 p(1.0, 2.0, 3.0);
  EXPECT_TRUE(mol.setAtomPosition3d(0, p));

  mol.undoStack().undo(); // position
  mol.undoStack().undo(); // atom
  EXPECT_EQ(static_cast<Index>(0), mol.atomCount());

  mol.undoStack().redo(); // atom, without a position
  mol.undoStack().redo(); // position
  ASSERT_EQ(static_cast<Index>(1), mol.atomCount());
  EXPECT_EQ(static_cast<size_t>(1), mol.atomPositions3d().size());
  EXPECT_EQ(p, mol.atomPosition3d(0));

  mol.undoStack().undo();
  EXPECT_EQ(Vector3::Zero(), mol.atomPosition3d(0));
}

TEST(RWMoleculeTest, redoPositionAfterPositionlessAddAtomSecondAtom)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6, false);
  mol.addAtom(8, false);

  const Vector3 p(1.0, 2.0, 3.0);
  EXPECT_TRUE(mol.setAtomPosition3d(1, p));

  mol.undoStack().undo(); // position
  mol.undoStack().undo(); // second atom
  mol.undoStack().undo(); // first atom
  mol.undoStack().redo();
  mol.undoStack().redo();
  mol.undoStack().redo(); // position
  ASSERT_EQ(static_cast<Index>(2), mol.atomCount());
  EXPECT_EQ(static_cast<size_t>(2), mol.atomPositions3d().size());
  EXPECT_EQ(p, mol.atomPosition3d(1));
  EXPECT_EQ(Vector3::Zero(), mol.atomPosition3d(0));
}

TEST(RWMoleculeTest, undoSetForceVectorRestoresOldForce)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6, Vector3(1.0, 2.0, 3.0));

  const Vector3 f(0.5, -0.5, 0.25);
  EXPECT_TRUE(mol.setForceVector(0, f));
  EXPECT_EQ(f, m.forceVector(0));

  mol.undoStack().undo();
  EXPECT_EQ(Vector3::Zero(), m.forceVector(0));
  EXPECT_EQ(Vector3(1.0, 2.0, 3.0), mol.atomPosition3d(0));

  mol.undoStack().redo();
  EXPECT_EQ(f, m.forceVector(0));
}

namespace {
// Two atoms with one vibrational mode, as a command plugin or file reader
// would hand back.
void addVibrations(Molecule& mol)
{
  mol.addAtom(1).setPosition3d(Vector3(0.0, 0.0, 0.0));
  mol.addAtom(1).setPosition3d(Vector3(0.0, 0.0, 0.74));
  Array<Array<Vector3>> lx(1, Array<Vector3>(2, Vector3(0.0, 0.0, 0.5)));
  mol.setVibrationFrequencies(Array<double>(1, 4400.0));
  mol.setVibrationIRIntensities(Array<double>(1, 1.0));
  mol.setVibrationLx(lx);
}

const Molecule::MoleculeChanges replaceChanges =
  Molecule::Atoms | Molecule::Bonds | Molecule::Added | Molecule::Removed;
} // namespace

// What arrived with a replacement must survive the changed() it triggers.
TEST(RWMoleculeTest, modifyMoleculeKeepsReplacementVibrations)
{
  Molecule target;
  target.addAtom(8);

  Molecule source;
  addVibrations(source);
  ASSERT_TRUE(source.hasVibrations());

  target.undoMolecule()->modifyMolecule(
    source, replaceChanges | Molecule::Replaced, "Replace");
  EXPECT_EQ(target.atomCount(), 2u);
  EXPECT_TRUE(target.hasVibrations());
  EXPECT_EQ(target.vibrationFrequencies().size(), 1u);

  // cached pointers into the old data are still stale
  EXPECT_TRUE(
    Molecule::invalidatesDerivedData(replaceChanges | Molecule::Replaced));
}

// An in-place edit is not a replacement: the modes no longer match.
TEST(RWMoleculeTest, editWithoutReplacedClearsVibrations)
{
  Molecule mol;
  addVibrations(mol);
  ASSERT_TRUE(mol.hasVibrations());

  mol.emitChanged(Molecule::Atoms | Molecule::Added);
  EXPECT_FALSE(mol.hasVibrations());
}

// Callers that do not say Replaced (e.g. the coordinate editor, which edits a
// copy of the old molecule) still lose stale vibrations.
TEST(RWMoleculeTest, modifyMoleculeWithoutReplacedClearsVibrations)
{
  Molecule target;
  Molecule source;
  addVibrations(source);

  target.undoMolecule()->modifyMolecule(source, replaceChanges, "Edit");
  EXPECT_FALSE(target.hasVibrations());
}

// A freshly read replacement has no display state, and would otherwise turn
// every display type off.
TEST(RWMoleculeTest, modifyMoleculeKeepsDisplayState)
{
  Molecule target;
  target.addAtom(8);
  auto info = target.layerInfo();
  info->enable["Ball and Stick"] = { true };
  info->loaded.insert("Ball and Stick");

  Molecule source;
  addVibrations(source);
  ASSERT_TRUE(source.layerInfo()->enable.empty());

  target.undoMolecule()->modifyMolecule(source, replaceChanges, "Replace");
  auto after = target.layerInfo();
  ASSERT_EQ(after->enable.count("Ball and Stick"), 1u);
  EXPECT_EQ(after->enable["Ball and Stick"], std::vector<bool>({ true }));
  EXPECT_EQ(after->loaded.count("Ball and Stick"), 1u);
  // the source is not changed
  EXPECT_TRUE(source.layerInfo()->enable.empty());

  // undo restores the old molecule, display state included
  target.undoMolecule()->undoStack().undo();
  EXPECT_EQ(target.atomCount(), 1u);
  EXPECT_EQ(target.layerInfo()->enable["Ball and Stick"],
            std::vector<bool>({ true }));

  // and redo restores the replacement with the carried-over state
  target.undoMolecule()->undoStack().redo();
  EXPECT_EQ(target.atomCount(), 2u);
  EXPECT_EQ(target.layerInfo()->enable["Ball and Stick"],
            std::vector<bool>({ true }));
}

TEST(RWMoleculeTest, modifyMoleculeKeepsReplacementsOwnDisplayState)
{
  Molecule target;
  target.addAtom(8);
  target.layerInfo()->enable["Ball and Stick"] = { true };

  Molecule source;
  addVibrations(source);
  source.layerInfo()->enable["Wireframe"] = { true };

  target.undoMolecule()->modifyMolecule(source, replaceChanges, "Replace");
  auto after = target.layerInfo();
  EXPECT_EQ(after->enable.count("Wireframe"), 1u);
  EXPECT_EQ(after->enable.count("Ball and Stick"), 0u);
}

namespace {

// Four carbons in a chain with bonds 0-1, 1-2, 2-3 (unique ids 0, 1, 2).
void buildChain(Molecule& mol)
{
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6).setPosition3d(Vector3(1.5 * i, 0.0, 0.0));
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 1);
  mol.addBond(2, 3, 1);
}

// Bonds as sorted (uniqueId, atomUid1, atomUid2) so the comparison does not
// depend on storage order.
std::vector<std::tuple<Index, Index, Index>> bondsByUniqueId(Molecule& mol)
{
  std::vector<std::tuple<Index, Index, Index>> result;
  RWMolecule* rw = mol.undoMolecule();
  for (Index i = 0; i < mol.bondCount(); ++i) {
    auto pair = mol.bondPair(i);
    Index a = rw->atomUniqueId(pair.first);
    Index b = rw->atomUniqueId(pair.second);
    result.emplace_back(rw->bondUniqueId(i), std::min(a, b), std::max(a, b));
  }
  std::sort(result.begin(), result.end());
  return result;
}

// Every unique id must round-trip through its index, and no index may be out
// of range.
void expectIdsConsistent(Molecule& mol)
{
  RWMolecule* rw = mol.undoMolecule();
  for (Index i = 0; i < mol.atomCount(); ++i) {
    Index uid = rw->atomUniqueId(i);
    ASSERT_NE(uid, Avogadro::MaxIndex) << "atom " << i;
    auto atom = rw->atomByUniqueId(uid);
    ASSERT_TRUE(atom.isValid()) << "atom uid " << uid;
    EXPECT_EQ(atom.index(), i);
  }
  for (Index i = 0; i < mol.bondCount(); ++i) {
    Index uid = rw->bondUniqueId(i);
    ASSERT_NE(uid, Avogadro::MaxIndex) << "bond " << i;
    auto bond = rw->bondByUniqueId(uid);
    ASSERT_TRUE(bond.isValid()) << "bond uid " << uid;
    EXPECT_EQ(bond.index(), i);
    EXPECT_LT(mol.bondPair(i).first, mol.atomCount());
    EXPECT_LT(mol.bondPair(i).second, mol.atomCount());
  }
}

} // namespace

// modifyMolecule() stores the live molecule for undo. Its copy constructor
// used to renumber the unique ids, so undoing past it with a hole in the
// bond table left earlier commands pointing at the wrong bond.
TEST(RWMoleculeTest, modifyMoleculeUndoKeepsBondUniqueIds)
{
  Molecule mol;
  buildChain(mol);
  RWMolecule* rw = mol.undoMolecule();
  const auto original = bondsByUniqueId(mol);
  ASSERT_EQ(original.size(), 3u);

  // Remove the first bond, leaving a hole at unique id 0
  Index firstUid = rw->bondUniqueId(0);
  ASSERT_TRUE(rw->removeBond(static_cast<Index>(0)));
  ASSERT_EQ(mol.bondCount(), 2u);
  const auto afterRemove = bondsByUniqueId(mol);

  Molecule edited = mol;
  edited.setAtomPosition3d(3, Vector3(9.0, 9.0, 9.0));
  rw->modifyMolecule(edited, Molecule::Atoms | Molecule::Modified, "Edit");
  const auto afterModify = bondsByUniqueId(mol);
  EXPECT_EQ(mol.atomPosition3d(3), Vector3(9.0, 9.0, 9.0));

  rw->undoStack().undo(); // the modification
  EXPECT_EQ(bondsByUniqueId(mol), afterRemove);
  EXPECT_EQ(mol.atomPosition3d(3), Vector3(4.5, 0.0, 0.0));
  expectIdsConsistent(mol);

  rw->undoStack().undo(); // the bond removal
  ASSERT_EQ(mol.bondCount(), 3u);
  EXPECT_EQ(bondsByUniqueId(mol), original);
  EXPECT_TRUE(rw->bondByUniqueId(firstUid).isValid());
  expectIdsConsistent(mol);

  rw->undoStack().redo();
  EXPECT_EQ(bondsByUniqueId(mol), afterRemove);
  rw->undoStack().redo();
  EXPECT_EQ(bondsByUniqueId(mol), afterModify);
  EXPECT_EQ(mol.atomPosition3d(3), Vector3(9.0, 9.0, 9.0));
  expectIdsConsistent(mol);
}

// The atom version: the crash-class path, since atom undo commands re-add the
// atom at its unique id.
TEST(RWMoleculeTest, modifyMoleculeUndoKeepsAtomUniqueIds)
{
  Molecule mol;
  buildChain(mol);
  RWMolecule* rw = mol.undoMolecule();
  const Index removedUid = rw->atomUniqueId(static_cast<Index>(1));
  ASSERT_EQ(removedUid, 1u);

  // Removes atom 1 and its two bonds, leaving holes in both tables
  ASSERT_TRUE(rw->removeAtom(static_cast<Index>(1)));
  ASSERT_EQ(mol.atomCount(), 3u);
  ASSERT_EQ(mol.bondCount(), 1u);
  const auto afterRemove = bondsByUniqueId(mol);

  Molecule edited = mol;
  edited.setAtomPosition3d(0, Vector3(-5.0, 0.0, 0.0));
  rw->modifyMolecule(edited, Molecule::Atoms | Molecule::Modified, "Edit");

  rw->undoStack().undo(); // the modification
  EXPECT_EQ(mol.atomCount(), 3u);
  EXPECT_EQ(bondsByUniqueId(mol), afterRemove);
  expectIdsConsistent(mol);

  rw->undoStack().undo(); // the atom removal
  ASSERT_EQ(mol.atomCount(), 4u);
  ASSERT_EQ(mol.bondCount(), 3u);
  auto restored = rw->atomByUniqueId(removedUid);
  ASSERT_TRUE(restored.isValid());
  EXPECT_EQ(restored.atomicNumber(), 6);
  EXPECT_EQ(restored.position3d(), Vector3(1.5, 0.0, 0.0));
  expectIdsConsistent(mol);
  std::vector<std::tuple<Index, Index, Index>> bonds = bondsByUniqueId(mol);
  EXPECT_EQ(bonds, (std::vector<std::tuple<Index, Index, Index>>{
                     { 0, 0, 1 }, { 1, 1, 2 }, { 2, 2, 3 } }));
  EXPECT_EQ(mol.atomPosition3d(0), Vector3(0.0, 0.0, 0.0));

  rw->undoStack().redo();
  rw->undoStack().redo();
  EXPECT_EQ(mol.atomCount(), 3u);
  EXPECT_EQ(mol.bondCount(), 1u);
  EXPECT_EQ(mol.atomPosition3d(0), Vector3(-5.0, 0.0, 0.0));
  expectIdsConsistent(mol);
}

// setHybridization() used to push a SetAtomicNumberCommand, writing the
// hybridization into the atom's atomic number.
TEST(RWMoleculeTest, setHybridizationLeavesAtomicNumberAlone)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.undoStack().clear();

  ASSERT_TRUE(mol.setHybridization(0, Avogadro::Core::SP2));
  EXPECT_EQ(Avogadro::Core::SP2, mol.hybridization(0));
  EXPECT_EQ(6, mol.atomicNumber(0));

  ASSERT_TRUE(mol.setHybridization(0, Avogadro::Core::SP3));
  EXPECT_EQ(Avogadro::Core::SP3, mol.hybridization(0));
  EXPECT_EQ(6, mol.atomicNumber(0));

  mol.undoStack().undo();
  EXPECT_EQ(Avogadro::Core::SP2, mol.hybridization(0));
  EXPECT_EQ(6, mol.atomicNumber(0));

  mol.undoStack().undo();
  EXPECT_EQ(Avogadro::Core::HybridizationUnknown, mol.hybridization(0));
  EXPECT_EQ(6, mol.atomicNumber(0));

  mol.undoStack().redo();
  EXPECT_EQ(Avogadro::Core::SP2, mol.hybridization(0));
  EXPECT_EQ(6, mol.atomicNumber(0));
  mol.undoStack().redo();
  EXPECT_EQ(Avogadro::Core::SP3, mol.hybridization(0));
  EXPECT_EQ(6, mol.atomicNumber(0));
}

TEST(RWMoleculeTest, removeBondUndoRestoresTheBondLabel)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6);
  mol.addBond(0, 1);
  mol.addBond(1, 2);
  mol.addBond(2, 3);
  ASSERT_TRUE(mol.setBondLabel(0, "alpha"));
  mol.undoStack().clear();

  ASSERT_TRUE(mol.removeBond(static_cast<Index>(0)));
  ASSERT_EQ(static_cast<Index>(2), mol.bondCount());
  mol.undoStack().undo();
  ASSERT_EQ(static_cast<Index>(3), mol.bondCount());

  // Index order after undo is not guaranteed, so match bonds by endpoints.
  int found = 0;
  for (Index i = 0; i < mol.bondCount(); ++i) {
    auto pair = mol.bondPair(i);
    if (pair == std::make_pair(Index(0), Index(1))) {
      EXPECT_EQ("alpha", mol.bondLabel(i));
      ++found;
    } else {
      EXPECT_EQ("", mol.bondLabel(i));
    }
  }
  EXPECT_EQ(1, found);

  // Redo then undo again re-captures the label from the restored bond.
  mol.undoStack().redo();
  ASSERT_EQ(static_cast<Index>(2), mol.bondCount());
  mol.undoStack().undo();
  for (Index i = 0; i < mol.bondCount(); ++i) {
    if (mol.bondPair(i) == std::make_pair(Index(0), Index(1)))
      EXPECT_EQ("alpha", mol.bondLabel(i));
  }
}

TEST(RWMoleculeTest, removeBondUndoWithoutLabelDoesNotGrowLabels)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 3; ++i)
    mol.addAtom(6);
  mol.addBond(0, 1);
  mol.addBond(1, 2);
  mol.undoStack().clear();

  ASSERT_TRUE(mol.removeBond(static_cast<Index>(0)));
  mol.undoStack().undo();

  ASSERT_EQ(static_cast<Index>(2), mol.bondCount());
  EXPECT_TRUE(m.bondLabels().empty());
}

// Changing the element resets the atom's color, so undo has to put back a
// color the user chose.
TEST(RWMoleculeTest, setAtomicNumberUndoRestoresUserColor)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(7);
  const Avogadro::Vector3ub userColor(10, 20, 30);
  ASSERT_TRUE(mol.setColor(0, userColor));
  mol.undoStack().clear();

  ASSERT_TRUE(mol.setAtomicNumber(0, 8));
  EXPECT_EQ(8, mol.atomicNumber(0));

  mol.undoStack().undo();
  EXPECT_EQ(6, mol.atomicNumber(0));
  EXPECT_EQ(userColor, mol.color(0));

  mol.undoStack().redo();
  EXPECT_EQ(8, mol.atomicNumber(0));
  mol.undoStack().undo();
  EXPECT_EQ(6, mol.atomicNumber(0));
  EXPECT_EQ(userColor, mol.color(0));
}

TEST(RWMoleculeTest, setAtomicNumberUndoWithoutColorDoesNotAddColors)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.undoStack().clear();

  ASSERT_TRUE(mol.setAtomicNumber(0, 8));
  mol.undoStack().undo();

  EXPECT_EQ(6, mol.atomicNumber(0));
  EXPECT_TRUE(m.colors().empty());
}

// Undo snapshots share cubes with the live molecule; each side of an edit
// must keep its own data, and editing after an undo must not reach the
// snapshot that redo restores.
TEST(RWMoleculeTest, modifyMoleculeUndoRedoCubeData)
{
  using Avogadro::Vector3i;
  using Avogadro::Core::Cube;

  Molecule m;
  m.addAtom(8).setPosition3d(Vector3(0.0, 0.0, 0.0));
  Cube* cube = m.addCube();
  cube->setLimits(Vector3(0.0, 0.0, 0.0), Vector3i(2, 2, 2), 0.5f);
  cube->setData(std::vector<float>(cube->data()->size(), 1.0f));
  RWMolecule mol(m);

  auto first = [&m]() { return m.cube(0)->data()->front(); };
  auto last = [&m]() { return m.cube(0)->data()->back(); };

  Molecule edited(m);
  edited.cube(0)->data()->front() = 2.0f;
  // A pure move keeps derived data such as cubes (see invalidatesDerivedData)
  edited.atom(0).setPosition3d(Vector3(0.5, 0.0, 0.0));
  mol.modifyMolecule(edited, Molecule::Atoms | Molecule::Moved);
  EXPECT_FLOAT_EQ(2.0f, first());
  EXPECT_FLOAT_EQ(1.0f, last());
  // The molecule we passed in is not changed by the edit.
  EXPECT_FLOAT_EQ(2.0f, edited.cube(0)->data()->front());

  mol.undoStack().undo();
  ASSERT_EQ(1u, m.cubeCount());
  EXPECT_FLOAT_EQ(1.0f, first());
  EXPECT_FLOAT_EQ(1.0f, last());

  // Writing to the restored cube must not leak into the redo state.
  m.cube(0)->data()->back() = 7.0f;
  mol.undoStack().redo();
  ASSERT_EQ(1u, m.cubeCount());
  EXPECT_FLOAT_EQ(2.0f, first());
  EXPECT_FLOAT_EQ(1.0f, last());

  mol.undoStack().undo();
  // Undo restores the stored prior state, not the scribbled-on live one.
  EXPECT_FLOAT_EQ(1.0f, first());
  EXPECT_FLOAT_EQ(1.0f, last());
}

// Undo snapshots share the basis set with the live molecule. Stepping the MO
// set after an undo must reach only the live molecule (its geometry and its
// MO matrix), never the snapshot that redo restores.
TEST(RWMoleculeTest, modifyMoleculeUndoRedoBasisSet)
{
  using Avogadro::Core::BasisSet;
  using Avogadro::Core::GaussianSet;

  Molecule m;
  m.addAtom(6);
  m.addAtom(6);
  m.setCoordinate3d(Array<Vector3>(2, Vector3::Zero()), 0);
  m.setCoordinate3d(Array<Vector3>(2, Vector3(1.0, 2.0, 3.0)), 1);
  m.setCoordinate3d(0);
  auto* basis = new GaussianSet;
  basis->setMolecule(&m);
  basis->addBasis(0, GaussianSet::S);
  basis->addBasis(1, GaussianSet::S);
  const std::vector<double> identity = { 1.0, 0.0, 0.0, 1.0 };
  const std::vector<double> swapped = { 0.0, 1.0, 1.0, 0.0 };
  basis->setMolecularOrbitals(identity);
  for (auto type : { BasisSet::Alpha, BasisSet::Beta }) {
    basis->setMolecularOrbitals(identity, type, 0);
    basis->setMolecularOrbitals(swapped, type, 1);
  }
  m.setBasisSet(basis);
  RWMolecule mol(m);

  auto coefficient = [&m]() {
    const auto* g =
      dynamic_cast<const GaussianSet*>(std::as_const(m).basisSet());
    return g != nullptr ? g->moMatrix()(0, 0) : -1.0;
  };

  Molecule edited(m);
  // A pure move keeps derived data such as the basis set.
  edited.atom(0).setPosition3d(Vector3(0.5, 0.0, 0.0));
  mol.modifyMolecule(edited, Molecule::Atoms | Molecule::Moved);
  ASSERT_NE(std::as_const(m).basisSet(), nullptr);

  mol.undoStack().undo();
  auto* live = dynamic_cast<GaussianSet*>(m.basisSet());
  ASSERT_NE(live, nullptr);
  EXPECT_EQ(live->molecule(), &m);
  ASSERT_TRUE(live->setActiveSetStep(1));
  EXPECT_DOUBLE_EQ(0.0, coefficient());
  EXPECT_EQ(Vector3(1.0, 2.0, 3.0), m.atomPosition3d(0));

  // Redo restores the snapshot taken before the step change.
  mol.undoStack().redo();
  EXPECT_DOUBLE_EQ(1.0, coefficient());
  EXPECT_EQ(Vector3(0.5, 0.0, 0.0), m.atomPosition3d(0));

  // And undo again brings back the unstepped prior state.
  mol.undoStack().undo();
  EXPECT_DOUBLE_EQ(1.0, coefficient());
  EXPECT_EQ(Vector3::Zero(), m.atomPosition3d(0));
}

namespace {
// B -1: a centered triclinic setting that is in no space group table entry
const std::vector<std::string> bCenteredOperations = { "x,y,z", "-x,-y,-z",
                                                       "x,y+1/2,z+1/2",
                                                       "-x,-y+1/2,-z+1/2" };

Molecule storedOperationsCrystal()
{
  using Avogadro::Core::SpaceGroups;
  using Avogadro::Core::UnitCell;
  Molecule m;
  m.setUnitCell(new UnitCell(10.0, 11.0, 12.0, 1.4, 1.5, 1.6));
  m.addAtom(6, Vector3(1.0, 2.0, 3.0));
  SpaceGroups::setStoredOperations(m, bCenteredOperations, "B -1");
  m.setHallNumber(0);
  return m;
}
} // namespace

TEST(RWMoleculeTest, fillUnitCellFromOperationsUndoRedo)
{
  using Avogadro::Core::SpaceGroups;
  Molecule m = storedOperationsCrystal();
  RWMolecule mol(m);

  ASSERT_TRUE(mol.fillUnitCellFromOperations(bCenteredOperations, 0.25));
  EXPECT_EQ(m.atomCount(), 4u);
  // Hall 0 and the operations stay, so the cell can be reduced later
  EXPECT_EQ(m.hallNumber(), 0);
  EXPECT_EQ(SpaceGroups::storedOperations(m), bCenteredOperations);

  mol.undoStack().undo();
  EXPECT_EQ(m.atomCount(), 1u);
  EXPECT_EQ(m.atomPosition3d(0), Vector3(1.0, 2.0, 3.0));
  EXPECT_EQ(SpaceGroups::storedOperations(m), bCenteredOperations);

  mol.undoStack().redo();
  EXPECT_EQ(m.atomCount(), 4u);
}

TEST(RWMoleculeTest, reduceCellToAsymmetricUnitFromOperationsUndoRedo)
{
  using Avogadro::Core::SpaceGroups;
  Molecule m = storedOperationsCrystal();
  RWMolecule mol(m);
  ASSERT_TRUE(mol.fillUnitCellFromOperations(bCenteredOperations, 0.25));
  ASSERT_EQ(m.atomCount(), 4u);

  ASSERT_TRUE(
    mol.reduceCellToAsymmetricUnitFromOperations(bCenteredOperations, 0.25));
  EXPECT_EQ(m.atomCount(), 1u);
  EXPECT_LT(m.unitCell()->distance(m.atomPosition3d(0), Vector3(1.0, 2.0, 3.0)),
            1e-4);
  EXPECT_EQ(SpaceGroups::storedOperations(m), bCenteredOperations);

  mol.undoStack().undo();
  EXPECT_EQ(m.atomCount(), 4u);
  mol.undoStack().redo();
  EXPECT_EQ(m.atomCount(), 1u);
}

TEST(RWMoleculeTest, operationsFillAndReduceRejectBadInput)
{
  Molecule m = storedOperationsCrystal();
  RWMolecule mol(m);
  const auto undoCount = mol.undoStack().count();

  EXPECT_FALSE(mol.fillUnitCellFromOperations({ "x,y,z", "x+1/7,y,z" }));
  EXPECT_FALSE(
    mol.reduceCellToAsymmetricUnitFromOperations({ "x,y,z", "bad" }));
  EXPECT_EQ(m.atomCount(), 1u);
  EXPECT_EQ(mol.undoStack().count(), undoCount);

  Molecule noCell;
  noCell.addAtom(6);
  RWMolecule other(noCell);
  EXPECT_FALSE(other.fillUnitCellFromOperations(bCenteredOperations));
  EXPECT_FALSE(
    other.reduceCellToAsymmetricUnitFromOperations(bCenteredOperations));
}

// ---------------------------------------------------------------------------
// Removing an atom removes the residues that name it, and undoing the removal
// brings them back exactly: index, atoms, label and custom property
// (plan section 4.6).
// ---------------------------------------------------------------------------

namespace {

// Five atoms, atomic numbers 1-5, and residues R1 = {N: 0, CA: 1},
// R2 = {N: 2, CA: 3}, R3 = {N: 4, O: 1}, each with a label and a property.
void buildResidueMolecule(Molecule& m, RWMolecule& mol)
{
  for (Index i = 0; i < 5; ++i)
    mol.addAtom(static_cast<unsigned char>(i + 1));
  mol.undoStack().clear();
  const std::vector<std::vector<std::pair<std::string, Index>>> members = {
    { { "N", 0 }, { "CA", 1 } },
    { { "N", 2 }, { "CA", 3 } },
    { { "N", 4 }, { "O", 1 } }
  };
  for (size_t r = 0; r < members.size(); ++r) {
    std::string name = "R" + std::to_string(r + 1);
    Index number = static_cast<Index>(r + 1);
    char chain = 'A';
    Avogadro::Core::Residue& residue = m.addResidue(name, number, chain);
    for (const auto& member : members[r])
      residue.addResidueAtom(member.first, m.atom(member.second));
    m.setResidueLabel(static_cast<Index>(r), "label" + name);
    m.residueProperties().setDouble("value", static_cast<Index>(r),
                                    10.0 * static_cast<double>(r + 1));
  }
}

struct ResidueSnapshot
{
  std::string name;
  std::map<std::string, int> atomicNumbers; // name -> atomic number
  std::map<std::string, Index> indices;     // name -> atom index
  std::string label;
  std::optional<double> value;

  bool operator==(const ResidueSnapshot& other) const
  {
    return name == other.name && atomicNumbers == other.atomicNumbers &&
           indices == other.indices && label == other.label &&
           value == other.value;
  }
};

std::vector<ResidueSnapshot> snapshotResidues(const Molecule& m)
{
  std::vector<ResidueSnapshot> out;
  for (Index r = 0; r < m.residueCount(); ++r) {
    ResidueSnapshot s;
    s.name = m.residue(r).residueName();
    s.indices = m.residue(r).atomIndexMap();
    for (const auto& entry : s.indices)
      s.atomicNumbers[entry.first] = m.atom(entry.second).atomicNumber();
    s.label = m.residueLabel(r);
    s.value = m.residueProperties().getDouble("value", r);
    out.push_back(s);
  }
  return out;
}

} // namespace

TEST(RWMoleculeTest, removeAtomUndoRestoresItsResidues)
{
  Molecule m;
  RWMolecule mol(m);
  buildResidueMolecule(m, mol);
  const auto before = snapshotResidues(m);
  ASSERT_EQ(before.size(), static_cast<size_t>(3));

  // Atom 1 is named by R1 and R3: both go, R2 stays and shifts to index 0.
  // Atom 4, the last, moves into index 1, but its only residue (R3) is gone.
  ASSERT_TRUE(mol.removeAtom(1));
  ASSERT_EQ(m.residueCount(), 1u);
  EXPECT_EQ(m.residue(0).residueName(), "R2");
  EXPECT_EQ(m.residueLabel(0), "labelR2");
  EXPECT_EQ(m.residueProperties().getDouble("value", 0), 20.0);
  EXPECT_EQ(m.residue(0).atomIndices(), (std::vector<Index>{ 2, 3 }));
  const auto removed = snapshotResidues(m);

  mol.undoStack().undo();
  EXPECT_EQ(snapshotResidues(m), before);
  for (Index r = 0; r < m.residueCount(); ++r) {
    for (Index i : m.residue(r).atomIndices())
      EXPECT_EQ(m.atom(i).molecule(), &m);
  }

  mol.undoStack().redo();
  EXPECT_EQ(snapshotResidues(m), removed);

  mol.undoStack().undo();
  EXPECT_EQ(snapshotResidues(m), before);
}

TEST(RWMoleculeTest, removeLastAtomUndoRestoresItsResidue)
{
  Molecule m;
  RWMolecule mol(m);
  buildResidueMolecule(m, mol);
  const auto before = snapshotResidues(m);

  // The last atom (4) is only in R3, at the end of the residue array.
  ASSERT_TRUE(mol.removeAtom(4));
  EXPECT_EQ(m.residueCount(), 2u);
  mol.undoStack().undo();
  EXPECT_EQ(snapshotResidues(m), before);
  mol.undoStack().redo();
  EXPECT_EQ(m.residueCount(), 2u);
  mol.undoStack().undo();
  EXPECT_EQ(snapshotResidues(m), before);
}

TEST(RWMoleculeTest, removeAtomOutsideResiduesUndoRepointsTheLastAtom)
{
  Molecule m;
  RWMolecule mol(m);
  buildResidueMolecule(m, mol);
  // A sixth atom, in no residue.
  mol.addAtom(6);
  const auto before = snapshotResidues(m);

  // Atom 5, the last, is in no residue; removing atom 2 (in R2) moves it to
  // index 2 and removes R2. Undo has to put atom 5 back at the end.
  ASSERT_TRUE(mol.removeAtom(2));
  EXPECT_EQ(m.residueCount(), 2u);
  mol.undoStack().undo();
  EXPECT_EQ(snapshotResidues(m), before);
  EXPECT_EQ(m.atomicNumber(5), 6);
  EXPECT_EQ(m.atomicNumber(2), 3);
}

// Reordering pads a position array that reaches only one of the two atoms
// swapped, and swapping back used to leave the padding. A coordinate set
// that covered two atoms then covered all of them, so the next atom added
// with a position was put into it, and redoing the add lost that position.
TEST(RWMoleculeTest, undoReorderAtomsRestoresPartialCoordinateSets)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 3; ++i)
    mol.addAtom(6, Vector3(Real(i), 0.0, 0.0));
  Array<Vector3> partial;
  partial.push_back(Vector3(10.0, 0.0, 0.0));
  partial.push_back(Vector3(11.0, 0.0, 0.0));
  m.setCoordinate3d(partial, 1);
  mol.undoStack().clear();

  Array<Index> order;
  order.push_back(2);
  order.push_back(1);
  order.push_back(0);
  ASSERT_TRUE(mol.reorderAtoms(order));
  EXPECT_EQ(3u, m.coordinate3dRef(1).size());
  mol.undoStack().undo();
  ASSERT_EQ(2u, m.coordinate3dRef(1).size());
  EXPECT_EQ(Vector3(10.0, 0.0, 0.0), m.coordinate3dRef(1)[0]);
  EXPECT_EQ(Vector3(11.0, 0.0, 0.0), m.coordinate3dRef(1)[1]);

  // Redoing the reorder pads again, and undoing it again trims again.
  mol.undoStack().redo();
  EXPECT_EQ(3u, m.coordinate3dRef(1).size());
  mol.undoStack().undo();
  EXPECT_EQ(2u, m.coordinate3dRef(1).size());

  // The fourth atom is not in the set, and must not be after a redo either.
  mol.addAtom(6, Vector3(3.0, 0.0, 0.0));
  EXPECT_EQ(2u, m.coordinate3dRef(1).size());
  mol.undoStack().undo();
  mol.undoStack().redo();
  EXPECT_EQ(2u, m.coordinate3dRef(1).size());
  EXPECT_EQ(Vector3(3.0, 0.0, 0.0), m.atomPosition3d(3));
}

// Decision R4: undoing a removal restores the user's and the structure's
// state exactly. Custom properties, constraints, scan coordinates, residues
// and the atom's position in every coordinate set used to be lost.
TEST(RWMoleculeTest, removeAtomUndoRestoresEverythingTheRemovalDrops)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6, Vector3(Real(i), 0.0, 0.0));
  mol.addBond(static_cast<Index>(0), static_cast<Index>(1), 1);
  mol.addBond(static_cast<Index>(1), static_cast<Index>(2), 2);
  mol.addBond(static_cast<Index>(2), static_cast<Index>(3), 1);
  mol.undoStack().clear();

  // Atom 1 is the one removed; atom 3, the last, moves into its place.
  m.atomProperties().setDouble("snap-atom", 1, 11.0);
  m.atomProperties().setDouble("snap-atom", 3, 33.0);
  m.bondProperties().setDouble("snap-bond", 0, 5.0);
  m.bondProperties().setDouble("snap-bond", 1, 6.0);
  m.setBondLabel(1, "double");
  Array<Vector3> full;
  Array<Vector3> partial;
  for (int i = 0; i < 4; ++i) {
    full.push_back(Vector3(10.0 + i, 0.0, 0.0));
    if (i < 2)
      partial.push_back(Vector3(20.0 + i, 0.0, 0.0));
  }
  m.setCoordinate3d(full, 1);
  m.setCoordinate3d(partial, 2);
  m.addConstraint(1.5, 0, 1);
  m.addConstraint(1.4, 2, 3);
  m.addConstraint(90.0, 3, 2, 0);
  m.setScanCoordinates(
    { Avogadro::Core::Constraint(1, 2), Avogadro::Core::Constraint(0, 3) });
  std::string name = "AAA";
  Index number = 1;
  char chain = 'A';
  m.addResidue(name, number, chain).addResidueAtom("C1", m.atom(1));
  name = "BBB";
  number = 2;
  m.addResidue(name, number, chain).addResidueAtom("C3", m.atom(3));
  m.setResidueLabel(0, "first");
  m.residueProperties().setDouble("snap-res", 0, 7.0);

  const Index uid = mol.atomUniqueId(static_cast<Index>(1));
  const Index movedUid = mol.atomUniqueId(static_cast<Index>(3));
  const Index lastBondUid = mol.bondUniqueId(static_cast<Index>(2));

  auto expectOriginal = [&]() {
    ASSERT_EQ(4u, m.atomCount());
    ASSERT_EQ(3u, m.bondCount());
    EXPECT_EQ(11.0, *m.atomProperties().getDouble("snap-atom", 1));
    EXPECT_EQ(33.0, *m.atomProperties().getDouble("snap-atom", 3));
    EXPECT_FALSE(m.atomProperties().getDouble("snap-atom", 0).has_value());
    EXPECT_EQ(5.0, *m.bondProperties().getDouble("snap-bond", 0));
    EXPECT_EQ(6.0, *m.bondProperties().getDouble("snap-bond", 1));
    EXPECT_EQ("double", m.bondLabel(1));
    EXPECT_EQ(Vector3(11.0, 0.0, 0.0), m.coordinate3dRef(1)[1]);
    EXPECT_EQ(Vector3(13.0, 0.0, 0.0), m.coordinate3dRef(1)[3]);
    ASSERT_EQ(2u, m.coordinate3dRef(2).size());
    EXPECT_EQ(Vector3(21.0, 0.0, 0.0), m.coordinate3dRef(2)[1]);
    ASSERT_EQ(3u, m.constraints().size());
    EXPECT_EQ(1u, m.constraints()[0].bIndex());
    EXPECT_EQ(3u, m.constraints()[1].bIndex());
    EXPECT_EQ(3u, m.constraints()[2].aIndex());
    ASSERT_EQ(2u, m.scanCoordinates().size());
    EXPECT_EQ(1u, m.scanCoordinates()[0].aIndex());
    EXPECT_EQ(3u, m.scanCoordinates()[1].bIndex());
    ASSERT_EQ(2u, m.residueCount());
    EXPECT_EQ(1u, m.residue(0).atomIndexByName("C1"));
    EXPECT_EQ(3u, m.residue(1).atomIndexByName("C3"));
    EXPECT_EQ("first", m.residueLabel(0));
    EXPECT_EQ(7.0, *m.residueProperties().getDouble("snap-res", 0));
    EXPECT_EQ(uid, mol.atomUniqueId(static_cast<Index>(1)));
    EXPECT_EQ(movedUid, mol.atomUniqueId(static_cast<Index>(3)));
    EXPECT_EQ(lastBondUid, mol.bondUniqueId(static_cast<Index>(2)));
  };
  expectOriginal();

  auto expectRemoved = [&]() {
    ASSERT_EQ(3u, m.atomCount());
    ASSERT_EQ(1u, m.bondCount());
    // The last atom now has the removed atom's index.
    EXPECT_EQ(33.0, *m.atomProperties().getDouble("snap-atom", 1));
    EXPECT_EQ(Vector3(13.0, 0.0, 0.0), m.coordinate3dRef(1)[1]);
    // The constraint on atoms 0 and 1 goes. The others follow their atoms:
    // 2-3 is 2-1 now, and 3-2-0 is 1-2-0.
    ASSERT_EQ(2u, m.constraints().size());
    EXPECT_EQ(1u, m.constraints()[0].bIndex());
    EXPECT_EQ(1u, m.constraints()[1].aIndex());
    // The scan coordinate on 1 and 2 goes; 0-3 is 0-1 now.
    ASSERT_EQ(1u, m.scanCoordinates().size());
    EXPECT_EQ(1u, m.scanCoordinates()[0].bIndex());
    ASSERT_EQ(1u, m.residueCount());
    EXPECT_EQ(1u, m.residue(0).atomIndexByName("C3"));
    EXPECT_EQ(movedUid, mol.atomUniqueId(static_cast<Index>(1)));
  };

  ASSERT_TRUE(mol.removeAtom(1));
  expectRemoved();
  mol.undoStack().undo();
  expectOriginal();
  mol.undoStack().redo();
  expectRemoved();
  mol.undoStack().undo();
  expectOriginal();
}

TEST(RWMoleculeTest, removeBondUndoRestoresPropertiesAndLabel)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6, Vector3(Real(i), 0.0, 0.0));
  mol.addBond(static_cast<Index>(0), static_cast<Index>(1), 1);
  mol.addBond(static_cast<Index>(1), static_cast<Index>(2), 2);
  mol.addBond(static_cast<Index>(2), static_cast<Index>(3), 3);
  mol.undoStack().clear();
  for (Index b = 0; b < 3; ++b)
    m.bondProperties().setDouble("snap-bond", b, 10.0 + double(b));
  m.setBondLabel(0, "first");
  m.setBondLabel(2, "last");
  const Index uid = mol.bondUniqueId(static_cast<Index>(0));
  const Index lastUid = mol.bondUniqueId(static_cast<Index>(2));

  auto expectOriginal = [&]() {
    ASSERT_EQ(3u, m.bondCount());
    for (Index b = 0; b < 3; ++b)
      EXPECT_EQ(10.0 + double(b),
                *m.bondProperties().getDouble("snap-bond", b));
    EXPECT_EQ("first", m.bondLabel(0));
    EXPECT_EQ("", m.bondLabel(1));
    EXPECT_EQ("last", m.bondLabel(2));
    EXPECT_EQ(1, m.bondOrder(0));
    EXPECT_EQ(2, m.bondOrder(1));
    EXPECT_EQ(3, m.bondOrder(2));
    EXPECT_EQ(uid, mol.bondUniqueId(static_cast<Index>(0)));
    EXPECT_EQ(lastUid, mol.bondUniqueId(static_cast<Index>(2)));
    EXPECT_EQ(0u, mol.bondPair(0).first);
    EXPECT_EQ(3u, mol.bondPair(2).second);
  };

  // Removing the first bond moves the last one into its place.
  ASSERT_TRUE(mol.removeBond(0));
  ASSERT_EQ(2u, m.bondCount());
  EXPECT_EQ("last", m.bondLabel(0));
  EXPECT_EQ(13.0 - 1.0, *m.bondProperties().getDouble("snap-bond", 0));
  mol.undoStack().undo();
  expectOriginal();
  mol.undoStack().redo();
  ASSERT_EQ(2u, m.bondCount());
  mol.undoStack().undo();
  expectOriginal();
}

// Undoing the add of an atom and redoing it brings back what was done to it
// in between, including its place in every coordinate set.
TEST(RWMoleculeTest, addAtomRedoRestoresTheAtomExactly)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6, Vector3(0.0, 0.0, 0.0));
  Array<Vector3> frame;
  frame.push_back(Vector3(5.0, 0.0, 0.0));
  m.setCoordinate3d(frame, 1);
  mol.undoStack().clear();

  mol.addAtom(8, Vector3(1.0, 2.0, 3.0));
  const Index uid = mol.atomUniqueId(static_cast<Index>(1));
  mol.setAtomLabel(1, "oxygen");
  mol.setLayer(1, 1);
  const Vector3 frameValue = m.coordinate3dRef(1)[1];

  // Back to before the add, and forward again to after the layer edit.
  const int end = mol.undoStack().index();
  mol.undoStack().setIndex(0);
  ASSERT_EQ(1u, m.atomCount());
  mol.undoStack().setIndex(end);
  ASSERT_EQ(2u, m.atomCount());
  EXPECT_EQ(uid, mol.atomUniqueId(static_cast<Index>(1)));
  EXPECT_EQ(8, m.atomicNumber(1));
  EXPECT_EQ(Vector3(1.0, 2.0, 3.0), m.atomPosition3d(1));
  EXPECT_EQ("oxygen", m.atomLabel(1));
  EXPECT_EQ(1u, m.layer(1));
  ASSERT_EQ(2u, m.coordinate3dRef(1).size());
  EXPECT_EQ(frameValue, m.coordinate3dRef(1)[1]);
}

// Characterization of the undo commands that merge, and of the single-entry
// setters, so that the commands behind them can be restructured safely.
namespace {
void buildUndoChain(RWMolecule& mol, Index count)
{
  for (Index i = 0; i < count; ++i)
    mol.addAtom(6, Vector3(Real(i), Real(2 * i), Real(3 * i)));
  for (Index i = 0; i + 1 < count; ++i)
    mol.addBond(i, i + 1, 1);
  mol.undoStack().clear();
}

bool samePositions(const RWMolecule& mol, const Array<Vector3>& expected)
{
  const auto& actual = mol.atomPositions3d();
  return std::equal(actual.begin(), actual.end(), expected.begin(),
                    expected.end());
}
} // namespace

TEST(RWMoleculeTest, setBondOrderMergesOnTheSameBondOnly)
{
  Molecule m;
  RWMolecule mol(m);
  buildUndoChain(mol, 4);

  mol.setBondOrder(0, 2);
  mol.setBondOrder(0, 3);
  EXPECT_EQ(1, mol.undoStack().count());
  EXPECT_EQ(3, mol.bondOrder(0));
  mol.undoStack().undo();
  EXPECT_EQ(1, mol.bondOrder(0));
  mol.undoStack().redo();
  EXPECT_EQ(3, mol.bondOrder(0));

  // A different bond is a step of its own, and so is going back to the first.
  mol.setBondOrder(1, 2);
  EXPECT_EQ(2, mol.undoStack().count());
  mol.setBondOrder(0, 1);
  EXPECT_EQ(3, mol.undoStack().count());

  mol.undoStack().undo();
  EXPECT_EQ(3, mol.bondOrder(0));
  mol.undoStack().undo();
  EXPECT_EQ(1, mol.bondOrder(1));
  mol.undoStack().undo();
  EXPECT_EQ(1, mol.bondOrder(0));
}

TEST(RWMoleculeTest, setBondOrderDoesNotMergeWithOtherCommands)
{
  Molecule m;
  RWMolecule mol(m);
  buildUndoChain(mol, 3);

  mol.setBondOrder(0, 2);
  mol.setAtomicNumber(0, 8);
  mol.setBondOrder(0, 3);
  EXPECT_EQ(3, mol.undoStack().count());
}

TEST(RWMoleculeTest, setAtomPositions3dMergesOnlyWhenInteractive)
{
  Molecule m;
  RWMolecule mol(m);
  buildUndoChain(mol, 3);
  const Array<Vector3> original = mol.atomPositions3d();

  Array<Vector3> first(3, Vector3(Real(1), Real(1), Real(1)));
  Array<Vector3> second(3, Vector3(Real(2), Real(2), Real(2)));

  mol.setAtomPositions3d(first);
  mol.setAtomPositions3d(second);
  EXPECT_EQ(2, mol.undoStack().count());
  mol.undoStack().clear();
  mol.setAtomPositions3d(original);
  mol.undoStack().clear();

  mol.setInteractive(true);
  mol.setAtomPositions3d(first);
  mol.setAtomPositions3d(second);
  mol.setInteractive(false);
  EXPECT_EQ(1, mol.undoStack().count());
  EXPECT_TRUE(samePositions(mol, second));
  mol.undoStack().undo();
  EXPECT_TRUE(samePositions(mol, original));
  mol.undoStack().redo();
  EXPECT_TRUE(samePositions(mol, second));
}

// AutoOpt's pattern: one merge-mode macro around many whole-array position
// updates, with interactive mode switched off partway by a mouse release.
TEST(RWMoleculeTest, mergeModePositionUpdatesAreOneUndoStep)
{
  Molecule m;
  RWMolecule mol(m);
  buildUndoChain(mol, 3);
  const Array<Vector3> original = mol.atomPositions3d();

  mol.beginMergeMode("AutoOpt");
  Array<Vector3> step(3);
  for (int i = 1; i <= 5; ++i) {
    for (Index j = 0; j < step.size(); ++j)
      step[j] = original[j] + Vector3(Real(i), Real(0), Real(0));
    if (i == 3)
      mol.setInteractive(false);
    mol.setAtomPositions3d(step, "Optimize Geometry");
    // No undo is offered while the macro is open.
    EXPECT_FALSE(mol.undoStack().canUndo());
  }
  mol.endMergeMode();

  EXPECT_EQ(1, mol.undoStack().count());
  EXPECT_TRUE(mol.undoStack().canUndo());
  EXPECT_TRUE(samePositions(mol, step));
  mol.undoStack().undo();
  EXPECT_TRUE(samePositions(mol, original));
  mol.undoStack().redo();
  EXPECT_TRUE(samePositions(mol, step));
}

// A drag moves many atoms, repeatedly and in no particular order, and is one
// undo step that puts every atom back exactly where it started.
TEST(RWMoleculeTest, interactiveSetAtomPosition3dSweepsAreOneStep)
{
  Molecule m;
  RWMolecule mol(m);
  const Index n = 8;
  buildUndoChain(mol, n);
  const Array<Vector3> original = mol.atomPositions3d();

  mol.setInteractive(true);
  // Ascending sweeps.
  for (int sweep = 1; sweep <= 3; ++sweep)
    for (Index i = 0; i < n; ++i)
      mol.setAtomPosition3d(i, original[i] + Vector3(Real(sweep), 0, 0));
  // A sweep in descending order.
  for (Index i = n; i-- > 0;)
    mol.setAtomPosition3d(i, original[i] + Vector3(0, Real(10), 0));
  // A scattered order, touching a few atoms twice.
  const Index order[] = { 5, 2, 7, 2, 0, 5 };
  for (Index i : order)
    mol.setAtomPosition3d(i, original[i] + Vector3(0, 0, Real(20 + i)));
  mol.setInteractive(false);

  EXPECT_EQ(1, mol.undoStack().count());
  Array<Vector3> expected;
  for (Index i = 0; i < n; ++i)
    expected.push_back(original[i] + Vector3(0, Real(10), 0));
  for (Index i : order)
    expected[i] = original[i] + Vector3(0, 0, Real(20 + i));
  EXPECT_TRUE(samePositions(mol, expected));

  mol.undoStack().undo();
  EXPECT_TRUE(samePositions(mol, original));
  mol.undoStack().redo();
  EXPECT_TRUE(samePositions(mol, expected));
  mol.undoStack().undo();
  EXPECT_TRUE(samePositions(mol, original));
}

// A drag that starts on one atom and picks up another part way through.
TEST(RWMoleculeTest, interactiveSetAtomPosition3dAddsAnAtomMidDrag)
{
  Molecule m;
  RWMolecule mol(m);
  buildUndoChain(mol, 5);
  const Array<Vector3> original = mol.atomPositions3d();

  mol.setInteractive(true);
  mol.setAtomPosition3d(3, Vector3(Real(7), Real(7), Real(7)));
  mol.setAtomPosition3d(3, Vector3(Real(8), Real(8), Real(8)));
  mol.setAtomPosition3d(1, Vector3(Real(9), Real(9), Real(9)));
  mol.setAtomPosition3d(3, Vector3(Real(10), Real(10), Real(10)));
  mol.setAtomPosition3d(4, Vector3(Real(11), Real(11), Real(11)));
  mol.setInteractive(false);

  EXPECT_EQ(1, mol.undoStack().count());
  mol.undoStack().undo();
  EXPECT_TRUE(samePositions(mol, original));
  mol.undoStack().redo();
  EXPECT_EQ(Vector3(Real(10), Real(10), Real(10)), mol.atomPosition3d(3));
  EXPECT_EQ(Vector3(Real(9), Real(9), Real(9)), mol.atomPosition3d(1));
  EXPECT_EQ(Vector3(Real(11), Real(11), Real(11)), mol.atomPosition3d(4));
  EXPECT_EQ(original[0], mol.atomPosition3d(0));
  EXPECT_EQ(original[2], mol.atomPosition3d(2));
}

TEST(RWMoleculeTest, nonInteractiveSetAtomPosition3dDoesNotMerge)
{
  Molecule m;
  RWMolecule mol(m);
  buildUndoChain(mol, 3);
  const Array<Vector3> original = mol.atomPositions3d();

  mol.setAtomPosition3d(1, Vector3(Real(5), Real(5), Real(5)));
  mol.setAtomPosition3d(1, Vector3(Real(6), Real(6), Real(6)));
  mol.setAtomPosition3d(2, Vector3(Real(7), Real(7), Real(7)));
  EXPECT_EQ(3, mol.undoStack().count());

  mol.undoStack().undo();
  mol.undoStack().undo();
  EXPECT_EQ(Vector3(Real(5), Real(5), Real(5)), mol.atomPosition3d(1));
  mol.undoStack().undo();
  EXPECT_TRUE(samePositions(mol, original));
}

TEST(RWMoleculeTest, setAtomSelectedOverManyAtomsIsOneStep)
{
  Molecule m;
  RWMolecule mol(m);
  const Index n = 40;
  buildUndoChain(mol, n);
  mol.setAtomSelected(3, true);
  mol.setAtomSelected(10, true);
  // End the merge chain so the sweep below is a step of its own.
  mol.setAtomicNumber(0, 8);
  const int count = mol.undoStack().count();
  const std::vector<bool> before = selectionOf(mol);

  // Odd atoms first, then the rest, out of order.
  for (Index i = 1; i < n; i += 2)
    mol.setAtomSelected(i, true);
  for (Index i = 0; i < n; i += 2)
    mol.setAtomSelected(i, true);
  EXPECT_EQ(count + 1, mol.undoStack().count());
  EXPECT_EQ(std::vector<bool>(n, true), selectionOf(mol));

  mol.undoStack().undo();
  EXPECT_EQ(before, selectionOf(mol));
  mol.undoStack().redo();
  EXPECT_EQ(std::vector<bool>(n, true), selectionOf(mol));

  // Deselecting is merged the same way.
  mol.undoStack().undo();
  for (Index i = 0; i < n; ++i)
    mol.setAtomSelected(i, false);
  EXPECT_EQ(std::vector<bool>(n, false), selectionOf(mol));
  mol.undoStack().undo();
  EXPECT_EQ(before, selectionOf(mol));
}

TEST(RWMoleculeTest, setAtomSelectedDoesNotMergeAfterTheAtomCountChanges)
{
  Molecule m;
  RWMolecule mol(m);
  buildUndoChain(mol, 4);

  mol.setAtomSelected(0, true);
  mol.setAtomSelected(1, true);
  EXPECT_EQ(1, mol.undoStack().count());

  // An atom added behind the undo stack's back leaves the selection command
  // on top, but it no longer describes the whole molecule.
  m.addAtom(6);
  ASSERT_EQ(static_cast<Index>(5), mol.atomCount());
  mol.setAtomSelected(2, true);
  mol.setAtomSelected(4, true);
  EXPECT_EQ(2, mol.undoStack().count());

  mol.undoStack().undo();
  EXPECT_EQ((std::vector<bool>{ true, true, false, false, false }),
            selectionOf(mol));
  mol.undoStack().redo();
  EXPECT_EQ((std::vector<bool>{ true, true, true, false, true }),
            selectionOf(mol));
}

TEST(RWMoleculeTest, singleEntrySettersUndoAndRedo)
{
  Molecule m;
  RWMolecule mol(m);
  buildUndoChain(mol, 4);
  std::string resName = "ALA";
  Index resNumber = 1;
  char chain = 'A';
  m.addResidue(resName, resNumber, chain);
  mol.undoStack().clear();

  const auto oldHyb = mol.hybridization(1);
  const auto oldCharge = mol.formalCharge(1);
  const auto oldColor = mol.color(1);
  const auto oldResidueColor = m.residue(0).color();
  const auto oldLayer = mol.layer(1);
  const auto oldPair = mol.bondPair(1);
  const auto oldAtomLabel = mol.atomLabel(1);
  const auto oldBondLabel = mol.bondLabel(1);

  const Avogadro::Vector3ub newColor(11, 22, 33);
  const Avogadro::Vector3ub newResidueColor(44, 55, 66);
  const std::pair<Index, Index> newPair(0, 2);

  ASSERT_TRUE(mol.setHybridization(1, Avogadro::Core::SP2));
  ASSERT_TRUE(mol.setFormalCharge(1, 2));
  ASSERT_TRUE(mol.setColor(1, newColor));
  ASSERT_TRUE(mol.setResidueColor(0, newResidueColor));
  ASSERT_TRUE(mol.setLayer(1, 2));
  ASSERT_TRUE(mol.setBondPair(1, newPair));
  ASSERT_TRUE(mol.setAtomLabel(1, "alpha"));
  ASSERT_TRUE(mol.setBondLabel(1, "beta"));
  EXPECT_EQ(8, mol.undoStack().count());

  auto expectNew = [&]() {
    EXPECT_EQ(Avogadro::Core::SP2, mol.hybridization(1));
    EXPECT_EQ(2, mol.formalCharge(1));
    EXPECT_EQ(newColor, mol.color(1));
    EXPECT_EQ(newResidueColor, m.residue(0).color());
    EXPECT_EQ(2u, mol.layer(1));
    EXPECT_EQ(newPair, mol.bondPair(1));
    EXPECT_EQ("alpha", mol.atomLabel(1));
    EXPECT_EQ("beta", mol.bondLabel(1));
  };
  auto expectOld = [&]() {
    EXPECT_EQ(oldHyb, mol.hybridization(1));
    EXPECT_EQ(oldCharge, mol.formalCharge(1));
    EXPECT_EQ(oldColor, mol.color(1));
    EXPECT_EQ(oldResidueColor, m.residue(0).color());
    EXPECT_EQ(oldLayer, mol.layer(1));
    EXPECT_EQ(oldPair, mol.bondPair(1));
    EXPECT_EQ(oldAtomLabel, mol.atomLabel(1));
    EXPECT_EQ(oldBondLabel, mol.bondLabel(1));
  };

  expectNew();
  for (int i = 0; i < 8; ++i)
    mol.undoStack().undo();
  expectOld();
  for (int i = 0; i < 8; ++i)
    mol.undoStack().redo();
  expectNew();
}

TEST(RWMoleculeTest, setIsotopeIsUndoable)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.undoStack().clear();

  ASSERT_TRUE(mol.setIsotope(1, 13));
  EXPECT_EQ(13, mol.isotope(1));
  EXPECT_EQ(0, mol.isotope(0));
  EXPECT_EQ(1, mol.undoStack().count());

  // Undo and redo each say so, with the Properties flag the property table
  // repaints its cells on.
  const auto undone = captureChanges(m, [&]() { mol.undoStack().undo(); });
  EXPECT_EQ(0, mol.isotope(1));
  ASSERT_EQ(1u, undone.size());
  EXPECT_TRUE(undone[0] & Molecule::Properties);
  const auto redone = captureChanges(m, [&]() { mol.undoStack().redo(); });
  EXPECT_EQ(13, mol.isotope(1));
  ASSERT_EQ(1u, redone.size());
  EXPECT_TRUE(redone[0] & Molecule::Properties);

  // A second change keeps its own step and restores the first value.
  ASSERT_TRUE(mol.setIsotope(1, 14));
  EXPECT_EQ(2, mol.undoStack().count());
  mol.undoStack().undo();
  EXPECT_EQ(13, mol.isotope(1));

  EXPECT_FALSE(mol.setIsotope(2, 13));
  EXPECT_EQ(2, mol.undoStack().count());
}

TEST(RWMoleculeTest, setOccupancyIsUndoable)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.undoStack().clear();

  ASSERT_TRUE(mol.setOccupancy(1, 0.5));
  EXPECT_EQ(0.5, mol.occupancy(1));
  EXPECT_EQ(1.0, mol.occupancy(0));
  EXPECT_EQ(1, mol.undoStack().count());
  EXPECT_EQ(QString("Change Atom Occupancy"), mol.undoStack().undoText());

  mol.undoStack().undo();
  EXPECT_EQ(1.0, mol.occupancy(1));
  mol.undoStack().redo();
  EXPECT_EQ(0.5, mol.occupancy(1));

  EXPECT_FALSE(mol.setOccupancy(2, 0.5));
  EXPECT_FALSE(mol.setOccupancy(1, -1.0));
  EXPECT_FALSE(mol.setOccupancy(1, std::nan("")));
  EXPECT_EQ(1, mol.undoStack().count());
  EXPECT_EQ(0.5, mol.occupancy(1));
}

TEST(RWMoleculeTest, setOccupancyEmitsChanges)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.undoStack().clear();

  const unsigned int change = Molecule::Atoms | Molecule::Properties;
  const std::vector<unsigned int> expected{ change };
  // the first edit grows the empty column, a later one sets an entry
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.setOccupancy(1, 0.5); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.setOccupancy(0, 0.25); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.undoStack().undo(); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.undoStack().undo(); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.undoStack().redo(); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.undoStack().redo(); }));
}

TEST(RWMoleculeTest, undoRemoveAtomRestoresOccupancy)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(7);
  mol.addAtom(8);
  mol.setOccupancy(0, 0.25);
  mol.setOccupancy(1, 0.5);
  mol.setOccupancy(2, 0.75);
  mol.undoStack().clear();

  mol.removeAtom(0);
  EXPECT_EQ(2u, mol.atomCount());
  EXPECT_EQ(0.75, mol.occupancy(0));
  EXPECT_EQ(0.5, mol.occupancy(1));

  mol.undoStack().undo();
  ASSERT_EQ(3u, mol.atomCount());
  EXPECT_EQ(0.25, mol.occupancy(0));
  EXPECT_EQ(0.5, mol.occupancy(1));
  EXPECT_EQ(0.75, mol.occupancy(2));
  EXPECT_EQ(6, mol.atomicNumber(0));
}

TEST(RWMoleculeTest, setAtomPosition2dIsUndoable)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.undoStack().clear();

  // No 2D positions have been set, so every atom reads as the origin.
  EXPECT_EQ(Avogadro::Vector2(0, 0), mol.atomPosition2d(2));

  const Avogadro::Vector2 p(Real(1.5), Real(-2));
  ASSERT_TRUE(mol.setAtomPosition2d(2, p));
  EXPECT_EQ(p, mol.atomPosition2d(2));
  EXPECT_EQ(p, m.atomPosition2d(2));
  EXPECT_EQ(Avogadro::Vector2(0, 0), mol.atomPosition2d(0));
  EXPECT_EQ(1, mol.undoStack().count());

  mol.undoStack().undo();
  EXPECT_EQ(Avogadro::Vector2(0, 0), mol.atomPosition2d(2));
  mol.undoStack().redo();
  EXPECT_EQ(p, mol.atomPosition2d(2));

  const Avogadro::Vector2 q(Real(3), Real(4));
  ASSERT_TRUE(mol.setAtomPosition2d(2, q));
  mol.undoStack().undo();
  EXPECT_EQ(p, mol.atomPosition2d(2));

  EXPECT_FALSE(mol.setAtomPosition2d(3, p));
  EXPECT_EQ(2, mol.undoStack().count());
}

TEST(RWMoleculeTest, setOccupancyUndoRestoresEmptyArray)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.undoStack().clear();
  ASSERT_TRUE(m.occupancies().empty());

  ASSERT_TRUE(mol.setOccupancy(1, 0.5));
  EXPECT_EQ(0.5, mol.occupancy(1));
  EXPECT_EQ(1.0, mol.occupancy(0));
  EXPECT_EQ(2u, m.occupancies().size());

  // undo puts back the shape, not just the value
  mol.undoStack().undo();
  EXPECT_TRUE(m.occupancies().empty());
  mol.undoStack().redo();
  EXPECT_EQ(0.5, mol.occupancy(1));

  // once the column is whole, edits are single entries again
  ASSERT_TRUE(mol.setOccupancy(0, 0.25));
  mol.undoStack().undo();
  EXPECT_EQ(2u, m.occupancies().size());
  EXPECT_EQ(1.0, mol.occupancy(0));
  EXPECT_EQ(0.5, mol.occupancy(1));
}

TEST(RWMoleculeTest, appendMoleculeOccupancyUndoLeavesNone)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.undoStack().clear();

  Molecule source;
  source.addAtom(8);
  source.addAtom(8);
  source.setOccupancy(1, 0.5);
  mol.appendMolecule(source, "Append");
  ASSERT_EQ(3u, mol.atomCount());
  EXPECT_EQ(0.5, mol.occupancy(2));
  EXPECT_EQ(1.0, mol.occupancy(1));

  mol.undoStack().undo();
  EXPECT_EQ(1u, mol.atomCount());
  EXPECT_TRUE(m.occupancies().empty());
  mol.undoStack().redo();
  EXPECT_EQ(0.5, mol.occupancy(2));
}

TEST(RWMoleculeTest, setDisorderIsUndoable)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.undoStack().clear();
  ASSERT_TRUE(m.disorderGroups().empty());

  ASSERT_TRUE(mol.setDisorder(1, "A", "2"));
  EXPECT_EQ("A", mol.disorderAssembly(1));
  EXPECT_EQ("2", mol.disorderGroup(1));
  EXPECT_EQ("", mol.disorderGroup(0));
  EXPECT_EQ(2u, m.disorderGroups().size());
  EXPECT_EQ(2u, m.disorderAssemblies().size());
  EXPECT_EQ(1, mol.undoStack().count());
  EXPECT_EQ(QString("Change Atom Disorder"), mol.undoStack().undoText());

  // undo puts back the shape, not just the values
  mol.undoStack().undo();
  EXPECT_TRUE(m.disorderGroups().empty());
  EXPECT_TRUE(m.disorderAssemblies().empty());
  mol.undoStack().redo();
  EXPECT_EQ("2", mol.disorderGroup(1));

  // once the columns are whole, edits are single entries again
  ASSERT_TRUE(mol.setDisorder(0, "", "-1"));
  EXPECT_EQ("-1", mol.disorderGroup(0));
  mol.undoStack().undo();
  EXPECT_EQ("", mol.disorderGroup(0));
  EXPECT_EQ(2u, m.disorderGroups().size());
  EXPECT_EQ("A", mol.disorderAssembly(1));
  mol.undoStack().redo();
  EXPECT_EQ("-1", mol.disorderGroup(0));

  EXPECT_FALSE(mol.setDisorder(2, "A", "1"));
  EXPECT_EQ(2, mol.undoStack().count());
}

TEST(RWMoleculeTest, setDisorderEmitsChanges)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.undoStack().clear();

  const unsigned int change = Molecule::Atoms | Molecule::Properties;
  const std::vector<unsigned int> expected{ change };
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.setDisorder(1, "A", "1"); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.setDisorder(0, "A", "2"); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.undoStack().undo(); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.undoStack().undo(); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.undoStack().redo(); }));
  EXPECT_EQ(expected, captureChanges(m, [&] { mol.undoStack().redo(); }));
}

TEST(RWMoleculeTest, setDisorderUndoRestoresAShortColumn)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 3; ++i)
    mol.addAtom(6);
  // only the groups have been set, and only for the first atom
  m.disorderGroups().push_back("1");
  mol.undoStack().clear();
  ASSERT_TRUE(m.disorderAssemblies().empty());

  ASSERT_TRUE(mol.setDisorder(2, "A", "2"));
  EXPECT_EQ(3u, m.disorderAssemblies().size());
  EXPECT_EQ(3u, m.disorderGroups().size());
  EXPECT_EQ("1", mol.disorderGroup(0));
  EXPECT_EQ("2", mol.disorderGroup(2));

  // each column gets its own shape back
  mol.undoStack().undo();
  EXPECT_TRUE(m.disorderAssemblies().empty());
  EXPECT_EQ(1u, m.disorderGroups().size());
  EXPECT_EQ("1", mol.disorderGroup(0));
  mol.undoStack().redo();
  EXPECT_EQ(3u, m.disorderAssemblies().size());
  EXPECT_EQ("A", mol.disorderAssembly(2));
}

TEST(RWMoleculeTest, undoRemoveAtomRestoresDisorder)
{
  Molecule m;
  RWMolecule mol(m);
  for (int i = 0; i < 3; ++i)
    mol.addAtom(6);
  mol.setDisorder(0, "A", "1");
  mol.setDisorder(1, "A", "2");
  mol.setDisorder(2, "B", "3");
  mol.undoStack().clear();

  mol.removeAtom(0);
  EXPECT_EQ("3", mol.disorderGroup(0));
  EXPECT_EQ("2", mol.disorderGroup(1));
  mol.undoStack().undo();
  EXPECT_EQ("1", mol.disorderGroup(0));
  EXPECT_EQ("2", mol.disorderGroup(1));
  EXPECT_EQ("3", mol.disorderGroup(2));
  EXPECT_EQ("B", mol.disorderAssembly(2));
}

TEST(RWMoleculeTest, appendMoleculeCarriesDisorder)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.undoStack().clear();

  Molecule source;
  source.addAtom(8);
  source.addAtom(8);
  source.setDisorder(1, "A", "2");
  mol.appendMolecule(source, "Append");
  ASSERT_EQ(3u, mol.atomCount());
  EXPECT_EQ("A", mol.disorderAssembly(2));
  EXPECT_EQ("2", mol.disorderGroup(2));
  EXPECT_EQ("", mol.disorderGroup(1));

  mol.undoStack().undo();
  EXPECT_EQ(1u, mol.atomCount());
  EXPECT_TRUE(m.disorderGroups().empty());
}

TEST(RWMoleculeTest, appendMoleculeKeepLayersCoversLayerZero)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  m.layer().addLayer();
  m.layer().setActiveLayer(1);
  ASSERT_EQ(1u, m.layer().activeLayer());
  mol.undoStack().clear();

  // every source atom is on layer 0, so the source has a single layer
  Molecule source;
  source.addAtom(8);
  source.addAtom(8);
  ASSERT_EQ(0u, source.layer().maxLayer());

  mol.appendMolecule(source, "Append", true);
  ASSERT_EQ(3u, mol.atomCount());
  EXPECT_EQ(0u, m.layer(1));
  EXPECT_EQ(0u, m.layer(2));

  mol.appendMolecule(source, "Append", false);
  ASSERT_EQ(5u, mol.atomCount());
  EXPECT_EQ(1u, m.layer(3));
  EXPECT_EQ(1u, m.layer(4));
}

TEST(RWMoleculeTest, setAtomPosition2dUndoRestoresEmptyArray)
{
  Molecule m;
  RWMolecule mol(m);
  mol.addAtom(6);
  mol.addAtom(6);
  mol.undoStack().clear();
  ASSERT_TRUE(mol.atomPositions2d().empty());

  const Avogadro::Vector2 p(Real(1.5), Real(-2));
  ASSERT_TRUE(mol.setAtomPosition2d(1, p));
  EXPECT_EQ(2, mol.atomPositions2d().size());

  // Undo takes the molecule back to having no 2D coordinates at all, not to
  // a full array of origins.
  mol.undoStack().undo();
  EXPECT_TRUE(mol.atomPositions2d().empty());
  EXPECT_TRUE(m.atomPositions2d().empty());

  mol.undoStack().redo();
  ASSERT_EQ(2, mol.atomPositions2d().size());
  EXPECT_EQ(p, mol.atomPosition2d(1));
  EXPECT_EQ(Avogadro::Vector2(0, 0), mol.atomPosition2d(0));

  // With the array full, a later edit undoes to the earlier value and keeps
  // the array full.
  const Avogadro::Vector2 q(Real(3), Real(4));
  ASSERT_TRUE(mol.setAtomPosition2d(0, q));
  mol.undoStack().undo();
  ASSERT_EQ(2, mol.atomPositions2d().size());
  EXPECT_EQ(Avogadro::Vector2(0, 0), mol.atomPosition2d(0));
  EXPECT_EQ(p, mol.atomPosition2d(1));
}

// Reordering the atoms that are left must take their unique ids along.
TEST(RWMoleculeTest, removeAtomsKeepingOrderKeepsUniqueIds)
{
  Molecule mol;
  for (unsigned char number : { 6, 7, 8, 9 })
    mol.addAtom(number);
  Avogadro::Core::removeAtomsKeepingOrder(mol, { true, false, false, false });
  ASSERT_EQ(mol.atomCount(), 3u);
  for (Index id = 1; id < 4; ++id) {
    ASSERT_TRUE(mol.atomByUniqueId(id).isValid()) << id;
    EXPECT_EQ(mol.atomByUniqueId(id).index(), id - 1) << id;
    EXPECT_EQ(mol.atomByUniqueId(id).atomicNumber(), 6 + id) << id;
  }
}

// A packing view removes the atoms outside the range, which must leave the
// unique ids consistent, and undo must bring them back.
TEST(RWMoleculeTest, buildSupercellRemovingAtomsUndoRedo)
{
  Molecule mol;
  mol.setUnitCell(new Avogadro::Core::UnitCell(
    Vector3(10.0, 0.0, 0.0), Vector3(0.0, 10.0, 0.0), Vector3(0.0, 0.0, 10.0)));
  mol.addAtom(6).setPosition3d(Vector3(8.0, 1.0, 1.0));
  mol.addAtom(7).setPosition3d(Vector3(1.0, 1.0, 1.0));
  RWMolecule* rw = mol.undoMolecule();
  rw->buildSupercell(Vector3(-0.5, 0.0, 0.0), Vector3(0.5, 1.0, 1.0));

  ASSERT_EQ(mol.atomCount(), 2u);
  EXPECT_EQ(mol.atomicNumber(0), 7);
  EXPECT_EQ(mol.atomicNumber(1), 6);
  for (Index i = 0; i < mol.atomCount(); ++i)
    EXPECT_EQ(mol.atomByUniqueId(mol.atomUniqueId(i)).index(), i);

  rw->undoStack().undo();
  ASSERT_EQ(mol.atomCount(), 2u);
  EXPECT_EQ(mol.atomicNumber(0), 6);
  EXPECT_NEAR(mol.atomPosition3d(0).x(), 8.0, 1e-6);
  rw->undoStack().redo();
  EXPECT_EQ(mol.atomicNumber(0), 7);
}

// The integer form is the range form starting at the origin.
TEST(RWMoleculeTest, buildSupercellIntegerRepeats)
{
  Molecule mol;
  mol.setUnitCell(new Avogadro::Core::UnitCell(
    Vector3(10.0, 0.0, 0.0), Vector3(0.0, 10.0, 0.0), Vector3(0.0, 0.0, 10.0)));
  mol.addAtom(6).setPosition3d(Vector3(1.0, 1.0, 1.0));
  mol.addAtom(8).setPosition3d(Vector3(2.2, 1.0, 1.0));
  mol.addBond(Index(0), Index(1), 2);
  RWMolecule* rw = mol.undoMolecule();

  unsigned int changes = 0;
  QObject::connect(&mol, &Molecule::changed,
                   [&changes](unsigned int change) { changes |= change; });
  rw->buildSupercell(2, 1, 1);
  EXPECT_EQ(mol.atomCount(), 4u);
  EXPECT_EQ(mol.bondCount(), 2u);
  EXPECT_NEAR(mol.unitCell()->a(), 20.0, 1e-6);
  EXPECT_TRUE(changes & Molecule::Bonds);
  EXPECT_EQ(rw->undoStack().count(), 1);

  // a repeat of zero is refused, without an undo step
  rw->buildSupercell(0, 1, 1);
  EXPECT_EQ(mol.atomCount(), 4u);
  EXPECT_EQ(rw->undoStack().count(), 1);

  rw->undoStack().undo();
  EXPECT_EQ(mol.atomCount(), 2u);
  EXPECT_NEAR(mol.unitCell()->a(), 10.0, 1e-6);
}

// The reduction fills the cell first, which has to be one undo step.
TEST(RWMoleculeTest, niggliReduceCellFillsAndUndoes)
{
  Molecule mol;
  mol.setUnitCell(new Avogadro::Core::UnitCell(
    Vector3(9.0, 0.0, 0.0), Vector3(0.0, 6.0, 0.0), Vector3(0.0, 0.0, 7.0)));
  mol.addAtom(6).setPosition3d(Vector3(0.9, 1.2, 2.1));
  const unsigned short hall =
    Avogadro::Core::SpaceGroups::hallNumber("P 1 21 1");
  mol.setHallNumber(hall);

  RWMolecule* rw = mol.undoMolecule();
  rw->niggliReduceCell();
  EXPECT_EQ(mol.atomCount(), 2u);
  EXPECT_EQ(mol.hallNumber(), 1);
  EXPECT_EQ(rw->undoStack().count(), 1);

  rw->undoStack().undo();
  EXPECT_EQ(mol.atomCount(), 1u);
  EXPECT_EQ(mol.hallNumber(), hall);
  EXPECT_NEAR(mol.unitCell()->a(), 9.0, 1e-6);
}

namespace {

using PackingMode = Avogadro::Core::CrystalTools::PackingMode;
using CrystalTools = Avogadro::Core::CrystalTools;

// A C=O molecule in a P 21/c cell (hall number 81) with the oxygen on a second
// layer.
void buildAsymmetricUnit(Molecule& mol)
{
  mol.setUnitCell(new Avogadro::Core::UnitCell(
    Vector3(9.0, 0.0, 0.0), Vector3(0.0, 10.0, 0.0), Vector3(0.0, 0.0, 11.0)));
  mol.addAtom(6).setPosition3d(Vector3(1.0, 1.5, 2.0));
  mol.addAtom(8).setPosition3d(Vector3(2.1, 1.5, 2.0));
  mol.addBond(Index(0), Index(1), 2);
  mol.setHallNumber(81);
  mol.layer().addAtom(1, 1);
}

// Everything packing can change.
struct Structure
{
  explicit Structure(const Molecule& mol)
    : numbers(mol.atomicNumbers()), positions(mol.atomPositions3d()),
      orders(mol.bondOrders()), cell(mol.unitCell()->cellMatrix()),
      hall(mol.hallNumber()),
      operations(Avogadro::Core::SpaceGroups::storedOperations(mol))
  {
    for (const auto& pair : mol.bondPairs())
      bonds.push_back(pair);
    for (Index i = 0; i < mol.atomCount(); ++i)
      layers.push_back(mol.layer().getLayerID(i));
  }

  bool operator==(const Structure& o) const
  {
    return numbers == o.numbers && positions == o.positions &&
           bonds == o.bonds && orders == o.orders && cell == o.cell &&
           hall == o.hall && operations == o.operations && layers == o.layers;
  }

  Array<unsigned char> numbers;
  Array<Vector3> positions;
  std::vector<std::pair<Index, Index>> bonds;
  Array<unsigned char> orders;
  Avogadro::Matrix3 cell;
  unsigned short hall;
  std::vector<std::string> operations;
  std::vector<size_t> layers;
};

CrystalTools::PackingResult packInto(Molecule& mol, PackingMode mode,
                                     double low, double high, bool fill)
{
  return mol.undoMolecule()->packCrystal(Vector3::Constant(low),
                                         Vector3::Constant(high), mode, fill,
                                         CrystalTools::PerceivePeriodicBonds);
}

void expectUndoRedo(Molecule& mol, const Structure& before)
{
  QUndoStack& stack = mol.undoMolecule()->undoStack();
  const Structure after(mol);
  stack.undo();
  EXPECT_TRUE(Structure(mol) == before);
  expectIdsConsistent(mol);
  stack.redo();
  EXPECT_TRUE(Structure(mol) == after);
  expectIdsConsistent(mol);
}

} // namespace

// Filling and packing are one step, and undo restores all of it.
TEST(RWMoleculeTest, packCrystalFillUndoRedo)
{
  Molecule mol;
  buildAsymmetricUnit(mol);
  const Structure before(mol);

  ASSERT_TRUE(
    packInto(mol, PackingMode::MoleculesCentroid, 0, 2, true).success);
  EXPECT_EQ(mol.atomCount(), 64u);
  EXPECT_EQ(mol.bondCount(), 32u);
  EXPECT_EQ(mol.hallNumber(), 1);
  EXPECT_EQ(mol.undoMolecule()->undoStack().count(), 1);
  EXPECT_EQ(mol.undoMolecule()->undoStack().undoText(), "Pack Crystal");
  for (Index i = 0; i < mol.atomCount(); ++i)
    EXPECT_EQ(mol.layer(i), mol.atomicNumber(i) == 8 ? 1u : 0u);
  expectUndoRedo(mol, before);
}

TEST(RWMoleculeTest, packCrystalReportsFilling)
{
  Molecule mol;
  buildAsymmetricUnit(mol);
  EXPECT_FALSE(
    packInto(mol, PackingMode::MoleculesCentroid, 0, 2, false).filled);
  mol.undoMolecule()->undoStack().undo();
  EXPECT_TRUE(packInto(mol, PackingMode::MoleculesCentroid, 0, 2, true).filled);
  // The cell is P1 now, so there is nothing to fill.
  EXPECT_FALSE(packInto(mol, PackingMode::Atoms, 0, 2, true).filled);

  // Not reported if the packing fails, as nothing was changed.
  mol.undoMolecule()->undoStack().undo();
  mol.undoMolecule()->undoStack().undo();
  const auto failed = packInto(mol, PackingMode::Atoms, 0, 10000, true);
  EXPECT_TRUE(failed.tooManyAtoms);
  EXPECT_FALSE(failed.filled);
}

TEST(RWMoleculeTest, packCrystalStoredOperationsUndoRedo)
{
  Molecule mol;
  buildAsymmetricUnit(mol);
  ASSERT_TRUE(Avogadro::Core::SpaceGroups::setStoredOperations(
    mol, { "x,y,z", "-x+1/4,-y,-z" }, "shifted"));
  const Structure before(mol);

  ASSERT_TRUE(packInto(mol, PackingMode::Atoms, 0, 2, true).success);
  EXPECT_EQ(mol.atomCount(), 32u);
  EXPECT_EQ(mol.undoMolecule()->undoStack().undoText(), "Build Super Cell");
  EXPECT_TRUE(Avogadro::Core::SpaceGroups::storedOperations(mol).empty());
  expectUndoRedo(mol, before);
}

TEST(RWMoleculeTest, packCrystalFailureChangesNothing)
{
  Molecule mol;
  buildAsymmetricUnit(mol);
  const Structure before(mol);
  unsigned int changes = 0;
  QObject::connect(&mol, &Molecule::changed,
                   [&changes](unsigned int change) { changes |= change; });

  // no whole molecule, an empty range, and too many atoms
  EXPECT_TRUE(
    packInto(mol, PackingMode::MoleculesAllAtoms, 0.4, 0.5, true).nothingFits);
  EXPECT_FALSE(packInto(mol, PackingMode::Atoms, 1, 1, true).success);
  EXPECT_TRUE(packInto(mol, PackingMode::Atoms, -100, 100, true).tooManyAtoms);

  EXPECT_TRUE(Structure(mol) == before);
  EXPECT_EQ(mol.undoMolecule()->undoStack().count(), 0);
  EXPECT_EQ(changes, 0u);
}

// The original cell with nothing to add is a success without an undo step.
TEST(RWMoleculeTest, packCrystalNoChangeHasNoUndoStep)
{
  Molecule mol;
  buildAsymmetricUnit(mol);
  EXPECT_TRUE(packInto(mol, PackingMode::Atoms, 0, 1, false).success);
  EXPECT_EQ(mol.undoMolecule()->undoStack().count(), 0);

  ASSERT_TRUE(packInto(mol, PackingMode::Atoms, 0, 1, true).success);
  EXPECT_EQ(mol.atomCount(), 8u);
  EXPECT_EQ(mol.undoMolecule()->undoStack().count(), 1);
  EXPECT_TRUE(packInto(mol, PackingMode::Atoms, 0, 1, true).success);
  EXPECT_EQ(mol.undoMolecule()->undoStack().count(), 1);
}
