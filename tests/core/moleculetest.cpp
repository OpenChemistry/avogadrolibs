/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "shadowmolecule.h"
#include "utils.h"

#include <gtest/gtest.h>
#include <algorithm>
#include <cmath>

#include <map>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

#include <limits>
#include <random>

#include <avogadro/core/array.h>
#include <avogadro/core/color3f.h>
#include <avogadro/core/constraint.h>
#include <avogadro/core/cube.h>
#include <avogadro/core/elements.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/core/mesh.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/propertymap.h>
#include <avogadro/core/residue.h>
#include <avogadro/core/spacegroups.h>
#include <avogadro/core/unitcell.h>
#include <avogadro/core/vector.h>

using Avogadro::Index;
using Avogadro::MatrixX;
using Avogadro::Vector2;
using Avogadro::Vector3;
using Avogadro::Vector3f;
using Avogadro::Vector3i;
using Avogadro::Core::Array;
using Avogadro::Core::Atom;
using Avogadro::Core::Bond;
using Avogadro::Core::Color3f;
using Avogadro::Core::Cube;
using Avogadro::Core::Mesh;
using Avogadro::Core::Molecule;
using Avogadro::Core::PropertyMap;
using Avogadro::Core::UnitCell;
using Avogadro::Core::Variant;
using Avogadro::Core::VariantMap;

namespace {

// Counts live instances so a test can see a basis set being leaked.
class CountingBasisSet : public Avogadro::Core::BasisSet
{
public:
  static int liveCount;

  CountingBasisSet() { ++liveCount; }
  CountingBasisSet(const CountingBasisSet& other) : BasisSet(other)
  {
    ++liveCount;
  }
  ~CountingBasisSet() override { --liveCount; }

  BasisSet* clone() const override { return new CountingBasisSet(*this); }
  unsigned int molecularOrbitalCount(ElectronType = Paired) const override
  {
    return 0;
  }
  bool isValid() override { return true; }
};

int CountingBasisSet::liveCount = 0;

} // namespace

class MoleculeTest : public testing::Test
{
public:
  MoleculeTest();

protected:
  Molecule m_testMolecule;
};

MoleculeTest::MoleculeTest()
{
  Atom o1 = m_testMolecule.addAtom(8);
  Atom h2 = m_testMolecule.addAtom(1);
  Atom h3 = m_testMolecule.addAtom(1);

  o1.setPosition3d(Vector3(0, 0, 0));
  h2.setPosition3d(Vector3(0.6, -0.5, 0));
  h3.setPosition3d(Vector3(-0.6, -0.5, 0));

  o1.setPosition2d(Vector2(0, 0));
  h2.setPosition2d(Vector2(0.6, -0.5));
  h3.setPosition2d(Vector2(-0.6, -0.5));

  // Add some data
  VariantMap data;
  data.setValue("test", Variant("test"));
  m_testMolecule.setDataMap(data);

  // Add some bonds
  m_testMolecule.perceiveBondsSimple();

  Mesh* mesh = m_testMolecule.addMesh();

  Array<Vector3f> vertices;
  Array<Vector3f> normals;
  Array<Color3f> colors;

  Color3f color = Color3f(23, 23, 23);
  colors.push_back(color);

  Vector3f vec(1.2f, 1.3f, 1.4f);

  vertices.push_back(vec);
  normals.push_back(vec);

  mesh->setColors(colors);
  mesh->setNormals(normals);
  mesh->setVertices(vertices);
  mesh->setIsoValue(1.2f);
  mesh->setName("testmesh");
  mesh->setOtherMesh(1);
  mesh->setStable(false);
}

TEST_F(MoleculeTest, addAtom)
{
  Molecule molecule;
  EXPECT_EQ(molecule.atomCount(), static_cast<Index>(0));

  Avogadro::Core::Atom atom = molecule.addAtom(6);
  EXPECT_EQ(atom.isValid(), true);
  EXPECT_EQ(molecule.atomCount(), static_cast<Index>(1));
  EXPECT_EQ(atom.index(), 0);
  EXPECT_EQ(atom.atomicNumber(), static_cast<unsigned char>(6));

  Avogadro::Core::Atom atom2 = molecule.addAtom(1);
  EXPECT_EQ(atom2.isValid(), true);
  EXPECT_EQ(molecule.atomCount(), static_cast<Index>(2));
  EXPECT_EQ(atom2.index(), 1);
  EXPECT_EQ(atom2.atomicNumber(), static_cast<unsigned char>(1));
}

TEST_F(MoleculeTest, removeAtom)
{
  Molecule molecule;
  Atom atom0 = molecule.addAtom(6);
  Atom atom1 = molecule.addAtom(1);
  Atom atom2 = molecule.addAtom(1);
  Atom atom3 = molecule.addAtom(1);
  Atom atom4 = molecule.addAtom(1);
  molecule.addBond(atom0, atom1, 1);
  molecule.addBond(atom0, atom2, 1);
  molecule.addBond(atom0, atom3, 1);
  molecule.addBond(atom0, atom4, 1);

  EXPECT_EQ(5, molecule.atomCount());
  EXPECT_EQ(4, molecule.bondCount());

  molecule.removeAtom(atom0);

  EXPECT_EQ(4, molecule.atomCount());
  EXPECT_EQ(0, molecule.bondCount());

  molecule.clearAtoms();

  EXPECT_EQ(0, molecule.atomCount());
}

TEST_F(MoleculeTest, clearAtomsResetsAtomKeyedState)
{
  Molecule molecule;
  Atom a0 = molecule.addAtom(6);
  Atom a1 = molecule.addAtom(1);
  Atom a2 = molecule.addAtom(1);
  molecule.addBond(a0, a1, 1);
  molecule.addBond(a0, a2, 1);

  // residues hold atom indices and must not survive clearAtoms()
  std::string resName("MOL");
  Avogadro::Index resNumber = 1;
  char chain = 'A';
  molecule.addResidue(resName, resNumber, chain);
  molecule.residueProperties().setString("kind", 0, "ligand");

  // conformer-keyed and per-atom-trajectory state
  Array<Vector3> coords(3, Vector3(0.0, 0.0, 0.0));
  molecule.setCoordinate3d(coords, 0);
  molecule.setCoordinate3d(coords, 1);
  molecule.conformerProperties().setDouble("energy", 0, -1.0);
  molecule.setVelocities(coords, 0);
  molecule.setTimeStep(0.5, 0);

  // selection is atom-indexed
  molecule.setAtomSelected(0, true);

  molecule.clearAtoms();

  EXPECT_EQ(0, molecule.atomCount());
  EXPECT_EQ(0, molecule.bondCount());
  EXPECT_EQ(static_cast<Avogadro::Index>(0), molecule.residueCount());
  EXPECT_TRUE(molecule.residueProperties().empty());
  EXPECT_EQ(static_cast<size_t>(0), molecule.coordinate3dCount());
  EXPECT_TRUE(molecule.conformerProperties().empty());
  EXPECT_TRUE(molecule.isSelectionEmpty());
}

TEST_F(MoleculeTest, addBond)
{
  Molecule molecule;
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(0));

  Atom a = molecule.addAtom(1);
  Atom b = molecule.addAtom(1);
  Bond bondAB = molecule.addBond(a, b);
  EXPECT_TRUE(bondAB.isValid());
  EXPECT_EQ(bondAB.molecule(), &molecule);
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(1));
  EXPECT_EQ(bondAB.index(), static_cast<Index>(0));
  EXPECT_EQ(bondAB.atom1().index(), a.index());
  EXPECT_EQ(bondAB.atom2().index(), b.index());
  EXPECT_EQ(bondAB.order(), static_cast<unsigned char>(1));

  Atom c = molecule.addAtom(1);
  Bond bondBC = molecule.addBond(b, c, 2);
  EXPECT_TRUE(bondBC.isValid());
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(2));
  EXPECT_EQ(bondBC.index(), static_cast<Index>(1));
  EXPECT_EQ(bondBC.order(), static_cast<unsigned char>(2));

  // try to lookup nonexistent bond
  Bond bond = molecule.bond(a, c);
  EXPECT_FALSE(bond.isValid());

  // try to lookup bond between a and b
  bond = molecule.bond(a, b);
  EXPECT_TRUE(bond.isValid());
  EXPECT_EQ(bond.molecule(), &molecule);
  EXPECT_EQ(bond.atom1().index(), a.index());
  EXPECT_EQ(bond.atom2().index(), b.index());

  // try to lookup bond between b and c by index
  bond = molecule.bond(1);
  EXPECT_TRUE(bond.isValid());
  EXPECT_EQ(bond.molecule(), &molecule);
  EXPECT_EQ(bond.atom1().index(), b.index());
  EXPECT_EQ(bond.atom2().index(), c.index());
}

// An atom cannot be bonded to itself. Before, bond(a, a) answered with any
// bond of a, so addBond(a, a, order) overwrote the order of an unrelated bond
// (or, for an atom without bonds, added a self-edge to the graph).
TEST_F(MoleculeTest, addBondRefusesSelfBond)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(8);
  molecule.addBond(0, 1, 2);
  molecule.setPartialCharges("test", MatrixX::Constant(2, 1, 0.5));

  EXPECT_FALSE(molecule.addBond(0, 0).isValid());
  EXPECT_FALSE(molecule.addBond(1, 1, 3).isValid());

  // Nothing changed, not even the charges a real addBond() discards.
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(1));
  EXPECT_EQ(molecule.bondOrder(0), 2);
  EXPECT_FALSE(molecule.bond(0, 0).isValid());
  EXPECT_EQ(molecule.graph().edges(0).size(), static_cast<size_t>(1));
  EXPECT_FALSE(molecule.partialChargeTypes().empty());

  // An ordinary bond removal still undoes through its snapshot.
  const Avogadro::Core::BondSnapshot snapshot = molecule.bondSnapshot(0);
  ASSERT_TRUE(molecule.removeBond(0));
  ASSERT_TRUE(molecule.restoreBondSnapshot(0, snapshot));
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(1));
  EXPECT_EQ(molecule.bondOrder(0), 2);
}

TEST_F(MoleculeTest, removeBond)
{
  Molecule molecule;
  Atom a = molecule.addAtom(1);
  Atom b = molecule.addAtom(1);
  Bond bondAB = molecule.addBond(a, b);
  Atom c = molecule.addAtom(1);
  molecule.addBond(b, c, 2);

  EXPECT_EQ(3, molecule.atomCount());
  EXPECT_EQ(2, molecule.bondCount());
  EXPECT_TRUE(molecule.bond(a, b).isValid());
  EXPECT_TRUE(molecule.bond(b, c).isValid());

  molecule.removeBond(bondAB);

  EXPECT_EQ(3, molecule.atomCount());
  EXPECT_EQ(1, molecule.bondCount());
  EXPECT_FALSE(molecule.bond(a, b).isValid());
  EXPECT_TRUE(molecule.bond(b, c).isValid());

  molecule.clearBonds();

  EXPECT_EQ(0, molecule.bondCount());
}

TEST_F(MoleculeTest, findBond)
{
  Molecule molecule;
  Atom a1 = molecule.addAtom(5);
  Atom a2 = molecule.addAtom(6);
  Bond b = molecule.addBond(a1, a2, 1);

  EXPECT_EQ(molecule.bond(a1, a2).index(), b.index());
  EXPECT_EQ(molecule.bond(a2, a1).index(), b.index());

  Array<Bond> bonds = molecule.bonds(a1);
  EXPECT_EQ(bonds.size(), 1);

  Atom a3 = molecule.addAtom(7);
  molecule.addBond(a1, a3, 1);
  EXPECT_EQ(molecule.bonds(a1).size(), 2);
  EXPECT_EQ(molecule.bonds(a3).size(), 1);
}

TEST_F(MoleculeTest, setData)
{
  Molecule molecule;
  molecule.setData("name", "ethanol");
  EXPECT_EQ(molecule.data("name").toString(), "ethanol");
}

TEST_F(MoleculeTest, dataMap)
{
  Molecule molecule;
  molecule.setData("name", "ethanol");
  molecule.setData("formula", "C2H6O");
  VariantMap varMap = molecule.dataMap();
  varMap.setValue("SMILES", "CCO");
  molecule.setDataMap(varMap);
  molecule.dataMap().setValue("CAS", "64-17-5");

  std::vector<std::string> dataNames = molecule.dataMap().names();
  EXPECT_EQ(dataNames.size(), 4);
  EXPECT_EQ(molecule.hasData("name"), true);
  EXPECT_EQ(molecule.hasData("invalid"), false);
  EXPECT_EQ(molecule.data("name").toString(), "ethanol");
  EXPECT_EQ(molecule.data("formula").toString(), "C2H6O");
  EXPECT_EQ(molecule.data("SMILES").toString(), "CCO");
  EXPECT_EQ(molecule.data("CAS").toString(), "64-17-5");
}

TEST_F(MoleculeTest, perceiveBondsSimple)
{
  Molecule molecule;
  Atom o1 = molecule.addAtom(8);
  Atom h2 = molecule.addAtom(1);
  Atom h3 = molecule.addAtom(1);

  o1.setPosition3d(Vector3(0, 0, 0));
  h2.setPosition3d(Vector3(0.6, -0.5, 0));
  h3.setPosition3d(Vector3(-0.6, -0.5, 0));
  EXPECT_EQ(molecule.bondCount(), 0);

  molecule.perceiveBondsSimple();
  EXPECT_EQ(molecule.bondCount(), 2);
  EXPECT_TRUE(molecule.bond(o1, h2).isValid());
  EXPECT_TRUE(molecule.bond(o1, h3).isValid());
  EXPECT_FALSE(molecule.bond(h2, h3).isValid());
}

namespace {

// Adds an H2O with its oxygen at @a origin.
void addWater(Molecule& molecule, const Vector3& origin)
{
  Atom o = molecule.addAtom(8);
  Atom h1 = molecule.addAtom(1);
  Atom h2 = molecule.addAtom(1);
  o.setPosition3d(origin);
  h1.setPosition3d(origin + Vector3(0.6, -0.5, 0.0));
  h2.setPosition3d(origin + Vector3(-0.6, -0.5, 0.0));
}

} // namespace

// A molecule spanning more than 1000 bond-search distances used to lose the
// bonds past the 1000th bin of the neighbor grid.
TEST_F(MoleculeTest, perceiveBondsSimpleLongChain)
{
  const int waters = 1500;
  Molecule molecule;
  for (int i = 0; i < waters; ++i)
    addWater(molecule, Vector3(6.0 * i, 0.0, 0.0));
  ASSERT_EQ(molecule.atomCount(), static_cast<Index>(3 * waters));

  molecule.perceiveBondsSimple();
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(2 * waters));
  // the far end in particular
  const Index last = 3 * (waters - 1);
  EXPECT_TRUE(molecule.bond(last, last + 1).isValid());
  EXPECT_TRUE(molecule.bond(last, last + 2).isValid());
}

// A sparse box too big for one neighbor bin per search distance (a solvated
// system) used to get no bonds at all.
TEST_F(MoleculeTest, perceiveBondsSimpleLargeBox)
{
  Molecule molecule;
  for (int corner = 0; corner < 8; ++corner) {
    addWater(molecule,
             Vector3((corner & 1) ? 1000.0 : 0.0, (corner & 2) ? 1000.0 : 0.0,
                     (corner & 4) ? 1000.0 : 0.0));
  }

  molecule.perceiveBondsSimple();
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(16));
}

TEST_F(MoleculeTest, copy)
{
  Molecule copy(m_testMolecule);

  assertEqual(m_testMolecule, copy);
}

TEST_F(MoleculeTest, assignment)
{
  Molecule assign;
  assign = m_testMolecule;

  assertEqual(m_testMolecule, assign);
}

// Helper for property-map copy/move tests: populates one of each column type
// (double, int, string, matrix) on atomProperties so a single fixture exercises
// the full PropertyMap surface.
static void populateAtomProperties(Molecule& m)
{
  m.addAtom(6);
  m.addAtom(1);
  m.atomProperties().setDouble("charge", 0, -0.5);
  m.atomProperties().setInt("type", 1, 7);
  m.atomProperties().setString("label", 0, "alpha");
  MatrixX tensor(2, 2);
  tensor << 1.0, 2.0, 3.0, 4.0;
  m.atomProperties().setMatrix("tensor", 0, tensor);
}

TEST_F(MoleculeTest, propertyMapCopyConstruct)
{
  Molecule original;
  populateAtomProperties(original);

  Molecule copy(original);

  EXPECT_DOUBLE_EQ(*copy.atomProperties().getDouble("charge", 0), -0.5);
  EXPECT_EQ(*copy.atomProperties().getInt("type", 1), 7);
  EXPECT_EQ(*copy.atomProperties().getString("label", 0), "alpha");
  ASSERT_TRUE(copy.atomProperties().getMatrix("tensor", 0).has_value());
  MatrixX expected(2, 2);
  expected << 1.0, 2.0, 3.0, 4.0;
  EXPECT_TRUE(copy.atomProperties().getMatrix("tensor", 0)->isApprox(expected));

  // Deep copy: mutating the copy must not bleed back into the original.
  copy.atomProperties().setDouble("charge", 0, 99.0);
  EXPECT_DOUBLE_EQ(*original.atomProperties().getDouble("charge", 0), -0.5);
}

TEST_F(MoleculeTest, propertyMapCopyAssign)
{
  Molecule original;
  populateAtomProperties(original);

  // Pre-populate destination with different data to verify it gets overwritten.
  Molecule assigned;
  assigned.addAtom(8);
  assigned.atomProperties().setDouble("charge", 0, 99.0);
  assigned.atomProperties().setString("stale", 0, "should be replaced");

  assigned = original;

  EXPECT_DOUBLE_EQ(*assigned.atomProperties().getDouble("charge", 0), -0.5);
  EXPECT_EQ(*assigned.atomProperties().getInt("type", 1), 7);
  EXPECT_EQ(*assigned.atomProperties().getString("label", 0), "alpha");
  ASSERT_TRUE(assigned.atomProperties().getMatrix("tensor", 0).has_value());
  // Pre-existing column that did not exist in source must be gone.
  EXPECT_FALSE(assigned.atomProperties().hasStrings("stale"));

  // Deep copy.
  assigned.atomProperties().setDouble("charge", 0, 42.0);
  EXPECT_DOUBLE_EQ(*original.atomProperties().getDouble("charge", 0), -0.5);
}

// Molecule's move operations move m_data rather than copying it. VariantMap
// declares a defaulted destructor, which suppresses its implicit move
// constructor unless the moves are declared too -- and if that regresses,
// std::move(m_data) silently becomes a copy again with nothing to flag it.
//
// Compare VariantMap against the map it wraps rather than asserting noexcept
// outright. Whether std::map's move is noexcept is an implementation choice --
// libc++ and libstdc++ say yes, MSVC does not -- so an absolute assertion here
// would be testing the standard library rather than this class. If VariantMap
// loses its move constructor it falls back to copying the map, which allocates
// and so is never noexcept, and the two sides stop matching.
namespace {
using VariantMapStorage = std::map<std::string, Variant>;
} // namespace

static_assert(std::is_nothrow_move_constructible<VariantMap>::value ==
                std::is_nothrow_move_constructible<VariantMapStorage>::value,
              "VariantMap no longer moves as well as the map it wraps: a "
              "user-declared destructor has suppressed its move constructor, "
              "so Molecule's move constructor is silently copying m_data.");
static_assert(std::is_nothrow_move_assignable<VariantMap>::value ==
                std::is_nothrow_move_assignable<VariantMapStorage>::value,
              "VariantMap no longer moves as well as the map it wraps: a "
              "user-declared destructor has suppressed its move assignment, "
              "so Molecule's move assignment is silently copying m_data.");

TEST_F(MoleculeTest, moveTransfersDataAndSpectra)
{
  Molecule original;
  original.addAtom(6);
  original.setData("name", Variant(std::string("ethane")));
  MatrixX ir(2, 2);
  ir << 1.0, 2.0, 3.0, 4.0;
  original.setSpectra("IR", ir);
  original.addConstraint(1.5, 0, 0);

  Molecule moved(std::move(original));

  EXPECT_EQ(moved.data("name").toString(), "ethane");
  EXPECT_TRUE(moved.spectra("IR").isApprox(ir));
  EXPECT_EQ(moved.constraints().size(), 1u);
}

TEST_F(MoleculeTest, moveAssignTransfersDataAndSpectra)
{
  Molecule original;
  original.addAtom(6);
  original.setData("name", Variant(std::string("ethane")));
  MatrixX ir(2, 2);
  ir << 1.0, 2.0, 3.0, 4.0;
  original.setSpectra("IR", ir);

  Molecule target;
  target.addAtom(8);
  target.setData("name", Variant(std::string("water")));

  target = std::move(original);

  EXPECT_EQ(target.data("name").toString(), "ethane");
  EXPECT_TRUE(target.spectra("IR").isApprox(ir));
}

TEST_F(MoleculeTest, propertyMapMoveConstruct)
{
  Molecule original;
  populateAtomProperties(original);

  Molecule moved(std::move(original));

  EXPECT_DOUBLE_EQ(*moved.atomProperties().getDouble("charge", 0), -0.5);
  EXPECT_EQ(*moved.atomProperties().getInt("type", 1), 7);
  EXPECT_EQ(*moved.atomProperties().getString("label", 0), "alpha");
  ASSERT_TRUE(moved.atomProperties().getMatrix("tensor", 0).has_value());
  MatrixX expected(2, 2);
  expected << 1.0, 2.0, 3.0, 4.0;
  EXPECT_TRUE(
    moved.atomProperties().getMatrix("tensor", 0)->isApprox(expected));
}

TEST_F(MoleculeTest, propertyMapMoveAssign)
{
  Molecule original;
  populateAtomProperties(original);

  Molecule target;
  target.addAtom(8);
  target.atomProperties().setDouble("charge", 0, 99.0);

  target = std::move(original);

  EXPECT_DOUBLE_EQ(*target.atomProperties().getDouble("charge", 0), -0.5);
  EXPECT_EQ(*target.atomProperties().getInt("type", 1), 7);
  ASSERT_TRUE(target.atomProperties().getMatrix("tensor", 0).has_value());
}

// Core::Array has no move operations, so the Molecule moves used to copy-
// construct every Array member (the source kept its atoms) while really moving
// the graph (the source lost its vertices). Removing an atom from the
// moved-from molecule then walked a graph that no longer had it.
static void buildBonded(Molecule& m)
{
  m.addAtom(6);
  m.addAtom(8);
  m.addAtom(1);
  m.addBond(0, 1, 2);
  m.addBond(0, 2, 1);
}

static void expectReusable(Molecule& m)
{
  EXPECT_NO_FATAL_FAILURE(m.removeAtom(0));
  EXPECT_EQ(m.atomCount(), 0u);
  EXPECT_EQ(m.bondCount(), 0u);

  Atom a = m.addAtom(6);
  Atom b = m.addAtom(1);
  Bond bond = m.addBond(a, b, 1);
  EXPECT_TRUE(bond.isValid());
  EXPECT_EQ(m.atomCount(), 2u);
  EXPECT_EQ(m.bondCount(), 1u);
  EXPECT_EQ(m.atomicNumber(0), 6);
  EXPECT_EQ(m.graph().size(), 2u);
  EXPECT_EQ(m.bondPairs().size(), 1u);
}

TEST_F(MoleculeTest, moveConstructLeavesSourceReusable)
{
  Molecule original;
  buildBonded(original);

  Molecule moved(std::move(original));

  EXPECT_EQ(moved.atomCount(), 3u);
  EXPECT_EQ(moved.bondCount(), 2u);
  expectReusable(original);
  // Reusing the source must not reach the molecule it was moved into.
  EXPECT_EQ(moved.atomCount(), 3u);
  EXPECT_EQ(moved.bondCount(), 2u);
  EXPECT_EQ(moved.atomicNumber(1), 8);
}

TEST_F(MoleculeTest, moveAssignLeavesSourceReusable)
{
  Molecule original;
  buildBonded(original);
  Molecule target;
  target.addAtom(7);

  target = std::move(original);

  EXPECT_EQ(target.atomCount(), 3u);
  EXPECT_EQ(target.bondCount(), 2u);
  expectReusable(original);
  EXPECT_EQ(target.atomCount(), 3u);
  EXPECT_EQ(target.bondCount(), 2u);
  EXPECT_EQ(target.atomicNumber(1), 8);
}

// A residue's atom names are Atom proxies carrying a molecule pointer. After
// either move they must refer to the destination, at the same indices, not to
// the now-empty source.
TEST_F(MoleculeTest, moveRepointsResidueAtoms)
{
  auto build = [](Molecule& m) {
    buildBonded(m);
    std::string resName = "ALA";
    Avogadro::Index resNumber = 1;
    char chain = 'A';
    Avogadro::Core::Residue& residue = m.addResidue(resName, resNumber, chain);
    residue.addResidueAtom("N", m.atom(0));
    residue.addResidueAtom("CA", m.atom(2));
  };
  auto expectRepointed = [](const Molecule& m) {
    const Avogadro::Core::Residue& residue = m.residue(0);
    // The proxies themselves are what is checked here, so this uses the
    // deprecated accessors on purpose.
    SHADOW_BEGIN_DEPRECATED
    const auto n = residue.atomByName("N");
    const auto ca = residue.atomByName("CA");
    EXPECT_EQ(n.molecule(), &m);
    EXPECT_EQ(ca.molecule(), &m);
    EXPECT_EQ(n.index(), 0u);
    EXPECT_EQ(ca.index(), 2u);
    EXPECT_EQ(residue.atomName(m.atom(2)), "CA");
    SHADOW_END_DEPRECATED
    EXPECT_EQ(residue.atomIndexByName("N"), 0u);
    EXPECT_EQ(residue.atomIndexByName("CA"), 2u);
    EXPECT_EQ(residue.atomName(static_cast<Avogadro::Index>(2)), "CA");
  };

  Molecule original;
  build(original);
  Molecule moved(std::move(original));
  expectRepointed(moved);

  Molecule source;
  build(source);
  Molecule target;
  target = std::move(source);
  expectRepointed(target);
}

// Copies must not point back at the original either: residue atoms and the
// basis set both carry a molecule pointer. A copy shares the basis set, so
// its back-pointer is fixed up by the mutable basisSet().
TEST_F(MoleculeTest, copyRepointsResidueAtomsAndBasisSet)
{
  Molecule original;
  buildBonded(original);
  std::string resName = "ALA";
  Avogadro::Index resNumber = 1;
  char chain = 'A';
  Avogadro::Core::Residue& residue =
    original.addResidue(resName, resNumber, chain);
  residue.addResidueAtom("CA", original.atom(2));
  auto* basis = new Avogadro::Core::GaussianSet;
  basis->setMolecule(&original);
  basis->addBasis(0, Avogadro::Core::GaussianSet::S);
  original.setBasisSet(basis);

  auto expectOwnPointers = [](Molecule& m) {
    SHADOW_BEGIN_DEPRECATED
    const auto ca = std::as_const(m).residue(0).atomByName("CA");
    SHADOW_END_DEPRECATED
    EXPECT_EQ(ca.molecule(), &m);
    EXPECT_EQ(ca.index(), 2u);
    ASSERT_NE(m.basisSet(), nullptr);
    EXPECT_EQ(m.basisSet()->molecule(), &m);
  };

  Molecule copied(original);
  expectOwnPointers(copied);

  Molecule assigned;
  assigned = original;
  expectOwnPointers(assigned);

  // The original's own residue atoms still refer to it.
  expectOwnPointers(original);
}

TEST_F(MoleculeTest, setBasisSetFreesTheOldBasisSet)
{
  ASSERT_EQ(CountingBasisSet::liveCount, 0);
  {
    Molecule m;
    auto* a = new CountingBasisSet;
    a->setMolecule(&m);
    m.setBasisSet(a);
    auto* b = new CountingBasisSet;
    b->setMolecule(&m);
    m.setBasisSet(b);
    EXPECT_EQ(CountingBasisSet::liveCount, 1);
    EXPECT_EQ(m.basisSet(), b);
  }
  EXPECT_EQ(CountingBasisSet::liveCount, 0);
}

TEST_F(MoleculeTest, setBasisSetWithTheSameBasisSetKeepsIt)
{
  ASSERT_EQ(CountingBasisSet::liveCount, 0);
  {
    Molecule m;
    auto* a = new CountingBasisSet;
    a->setMolecule(&m);
    m.setBasisSet(a);
    m.setBasisSet(a);
    EXPECT_EQ(CountingBasisSet::liveCount, 1);
    EXPECT_EQ(m.basisSet(), a);
  }
  EXPECT_EQ(CountingBasisSet::liveCount, 0);
}

TEST_F(MoleculeTest, setBasisSetNullptrFreesIt)
{
  ASSERT_EQ(CountingBasisSet::liveCount, 0);
  Molecule m;
  auto* a = new CountingBasisSet;
  a->setMolecule(&m);
  m.setBasisSet(a);
  m.setBasisSet(nullptr);
  EXPECT_EQ(CountingBasisSet::liveCount, 0);
  EXPECT_EQ(m.basisSet(), nullptr);
}

TEST_F(MoleculeTest, readPropertiesFreesTheOldBasisSet)
{
  ASSERT_EQ(CountingBasisSet::liveCount, 0);
  {
    Molecule target;
    auto* a = new CountingBasisSet;
    a->setMolecule(&target);
    target.setBasisSet(a);

    Molecule source;
    auto* b = new CountingBasisSet;
    b->setMolecule(&source);
    source.setBasisSet(b);

    target.readProperties(source);

    // The old one is freed and the source's is shared, not copied.
    EXPECT_EQ(CountingBasisSet::liveCount, 1);
    EXPECT_EQ(std::as_const(target).basisSet(), b);

    // Writing detaches the target's side only.
    ASSERT_NE(target.basisSet(), nullptr);
    EXPECT_EQ(CountingBasisSet::liveCount, 2);
    EXPECT_NE(target.basisSet(), b);
    EXPECT_EQ(source.basisSet(), b);
    EXPECT_EQ(target.basisSet()->molecule(), &target);
    EXPECT_EQ(b->molecule(), &source);
  }
  EXPECT_EQ(CountingBasisSet::liveCount, 0);
}

TEST_F(MoleculeTest, readPropertiesWithoutBasisSetKeepsOurs)
{
  ASSERT_EQ(CountingBasisSet::liveCount, 0);
  {
    Molecule target;
    auto* a = new CountingBasisSet;
    a->setMolecule(&target);
    target.setBasisSet(a);

    Molecule source;
    target.readProperties(source);

    EXPECT_EQ(CountingBasisSet::liveCount, 1);
    EXPECT_EQ(target.basisSet(), a);
  }
  EXPECT_EQ(CountingBasisSet::liveCount, 0);
}

TEST_F(MoleculeTest, readPropertiesFromItself)
{
  ASSERT_EQ(CountingBasisSet::liveCount, 0);
  {
    Molecule m;
    auto* a = new CountingBasisSet;
    a->setMolecule(&m);
    m.setBasisSet(a);

    m.readProperties(m);

    EXPECT_EQ(CountingBasisSet::liveCount, 1);
    EXPECT_NE(m.basisSet(), nullptr);
  }
  EXPECT_EQ(CountingBasisSet::liveCount, 0);
}

// Fill as many members as practical, so a member the moves forget shows up.
static void populateEverything(Molecule& m)
{
  buildBonded(m);
  m.setAtomPosition2d(0, Vector2(1.0, 2.0));
  m.setAtomPosition3d(0, Vector3(1.0, 2.0, 3.0));
  m.setAtomLabel(0, "C1");
  m.setBondLabel(0, "double");
  m.setHybridization(0, Avogadro::Core::SP2);
  m.setFormalCharge(1, -1);
  m.setIsotope(2, 2);
  m.setColor(0, Avogadro::Vector3ub(10, 20, 30));
  m.setForceVector(0, Vector3(0.5, 0.0, 0.0));
  m.setAtomSelected(1, true);
  m.setFrozenAtom(2, true);
  m.addConstraint(1.2, 0, 1);

  Array<Vector3> coords(3, Vector3(0.0, 0.0, 0.0));
  m.setCoordinate3d(coords, 0);
  m.setCoordinate3d(coords, 1);
  m.setCoordinate3d(1);
  m.setVelocities(coords, 0);
  m.setTimeStep(0.5, 0);

  std::string resName("MOL");
  Avogadro::Index resNumber = 1;
  char chain = 'A';
  m.addResidue(resName, resNumber, chain);
  m.setResidueLabel(0, "ligand");

  MatrixX charges(3, 1);
  charges << -0.4, 0.3, 0.1;
  m.setPartialCharges("test", charges);
  MatrixX ir(2, 2);
  ir << 1.0, 2.0, 3.0, 4.0;
  m.setSpectra("IR", ir);
  m.setData("name", Variant(std::string("formyl")));
  m.atomProperties().setDouble("charge", 0, -0.5);
  m.bondProperties().setInt("kind", 0, 3);
  m.residueProperties().setString("kind", 0, "ligand");
  m.conformerProperties().setDouble("energy", 0, -1.0);
  m.setCustomElementMap({ { 200, "Xx" } });

  Array<double> freqs;
  freqs.push_back(1000.0);
  m.setVibrationFrequencies(freqs);

  m.addMesh();
  m.addCube();
  m.addCube();
  m.setActiveCubeIndex(1);
  auto* basis = new Avogadro::Core::GaussianSet;
  basis->setMolecule(&m);
  basis->addBasis(0, Avogadro::Core::GaussianSet::S);
  m.setBasisSet(basis);
  m.setUnitCell(new UnitCell(10.0, 10.0, 10.0, M_PI / 2, M_PI / 2, M_PI / 2));
  m.setHallNumber(5);
}

static void expectPopulated(const Molecule& m)
{
  EXPECT_EQ(m.atomCount(), 3u);
  EXPECT_EQ(m.bondCount(), 2u);
  EXPECT_EQ(m.graph().size(), 3u);
  EXPECT_EQ(m.atomicNumber(1), 8);
  EXPECT_EQ(m.bondOrder(0), 2);
  EXPECT_EQ(m.atomPosition2d(0), Vector2(1.0, 2.0));
  EXPECT_EQ(m.atomPositions3d().size(), 3u);
  EXPECT_EQ(m.atomLabel(0), "C1");
  EXPECT_EQ(m.bondLabel(0), "double");
  EXPECT_EQ(m.hybridization(0), Avogadro::Core::SP2);
  EXPECT_EQ(m.formalCharge(1), -1);
  EXPECT_EQ(m.isotope(2), 2);
  EXPECT_EQ(m.color(0), Avogadro::Vector3ub(10, 20, 30));
  EXPECT_EQ(m.forceVector(0), Vector3(0.5, 0.0, 0.0));
  EXPECT_TRUE(m.atomSelected(1));
  EXPECT_EQ(m.frozenAtomMask().size(), 9);
  EXPECT_EQ(m.constraints().size(), 1u);
  EXPECT_EQ(m.coordinate3dCount(), 2u);
  EXPECT_EQ(m.coordinate3d(), 1);
  EXPECT_EQ(m.velocities(0).size(), 3u);
  bool status = false;
  EXPECT_DOUBLE_EQ(m.timeStep(0, status), 0.5);
  EXPECT_EQ(m.residueCount(), 1u);
  EXPECT_EQ(m.residueLabel(0), "ligand");
  EXPECT_EQ(m.partialChargeTypes().size(), 1u);
  EXPECT_EQ(m.spectraTypes().size(), 1u);
  EXPECT_EQ(m.data("name").toString(), "formyl");
  EXPECT_FALSE(m.atomProperties().empty());
  EXPECT_FALSE(m.bondProperties().empty());
  EXPECT_FALSE(m.residueProperties().empty());
  EXPECT_FALSE(m.conformerProperties().empty());
  EXPECT_EQ(m.customElementMap().size(), 1u);
  EXPECT_TRUE(m.elements().any());
  EXPECT_EQ(m.vibrationConformerCount(), 1u);
  EXPECT_EQ(m.meshCount(), 1u);
  EXPECT_EQ(m.cubeCount(), 2u);
  EXPECT_EQ(m.activeCubeIndex(), 1u);
  ASSERT_NE(m.basisSet(), nullptr);
  // The basis set follows its molecule.
  EXPECT_EQ(m.basisSet()->molecule(), &m);
  EXPECT_NE(m.unitCell(), nullptr);
  EXPECT_EQ(m.hallNumber(), 5);
}

// A moved-from molecule must be indistinguishable from a default one.
static void expectLikeDefault(const Molecule& m)
{
  const Molecule d;
  EXPECT_EQ(m.atomCount(), d.atomCount());
  EXPECT_EQ(m.bondCount(), d.bondCount());
  EXPECT_EQ(m.graph().size(), d.graph().size());
  EXPECT_EQ(m.graph().edgeCount(), d.graph().edgeCount());
  EXPECT_EQ(m.atomicNumbers().size(), d.atomicNumbers().size());
  EXPECT_EQ(m.bondOrders().size(), d.bondOrders().size());
  EXPECT_EQ(m.bondPairs().size(), d.bondPairs().size());
  EXPECT_EQ(m.atomPositions2d().size(), d.atomPositions2d().size());
  EXPECT_EQ(m.atomPositions3d().size(), d.atomPositions3d().size());
  EXPECT_EQ(m.atomLabels().size(), d.atomLabels().size());
  EXPECT_EQ(m.bondLabels().size(), d.bondLabels().size());
  EXPECT_EQ(m.residueLabels().size(), d.residueLabels().size());
  EXPECT_EQ(m.hybridizations().size(), d.hybridizations().size());
  EXPECT_EQ(m.formalCharges().size(), d.formalCharges().size());
  EXPECT_EQ(m.isotopes().size(), d.isotopes().size());
  EXPECT_EQ(m.occupancies().size(), d.occupancies().size());
  EXPECT_EQ(m.disorderAssemblies().size(), d.disorderAssemblies().size());
  EXPECT_EQ(m.disorderGroups().size(), d.disorderGroups().size());
  EXPECT_EQ(m.colors().size(), d.colors().size());
  EXPECT_EQ(m.forceVectors().size(), d.forceVectors().size());
  EXPECT_EQ(m.isSelectionEmpty(), d.isSelectionEmpty());
  EXPECT_EQ(m.frozenAtomMask().size(), d.frozenAtomMask().size());
  EXPECT_EQ(m.constraints().size(), d.constraints().size());
  EXPECT_EQ(m.coordinate3dCount(), d.coordinate3dCount());
  EXPECT_EQ(m.coordinate3d(), d.coordinate3d());
  EXPECT_EQ(m.velocities(0).size(), d.velocities(0).size());
  bool status = true;
  bool defaultStatus = true;
  m.timeStep(0, status);
  d.timeStep(0, defaultStatus);
  EXPECT_EQ(status, defaultStatus);
  EXPECT_EQ(m.residueCount(), d.residueCount());
  EXPECT_EQ(m.partialChargeTypes(), d.partialChargeTypes());
  EXPECT_EQ(m.spectraTypes(), d.spectraTypes());
  EXPECT_EQ(m.dataMap().size(), d.dataMap().size());
  EXPECT_EQ(m.atomProperties().empty(), d.atomProperties().empty());
  EXPECT_EQ(m.bondProperties().empty(), d.bondProperties().empty());
  EXPECT_EQ(m.residueProperties().empty(), d.residueProperties().empty());
  EXPECT_EQ(m.conformerProperties().empty(), d.conformerProperties().empty());
  EXPECT_EQ(m.customElementMap(), d.customElementMap());
  EXPECT_EQ(m.elements(), d.elements());
  EXPECT_EQ(m.vibrationConformerCount(), d.vibrationConformerCount());
  EXPECT_EQ(m.vibrationFrequencies().size(), d.vibrationFrequencies().size());
  EXPECT_EQ(m.meshCount(), d.meshCount());
  EXPECT_EQ(m.cubeCount(), d.cubeCount());
  EXPECT_EQ(m.activeCubeIndex(), d.activeCubeIndex());
  EXPECT_EQ(m.basisSet(), nullptr);
  EXPECT_EQ(m.unitCell(), nullptr);
  EXPECT_EQ(m.hallNumber(), d.hallNumber());
  EXPECT_EQ(m.layer().maxLayer(), d.layer().maxLayer());
}

TEST_F(MoleculeTest, moveConstructedFromEqualsDefault)
{
  Molecule original;
  populateEverything(original);
  expectPopulated(original);

  Molecule moved(std::move(original));

  expectPopulated(moved);
  expectLikeDefault(original);
}

TEST_F(MoleculeTest, moveAssignedFromEqualsDefault)
{
  Molecule original;
  populateEverything(original);
  Molecule target;

  target = std::move(original);

  expectPopulated(target);
  expectLikeDefault(original);
}

// The target's own meshes, cubes, basis set and unit cell must be freed, not
// leaked and not handed to the source; ASan checks the leak/double free.
TEST_F(MoleculeTest, moveAssignIntoPopulatedTarget)
{
  Molecule original;
  populateEverything(original);
  Molecule target;
  target.addAtom(7);
  target.addMesh();
  target.addMesh();
  target.addCube();
  target.setUnitCell(new UnitCell(5.0, 5.0, 5.0, M_PI / 2, M_PI / 2, M_PI / 2));
  auto* oldBasis = new Avogadro::Core::GaussianSet;
  oldBasis->setMolecule(&target);
  target.setBasisSet(oldBasis);

  target = std::move(original);

  expectPopulated(target);
  expectLikeDefault(original);

  // And moving back the other way.
  original = std::move(target);
  expectPopulated(original);
  expectLikeDefault(target);
}

TEST_F(MoleculeTest, selfMoveAssignIsANoOp)
{
  Molecule molecule;
  populateEverything(molecule);
  Molecule& alias = molecule;

  molecule = std::move(alias);

  expectPopulated(molecule);
}

TEST_F(MoleculeTest, estimateVelocities)
{
  Molecule molecule;
  Atom a1 = molecule.addAtom(1);
  Atom a2 = molecule.addAtom(1);

  Array<Vector3> coords0;
  coords0.push_back(Vector3(0.0, 0.0, 0.0));
  coords0.push_back(Vector3(1.0, 0.0, 0.0));
  molecule.setCoordinate3d(coords0, 0);
  molecule.setTimeStep(0.0, 0);

  Array<Vector3> coords1;
  coords1.push_back(Vector3(1.0, 0.0, 0.0));
  coords1.push_back(Vector3(2.0, 0.0, 0.0));
  molecule.setCoordinate3d(coords1, 1);
  molecule.setTimeStep(1.0, 1);

  Array<Vector3> coords2;
  coords2.push_back(Vector3(2.0, 0.0, 0.0));
  coords2.push_back(Vector3(3.0, 0.0, 0.0));
  molecule.setCoordinate3d(coords2, 2);
  molecule.setTimeStep(2.0, 2);

  molecule.estimateVelocities();

  Array<Vector3> v0 = molecule.velocities(0);
  ASSERT_EQ(v0.size(), 2);
  EXPECT_NEAR(v0[0].x(), 1.0, 1e-5);
  EXPECT_NEAR(v0[1].x(), 1.0, 1e-5);

  Array<Vector3> v1 = molecule.velocities(1);
  ASSERT_EQ(v1.size(), 2);
  EXPECT_NEAR(v1[0].x(), 1.0, 1e-5);
  EXPECT_NEAR(v1[1].x(), 1.0, 1e-5);

  Array<Vector3> v2 = molecule.velocities(2);
  ASSERT_EQ(v2.size(), 2);
  EXPECT_NEAR(v2[0].x(), 1.0, 1e-5);
  EXPECT_NEAR(v2[1].x(), 1.0, 1e-5);
}

TEST_F(MoleculeTest, formulaCompositionBasic)
{
  // Test basic composition without unit cell (H2O from test fixture)
  std::map<std::string, size_t> comp = m_testMolecule.formulaComposition();
  EXPECT_EQ(comp["O"], 1);
  EXPECT_EQ(comp["H"], 2);
  EXPECT_EQ(comp.size(), 2);
}

TEST_F(MoleculeTest, formulaCompositionIsotopes)
{
  Molecule molecule;

  // Add regular hydrogen
  Atom h1 = molecule.addAtom(1);
  h1.setPosition3d(Vector3(0, 0, 0));

  // Add deuterium (hydrogen isotope 2)
  Atom d1 = molecule.addAtom(1);
  d1.setPosition3d(Vector3(1, 0, 0));
  molecule.setIsotope(d1.index(), 2);

  // Add tritium (hydrogen isotope 3)
  Atom t1 = molecule.addAtom(1);
  t1.setPosition3d(Vector3(2, 0, 0));
  molecule.setIsotope(t1.index(), 3);

  // Add carbon-13
  Atom c13 = molecule.addAtom(6);
  c13.setPosition3d(Vector3(3, 0, 0));
  molecule.setIsotope(c13.index(), 13);

  // Add regular carbon
  Atom c12 = molecule.addAtom(6);
  c12.setPosition3d(Vector3(4, 0, 0));

  std::map<std::string, size_t> comp = molecule.formulaComposition();
  EXPECT_EQ(comp["H"], 1);
  EXPECT_EQ(comp["D"], 1);
  EXPECT_EQ(comp["T"], 1);
  EXPECT_EQ(comp["13C"], 1);
  EXPECT_EQ(comp["C"], 1);
}

TEST_F(MoleculeTest, isotopesFollowTheirAtoms)
{
  // The isotope array is allocated lazily, by the first setIsotope() call, so
  // it is the one per-atom array that is easy to leave out of the bookkeeping
  // every other one gets.
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.setIsotope(2, 13);
  molecule.setIsotope(3, 14);

  // removeAtom() swaps the last atom into the hole, so atom 3's isotope has
  // to travel with it.
  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_EQ(molecule.isotope(0), 0);
  EXPECT_EQ(molecule.isotope(1), 14);
  EXPECT_EQ(molecule.isotope(2), 13);

  // And clearing must not leave the old isotopes behind for whatever atoms
  // are added next.
  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_EQ(molecule.isotope(0), 0);
}

TEST_F(MoleculeTest, occupancyDefaultsToOne)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(8);
  EXPECT_TRUE(molecule.occupancies().empty());
  EXPECT_EQ(molecule.occupancy(0), 1.0);
  EXPECT_EQ(molecule.occupancy(1), 1.0);
  EXPECT_EQ(molecule.occupancy(99), 1.0);
  EXPECT_EQ(molecule.atom(1).occupancy(), 1.0);
}

TEST_F(MoleculeTest, setOccupancy)
{
  Molecule molecule;
  for (int i = 0; i < 3; ++i)
    molecule.addAtom(6);
  ASSERT_TRUE(molecule.setOccupancy(1, 0.5));
  EXPECT_EQ(molecule.occupancy(0), 1.0);
  EXPECT_EQ(molecule.occupancy(1), 0.5);
  EXPECT_EQ(molecule.occupancy(2), 1.0);
  EXPECT_EQ(molecule.occupancies().size(), 3u);

  // Zero is a valid (empty) site, and values above one are kept as given.
  EXPECT_TRUE(molecule.setOccupancy(0, 0.0));
  EXPECT_TRUE(molecule.setOccupancy(2, 1.0001));
  EXPECT_EQ(molecule.occupancy(0), 0.0);
  EXPECT_EQ(molecule.occupancy(2), 1.0001);

  // Out of range, not finite and negative values change nothing.
  EXPECT_FALSE(molecule.setOccupancy(3, 0.5));
  EXPECT_FALSE(molecule.setOccupancy(1, std::nan("")));
  EXPECT_FALSE(
    molecule.setOccupancy(1, std::numeric_limits<double>::infinity()));
  EXPECT_FALSE(molecule.setOccupancy(1, -0.1));
  EXPECT_EQ(molecule.occupancy(1), 0.5);

  molecule.atom(1).setOccupancy(0.75);
  EXPECT_EQ(molecule.occupancy(1), 0.75);
}

TEST_F(MoleculeTest, setOccupancies)
{
  Molecule molecule;
  for (int i = 0; i < 3; ++i)
    molecule.addAtom(6);
  Array<double> values;
  values.push_back(0.25);
  values.push_back(1.0);
  values.push_back(0.5);
  ASSERT_TRUE(molecule.setOccupancies(values));
  EXPECT_EQ(molecule.occupancy(0), 0.25);
  EXPECT_EQ(molecule.occupancy(2), 0.5);

  // A wrong length or a bad value rejects the whole array.
  Array<double> bad = values;
  bad[1] = -1.0;
  EXPECT_FALSE(molecule.setOccupancies(bad));
  bad[1] = std::nan("");
  EXPECT_FALSE(molecule.setOccupancies(bad));
  bad[1] = std::numeric_limits<double>::infinity();
  EXPECT_FALSE(molecule.setOccupancies(bad));
  Array<double> shortArray;
  shortArray.push_back(0.5);
  EXPECT_FALSE(molecule.setOccupancies(shortArray));
  EXPECT_EQ(molecule.occupancy(0), 0.25);
  EXPECT_EQ(molecule.occupancy(1), 1.0);
  EXPECT_EQ(molecule.occupancy(2), 0.5);
}

TEST_F(MoleculeTest, occupanciesFollowTheirAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.setOccupancy(1, 0.1);
  molecule.setOccupancy(2, 0.2);
  molecule.setOccupancy(3, 0.3);

  // removeAtom() swaps the last atom into the hole.
  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_EQ(molecule.occupancy(0), 1.0);
  EXPECT_EQ(molecule.occupancy(1), 0.3);
  EXPECT_EQ(molecule.occupancy(2), 0.2);

  // Copies and moves keep them.
  Molecule copy(molecule);
  EXPECT_EQ(copy.occupancy(1), 0.3);
  Molecule moved(std::move(copy));
  EXPECT_EQ(moved.occupancy(2), 0.2);
  EXPECT_TRUE(copy.occupancies().empty()); // NOLINT: moved-from is empty
  Molecule assigned;
  assigned = molecule;
  EXPECT_EQ(assigned.occupancy(1), 0.3);

  // A new atom after a short column starts at a full site.
  molecule.addAtom(8);
  EXPECT_EQ(molecule.occupancy(3), 1.0);

  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_EQ(molecule.occupancy(0), 1.0);
  EXPECT_TRUE(molecule.occupancies().empty());
}

TEST_F(MoleculeTest, disorderDefaultsToOrdered)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(8);
  EXPECT_TRUE(molecule.disorderAssemblies().empty());
  EXPECT_TRUE(molecule.disorderGroups().empty());
  EXPECT_EQ(molecule.disorderAssembly(0), "");
  EXPECT_EQ(molecule.disorderGroup(1), "");
  EXPECT_EQ(molecule.disorderGroup(99), "");
  EXPECT_EQ(molecule.atom(1).disorderGroup(), "");
  EXPECT_FALSE(molecule.areDisorderAlternatives(0, 1));
}

TEST_F(MoleculeTest, setDisorder)
{
  Molecule molecule;
  for (int i = 0; i < 3; ++i)
    molecule.addAtom(6);
  ASSERT_TRUE(molecule.setDisorder(1, "A", "-1"));
  EXPECT_EQ(molecule.disorderAssembly(0), "");
  EXPECT_EQ(molecule.disorderAssembly(1), "A");
  EXPECT_EQ(molecule.disorderGroup(1), "-1");
  EXPECT_EQ(molecule.disorderGroup(2), "");
  EXPECT_EQ(molecule.disorderAssemblies().size(), 3u);
  EXPECT_EQ(molecule.disorderGroups().size(), 3u);

  EXPECT_FALSE(molecule.setDisorder(3, "A", "1"));
  molecule.atom(2).setDisorder("B", "2");
  EXPECT_EQ(molecule.disorderAssembly(2), "B");
  EXPECT_EQ(molecule.atom(2).disorderGroup(), "2");

  Array<std::string> shortArray;
  shortArray.push_back("A");
  EXPECT_FALSE(molecule.setDisorders(shortArray, shortArray));
  EXPECT_EQ(molecule.disorderGroup(1), "-1");
  // empty arrays clear
  EXPECT_TRUE(
    molecule.setDisorders(Array<std::string>(), Array<std::string>()));
  EXPECT_TRUE(molecule.disorderGroups().empty());
}

TEST_F(MoleculeTest, setDisordersSwapsOwnColumns)
{
  Molecule molecule;
  for (int i = 0; i < 3; ++i)
    molecule.addAtom(6);
  molecule.setDisorder(0, "A", "1");
  molecule.setDisorder(1, "B", "2");
  ASSERT_TRUE(molecule.setDisorders(molecule.disorderGroups(),
                                    molecule.disorderAssemblies()));
  EXPECT_EQ(molecule.disorderAssembly(0), "1");
  EXPECT_EQ(molecule.disorderGroup(0), "A");
  EXPECT_EQ(molecule.disorderAssembly(1), "2");
  EXPECT_EQ(molecule.disorderGroup(1), "B");
  EXPECT_EQ(molecule.disorderAssembly(2), "");
  EXPECT_EQ(molecule.disorderGroup(2), "");
}

TEST_F(MoleculeTest, areDisorderAlternatives)
{
  Molecule molecule;
  for (int i = 0; i < 6; ++i)
    molecule.addAtom(6);
  molecule.setDisorder(0, "A", "1");
  molecule.setDisorder(1, "A", "2");
  molecule.setDisorder(2, "A", "1");
  molecule.setDisorder(3, "B", "2");
  molecule.setDisorder(4, "", "1");
  // atom 5 has no group
  EXPECT_TRUE(molecule.areDisorderAlternatives(0, 1));
  EXPECT_TRUE(molecule.areDisorderAlternatives(1, 0));
  EXPECT_FALSE(molecule.areDisorderAlternatives(0, 2)); // same group
  EXPECT_FALSE(molecule.areDisorderAlternatives(0, 3)); // other assembly
  EXPECT_FALSE(molecule.areDisorderAlternatives(0, 5)); // ordered
  EXPECT_FALSE(molecule.areDisorderAlternatives(5, 5));
  EXPECT_FALSE(molecule.areDisorderAlternatives(0, 4)); // "" vs "A"
  EXPECT_FALSE(molecule.areDisorderAlternatives(0, 99));
  molecule.setDisorder(5, "", "2");
  EXPECT_TRUE(molecule.areDisorderAlternatives(4, 5)); // implicit assembly
}

TEST_F(MoleculeTest, disorderFollowsItsAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.setDisorder(1, "A", "1");
  molecule.setDisorder(2, "A", "2");
  molecule.setDisorder(3, "B", "3");

  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.disorderGroup(0), "");
  EXPECT_EQ(molecule.disorderGroup(1), "3");
  EXPECT_EQ(molecule.disorderAssembly(1), "B");
  EXPECT_EQ(molecule.disorderGroup(2), "2");

  Molecule copy(molecule);
  EXPECT_EQ(copy.disorderGroup(1), "3");
  Molecule moved(std::move(copy));
  EXPECT_EQ(moved.disorderGroup(2), "2");
  EXPECT_TRUE(copy.disorderGroups().empty()); // NOLINT: moved-from is empty

  // a new atom after a short column is ordered
  molecule.addAtom(8);
  EXPECT_EQ(molecule.disorderGroup(3), "");

  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_TRUE(molecule.disorderGroups().empty());
  EXPECT_TRUE(molecule.disorderAssemblies().empty());
}

TEST_F(MoleculeTest, perceiveBondsSkipsDisorderAlternatives)
{
  // four carbons in a row 1.5 A apart; 1 and 2 are alternatives
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6).setPosition3d(Vector3(1.5 * i, 0.0, 0.0));
  molecule.setDisorder(1, "A", "1");
  molecule.setDisorder(2, "A", "2");
  molecule.perceiveBondsSimple();
  EXPECT_EQ(molecule.bondCount(), 2u);
  EXPECT_TRUE(molecule.bond(0, 1).isValid());
  EXPECT_FALSE(molecule.bond(1, 2).isValid());
  EXPECT_TRUE(molecule.bond(2, 3).isValid());

  // the same group, or another assembly, is bonded
  molecule.clearBonds();
  molecule.setDisorder(2, "B", "2");
  molecule.perceiveBondsSimple();
  EXPECT_EQ(molecule.bondCount(), 3u);
}

TEST_F(MoleculeTest, atomLabelsFollowTheirAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.setAtomLabel(0, "zero");
  molecule.setAtomLabel(1, "one");
  molecule.setAtomLabel(2, "two");
  molecule.setAtomLabel(3, "three");

  // removeAtom() swaps the last atom into the hole, so atom 3's label has
  // to travel with it.
  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_EQ(molecule.atomLabel(0), "zero");
  EXPECT_EQ(molecule.atomLabel(1), "three");
  EXPECT_EQ(molecule.atomLabel(2), "two");

  molecule.swapAtom(0, 2);
  EXPECT_EQ(molecule.atomLabel(0), "two");
  EXPECT_EQ(molecule.atomLabel(2), "zero");

  // And clearing must not leave the old labels behind for whatever atoms
  // are added next.
  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_EQ(molecule.atomLabel(0), "");
}

TEST_F(MoleculeTest, forceVectorsFollowTheirAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.setForceVector(0, Vector3(1, 0, 0));
  molecule.setForceVector(1, Vector3(2, 0, 0));
  molecule.setForceVector(2, Vector3(3, 0, 0));
  molecule.setForceVector(3, Vector3(4, 0, 0));

  // A swap relabels the same structure, so the forces still describe it.
  molecule.swapAtom(0, 2);
  EXPECT_EQ(molecule.forceVector(0), Vector3(3, 0, 0));
  EXPECT_EQ(molecule.forceVector(2), Vector3(1, 0, 0));

  // Removing an atom does not: these forces were computed for a geometry
  // that no longer exists, so they are dropped rather than reindexed.
  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_TRUE(molecule.forceVectors().empty());

  // Vector3() is an uninitialized Eigen fixed-size vector, not a zero
  // vector, so forceVector() past the end of a shorter-than-atomCount array
  // is not comparable to a specific value; what matters is that the array
  // itself was actually cleared rather than left with the old atoms' data.
  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_TRUE(molecule.forceVectors().empty());
}

TEST_F(MoleculeTest, selectedAtomsFollowTheirAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.setAtomSelected(0, false);
  molecule.setAtomSelected(1, false);
  molecule.setAtomSelected(2, false);
  molecule.setAtomSelected(3, true);

  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_FALSE(molecule.atomSelected(0));
  EXPECT_TRUE(molecule.atomSelected(1)); // former atom 3
  EXPECT_FALSE(molecule.atomSelected(2));

  // swapAtom() was the one place this was missing: the selection is a
  // std::vector<bool>, and std::swap() on its proxy references is unsafe.
  molecule.swapAtom(0, 1);
  EXPECT_TRUE(molecule.atomSelected(0));
  EXPECT_FALSE(molecule.atomSelected(1));

  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_FALSE(molecule.atomSelected(0));
}

TEST_F(MoleculeTest, frozenAtomMaskFollowsAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);

  // give each atom a distinct per-axis pattern so a misassignment of the
  // 3-entries-per-atom mask cannot pass by coincidence
  molecule.setFrozenAtomAxis(0, 0, true); // atom0: x only
  molecule.setFrozenAtomAxis(1, 1, true); // atom1: y only
  molecule.setFrozenAtomAxis(2, 0, true);
  molecule.setFrozenAtomAxis(2, 1, true); // atom2: x and y
  molecule.setFrozenAtom(3, true);        // atom3: x, y and z

  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_TRUE(molecule.frozenAtomAxis(0, 0));
  EXPECT_FALSE(molecule.frozenAtomAxis(0, 1));
  EXPECT_TRUE(molecule.frozenAtom(1)); // former atom 3
  EXPECT_TRUE(molecule.frozenAtomAxis(2, 0));
  EXPECT_TRUE(molecule.frozenAtomAxis(2, 1));
  EXPECT_FALSE(molecule.frozenAtomAxis(2, 2));

  molecule.swapAtom(0, 2);
  EXPECT_TRUE(molecule.frozenAtomAxis(0, 0));
  EXPECT_TRUE(molecule.frozenAtomAxis(0, 1));
  EXPECT_TRUE(molecule.frozenAtomAxis(2, 0));
  EXPECT_FALSE(molecule.frozenAtomAxis(2, 1));

  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_FALSE(molecule.frozenAtom(0));
}

TEST_F(MoleculeTest, frozenAtomAxisRangeChecks)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(6);
  molecule.setFrozenAtomAxis(1, 0, true); // atom1: x only

  // axis 3 on atom 0 would alias atom 1's x entry; -1 on atom 1 aliases
  // atom 0's z entry
  EXPECT_FALSE(molecule.frozenAtomAxis(0, 3));
  EXPECT_FALSE(molecule.frozenAtomAxis(1, -1));
  EXPECT_FALSE(molecule.frozenAtomAxis(1, 3));
  molecule.setFrozenAtomAxis(0, 3, true);
  molecule.setFrozenAtomAxis(1, -1, true);
  EXPECT_FALSE(molecule.frozenAtomAxis(0, 0));
  EXPECT_FALSE(molecule.frozenAtomAxis(0, 2));
  EXPECT_TRUE(molecule.frozenAtomAxis(1, 0));
  EXPECT_FALSE(molecule.frozenAtomAxis(1, 1));

  // a huge index must neither wrap into the mask nor change anything
  const Index huge = Avogadro::MaxIndex;
  EXPECT_FALSE(molecule.frozenAtom(huge));
  EXPECT_FALSE(molecule.frozenAtomAxis(huge, 0));
  molecule.setFrozenAtom(huge, true);
  molecule.setFrozenAtomAxis(huge, 0, true);
  EXPECT_EQ(molecule.atomCount(), 2);
  EXPECT_TRUE(molecule.frozenAtomAxis(1, 0));
  EXPECT_FALSE(molecule.frozenAtom(0));

  // also with an empty mask
  Molecule empty;
  EXPECT_FALSE(empty.frozenAtom(huge));
  EXPECT_FALSE(empty.frozenAtomAxis(huge, 0));
  empty.setFrozenAtomAxis(huge, 0, true);
  EXPECT_EQ(empty.frozenAtomMask().size(), 0);
}

TEST_F(MoleculeTest, coordinates3dFollowTheirAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);

  Array<Vector3> frame0;
  frame0.push_back(Vector3(0, 0, 0));
  frame0.push_back(Vector3(1, 0, 0));
  frame0.push_back(Vector3(2, 0, 0));
  frame0.push_back(Vector3(3, 0, 0));
  molecule.setCoordinate3d(frame0, 0);

  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  Array<Vector3> after = molecule.coordinate3d(0);
  ASSERT_EQ(after.size(), static_cast<size_t>(3));
  EXPECT_EQ(after[0], Vector3(0, 0, 0));
  EXPECT_EQ(after[1], Vector3(3, 0, 0)); // former atom 3
  EXPECT_EQ(after[2], Vector3(2, 0, 0));

  molecule.swapAtom(0, 2);
  after = molecule.coordinate3d(0);
  EXPECT_EQ(after[0], Vector3(2, 0, 0));
  EXPECT_EQ(after[2], Vector3(0, 0, 0));

  // clearAtoms() already drops every stored frame outright.
  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_EQ(molecule.coordinate3dCount(), static_cast<size_t>(0));
}

TEST_F(MoleculeTest, velocitiesFollowTheirAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);

  Array<Vector3> vel0;
  vel0.push_back(Vector3(0, 1, 0));
  vel0.push_back(Vector3(1, 1, 0));
  vel0.push_back(Vector3(2, 1, 0));
  vel0.push_back(Vector3(3, 1, 0));
  molecule.setVelocities(vel0, 0);

  // A swap relabels the same structure, so the velocities still describe it.
  molecule.swapAtom(0, 2);
  Array<Vector3> after = molecule.velocities(0);
  ASSERT_EQ(after.size(), static_cast<size_t>(4));
  EXPECT_EQ(after[0], Vector3(2, 1, 0));
  EXPECT_EQ(after[2], Vector3(0, 1, 0));

  // Removing an atom does not: these velocities belong to a geometry that no
  // longer exists, so they are dropped rather than reindexed.
  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_TRUE(molecule.velocities(0).empty());

  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_TRUE(molecule.velocities(0).empty());
}

TEST_F(MoleculeTest, vibrationLxFollowsAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);

  Array<Array<Vector3>> modes(1);
  modes[0].push_back(Vector3(0, 0, 1));
  modes[0].push_back(Vector3(1, 0, 1));
  modes[0].push_back(Vector3(2, 0, 1));
  modes[0].push_back(Vector3(3, 0, 1));
  molecule.setVibrationLx(modes);

  // A swap relabels the same structure, so the modes still describe it.
  molecule.swapAtom(0, 2);
  Array<Vector3> mode0 = molecule.vibrationLx(0);
  ASSERT_EQ(mode0.size(), static_cast<size_t>(4));
  EXPECT_EQ(mode0[0], Vector3(2, 0, 1));
  EXPECT_EQ(mode0[2], Vector3(0, 0, 1));

  // Removing an atom makes the modes meaningless -- they were calculated for
  // a different molecular structure -- so they are dropped, along with the
  // frequencies and intensities that go with them, rather than reindexed.
  molecule.setVibrationFrequencies(Array<double>(1, 1600.0));
  molecule.setVibrationIRIntensities(Array<double>(1, 12.0));
  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_TRUE(molecule.vibrationLx(0).empty());
  EXPECT_TRUE(molecule.vibrationFrequencies().empty());
  EXPECT_TRUE(molecule.vibrationIRIntensities().empty());

  // And with no atoms left there is nothing for modes to describe either.
  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_TRUE(molecule.vibrationLx(0).empty());
}

TEST_F(MoleculeTest, vibrationsAreStoredPerConformer)
{
  // A calculation can produce a Hessian at more than one geometry along a
  // path, so the modes belong to a conformer rather than to the molecule.
  Molecule molecule;
  for (int i = 0; i < 2; ++i)
    molecule.addAtom(6);

  Array<Vector3> first(2, Vector3(0, 0, 0));
  Array<Vector3> second(2, Vector3(0, 0, 1));
  molecule.setCoordinate3d(first, 0);
  molecule.setCoordinate3d(second, 1);

  molecule.setVibrationFrequencies(Array<double>(1, 1600.0), 0);
  molecule.setVibrationFrequencies(Array<double>(1, 1750.0), 1);

  Array<Array<Vector3>> modes0(1, Array<Vector3>(2, Vector3(1, 0, 0)));
  Array<Array<Vector3>> modes1(1, Array<Vector3>(2, Vector3(0, 1, 0)));
  molecule.setVibrationLx(modes0, 0);
  molecule.setVibrationLx(modes1, 1);

  // The unindexed getters are a view onto the active conformer.
  ASSERT_TRUE(molecule.setCoordinate3d(0));
  ASSERT_EQ(molecule.vibrationFrequencies().size(), static_cast<size_t>(1));
  EXPECT_EQ(molecule.vibrationFrequencies()[0], 1600.0);
  EXPECT_EQ(molecule.vibrationLx(0)[0], Vector3(1, 0, 0));

  ASSERT_TRUE(molecule.setCoordinate3d(1));
  ASSERT_EQ(molecule.vibrationFrequencies().size(), static_cast<size_t>(1));
  EXPECT_EQ(molecule.vibrationFrequencies()[0], 1750.0);
  EXPECT_EQ(molecule.vibrationLx(0)[0], Vector3(0, 1, 0));

  // The indexed getters reach any conformer regardless of which is active.
  EXPECT_EQ(molecule.vibrationFrequencies(0)[0], 1600.0);
  EXPECT_EQ(molecule.vibrationLx(0, 0)[0], Vector3(1, 0, 0));

  EXPECT_EQ(molecule.vibrationConformerCount(), static_cast<size_t>(2));
  EXPECT_TRUE(molecule.hasVibrations(0));
  EXPECT_TRUE(molecule.hasVibrations(1));
}

TEST_F(MoleculeTest, conformersWithoutAHessianAreEmptyNotMissing)
{
  // The common case: a trajectory with frequencies only at the converged
  // geometry. Conformers without a Hessian must read as empty rather than
  // returning another conformer's modes or going out of bounds.
  Molecule molecule;
  for (int i = 0; i < 2; ++i)
    molecule.addAtom(6);

  for (size_t i = 0; i < 4; ++i)
    molecule.setCoordinate3d(Array<Vector3>(2, Vector3(0, 0, 0)), i);

  EXPECT_FALSE(molecule.hasAnyVibrations());
  molecule.setVibrationFrequencies(Array<double>(1, 1600.0), 3);

  EXPECT_EQ(molecule.vibrationConformerCount(), static_cast<size_t>(1));
  ASSERT_EQ(molecule.vibrationConformers().size(), static_cast<size_t>(1));
  EXPECT_EQ(molecule.vibrationConformers()[0], static_cast<size_t>(3));

  EXPECT_TRUE(molecule.hasAnyVibrations());

  ASSERT_TRUE(molecule.setCoordinate3d(1));
  EXPECT_FALSE(molecule.hasVibrations());
  EXPECT_TRUE(molecule.vibrationFrequencies().empty());
  EXPECT_TRUE(molecule.vibrationIRIntensities().empty());
  EXPECT_TRUE(molecule.vibrationLx(0).empty());

  ASSERT_TRUE(molecule.setCoordinate3d(3));
  EXPECT_TRUE(molecule.hasVibrations());
  EXPECT_EQ(molecule.vibrationFrequencies()[0], 1600.0);

  // Out-of-range modes stay empty rather than reading past the end.
  EXPECT_TRUE(molecule.vibrationLx(7).empty());
  EXPECT_TRUE(molecule.vibrationLx(-1).empty());
}

TEST_F(MoleculeTest, vibrationsWithoutConformersUseTheActiveView)
{
  // Several parsers (molden, Gaussian fchk, NWChem) set vibrations on a
  // molecule that has no coordinate sets at all. That has to keep working
  // exactly as it did before vibrations became per-conformer.
  Molecule molecule;
  for (int i = 0; i < 2; ++i)
    molecule.addAtom(6);

  EXPECT_EQ(molecule.coordinate3dCount(), static_cast<size_t>(0));
  molecule.setVibrationFrequencies(Array<double>(1, 1600.0));
  molecule.setVibrationIRIntensities(Array<double>(1, 12.0));

  EXPECT_TRUE(molecule.hasVibrations());
  ASSERT_EQ(molecule.vibrationFrequencies().size(), static_cast<size_t>(1));
  EXPECT_EQ(molecule.vibrationFrequencies()[0], 1600.0);
  EXPECT_EQ(molecule.vibrationIRIntensities()[0], 12.0);
}

TEST_F(MoleculeTest, swapAtomReindexesEveryConformersModes)
{
  // swapAtom() relabels the same structure, so every conformer's normal mode
  // displacements have to follow their atoms, not just the active one's.
  Molecule molecule;
  for (int i = 0; i < 3; ++i)
    molecule.addAtom(6);

  for (size_t conformer = 0; conformer < 2; ++conformer) {
    Array<Array<Vector3>> modes(1);
    for (int atom = 0; atom < 3; ++atom)
      modes[0].push_back(Vector3(atom, static_cast<double>(conformer), 0));
    molecule.setVibrationLx(modes, conformer);
  }

  molecule.swapAtom(0, 2);

  for (size_t conformer = 0; conformer < 2; ++conformer) {
    Array<Vector3> mode = molecule.vibrationLx(0, conformer);
    ASSERT_EQ(mode.size(), static_cast<size_t>(3));
    EXPECT_EQ(mode[0], Vector3(2, static_cast<double>(conformer), 0));
    EXPECT_EQ(mode[2], Vector3(0, static_cast<double>(conformer), 0));
  }
}

TEST_F(MoleculeTest, clearCoordinate3dKeepsTheActiveConformersModes)
{
  // Flattening a trajectory keeps the geometry on screen, so it keeps the
  // vibrations that belong to that geometry and drops the rest.
  Molecule molecule;
  for (int i = 0; i < 2; ++i)
    molecule.addAtom(6);

  for (size_t i = 0; i < 3; ++i)
    molecule.setCoordinate3d(Array<Vector3>(2, Vector3(0, 0, 0)), i);

  molecule.setVibrationFrequencies(Array<double>(1, 1600.0), 0);
  molecule.setVibrationFrequencies(Array<double>(1, 1750.0), 2);

  ASSERT_TRUE(molecule.setCoordinate3d(2));
  molecule.clearCoordinate3d();

  EXPECT_EQ(molecule.vibrationConformerCount(), static_cast<size_t>(1));
  ASSERT_EQ(molecule.vibrationFrequencies().size(), static_cast<size_t>(1));
  EXPECT_EQ(molecule.vibrationFrequencies()[0], 1750.0);
}

TEST_F(MoleculeTest, copiedMoleculesKeepEveryConformersModes)
{
  Molecule molecule;
  for (int i = 0; i < 2; ++i)
    molecule.addAtom(6);

  molecule.setVibrationFrequencies(Array<double>(1, 1600.0), 0);
  molecule.setVibrationFrequencies(Array<double>(1, 1750.0), 1);

  Molecule copy(molecule);
  EXPECT_EQ(copy.vibrationConformerCount(), static_cast<size_t>(2));
  EXPECT_EQ(copy.vibrationFrequencies(1)[0], 1750.0);

  Molecule assigned;
  assigned = molecule;
  EXPECT_EQ(assigned.vibrationConformerCount(), static_cast<size_t>(2));
  EXPECT_EQ(assigned.vibrationFrequencies(1)[0], 1750.0);

  // Moving has to carry the modes across too, not silently drop them.
  Molecule movedFrom(molecule);
  Molecule moveConstructed(std::move(movedFrom));
  EXPECT_EQ(moveConstructed.vibrationConformerCount(), static_cast<size_t>(2));
  EXPECT_EQ(moveConstructed.vibrationFrequencies(1)[0], 1750.0);

  Molecule moveAssignedFrom(molecule);
  Molecule moveAssigned;
  moveAssigned = std::move(moveAssignedFrom);
  EXPECT_EQ(moveAssigned.vibrationConformerCount(), static_cast<size_t>(2));
  EXPECT_EQ(moveAssigned.vibrationFrequencies(1)[0], 1750.0);
}

TEST_F(MoleculeTest, vibrationDataExposesEveryFieldPerConformer)
{
  Molecule molecule;
  for (int i = 0; i < 2; ++i)
    molecule.addAtom(6);

  molecule.setVibrationFrequencies(Array<double>(1, 1600.0), 1);
  molecule.setVibrationIRIntensities(Array<double>(1, 12.0), 1);
  molecule.setVibrationRamanIntensities(Array<double>(1, 3.5), 1);
  Array<Array<Vector3>> modes(1, Array<Vector3>(2, Vector3(0, 0, 1)));
  molecule.setVibrationLx(modes, 1);

  // The indexed accessors read back what was written, for every field.
  EXPECT_EQ(molecule.vibrationIRIntensities(1)[0], 12.0);
  EXPECT_EQ(molecule.vibrationRamanIntensities(1)[0], 3.5);
  EXPECT_EQ(molecule.vibrationLx(0, 1)[0], Vector3(0, 0, 1));

  // A conformer with no data reads as empty rather than as another's.
  EXPECT_TRUE(molecule.vibrationIRIntensities(0).empty());
  EXPECT_TRUE(molecule.vibrationRamanIntensities(0).empty());

  // vibrationData() is the same information in one lookup, and is null for a
  // conformer that has none.
  const Molecule::VibrationData* data = molecule.vibrationData(1);
  ASSERT_NE(data, nullptr);
  EXPECT_FALSE(data->isEmpty());
  EXPECT_EQ(data->frequencies[0], 1600.0);
  EXPECT_EQ(data->irIntensities[0], 12.0);
  EXPECT_EQ(data->ramanIntensities[0], 3.5);
  EXPECT_EQ(data->lx[0][0], Vector3(0, 0, 1));
  EXPECT_EQ(molecule.vibrationData(0), nullptr);

  // clearVibrations() drops every conformer's data, leaving the geometry.
  molecule.clearVibrations();
  EXPECT_EQ(molecule.vibrationConformerCount(), static_cast<size_t>(0));
  EXPECT_FALSE(molecule.hasVibrations(1));
  EXPECT_EQ(molecule.vibrationData(1), nullptr);
  EXPECT_TRUE(molecule.vibrationFrequencies(1).empty());
  EXPECT_EQ(molecule.atomCount(), 2);
}

TEST_F(MoleculeTest, partialChargesFollowTheirAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);

  MatrixX charges(4, 1);
  charges << 1.0, 2.0, 3.0, 4.0;
  molecule.setPartialCharges("test", charges);

  // swapAtom() must reindex every charge model along with the atoms.
  molecule.swapAtom(0, 2);
  MatrixX swapped = molecule.partialCharges("test");
  ASSERT_EQ(swapped.rows(), 4);
  EXPECT_DOUBLE_EQ(swapped(0, 0), 3.0);
  EXPECT_DOUBLE_EQ(swapped(1, 0), 2.0);
  EXPECT_DOUBLE_EQ(swapped(2, 0), 1.0);
  EXPECT_DOUBLE_EQ(swapped(3, 0), 4.0);

  // removeAtom() deliberately clears partial charges instead of reindexing
  // them: any change to the atom set invalidates cached charge models.
  ASSERT_TRUE(molecule.removeAtom(1));
  EXPECT_TRUE(molecule.partialChargeTypes().empty());

  molecule.setPartialCharges("test2",
                             MatrixX::Constant(molecule.atomCount(), 1, 5.0));
  molecule.clearAtoms();
  molecule.addAtom(6);
  EXPECT_TRUE(molecule.partialChargeTypes().empty());
}

/** Build a molecule carrying a spectrum, for the tests below. */
static Molecule moleculeWithSpectra()
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.addBond(0, 1, 1);
  molecule.addBond(1, 2, 1);
  MatrixX spectrum(2, 2);
  spectrum << 1600.0, 12.0, 3000.0, 40.0;
  molecule.setSpectra("IR", spectrum);
  return molecule;
}

TEST_F(MoleculeTest, spectraDoNotSurviveStructuralEdits)
{
  // A spectrum describes one molecule. Any edit that changes which atoms or
  // bonds exist makes it a different molecule, so the spectrum is dropped
  // rather than left attached to something it does not describe.
  Molecule removingAnAtom = moleculeWithSpectra();
  ASSERT_FALSE(removingAnAtom.spectraTypes().empty());
  ASSERT_TRUE(removingAnAtom.removeAtom(3));
  EXPECT_TRUE(removingAnAtom.spectraTypes().empty());

  Molecule removingABond = moleculeWithSpectra();
  ASSERT_TRUE(removingABond.removeBond(0));
  EXPECT_TRUE(removingABond.spectraTypes().empty());

  Molecule cleared = moleculeWithSpectra();
  cleared.clearAtoms();
  EXPECT_TRUE(cleared.spectraTypes().empty());
}

TEST_F(MoleculeTest, clearBondsKeepsCalculatedResults)
{
  // clearBonds() is "re-perceive connectivity", not a structural edit: the
  // player tool pairs it with perceiveBondsSimple() on every animation frame
  // when dynamic bonding is on. Dropping the vibrations there would destroy
  // the very normal modes being animated, so it must not.
  Molecule molecule = moleculeWithSpectra();
  molecule.setVibrationFrequencies(Array<double>(1, 1600.0));
  Array<Array<Vector3>> modes(1);
  for (int i = 0; i < 4; ++i)
    modes[0].push_back(Vector3(0, 0, 1));
  molecule.setVibrationLx(modes);

  molecule.clearBonds();
  molecule.perceiveBondsSimple();

  EXPECT_FALSE(molecule.spectraTypes().empty());
  EXPECT_FALSE(molecule.vibrationFrequencies().empty());
  EXPECT_EQ(molecule.vibrationLx(0).size(), static_cast<size_t>(4));
}

TEST_F(MoleculeTest, formulaCompositionUnitCellCorner)
{
  Molecule molecule;

  // Create a simple cubic unit cell (10 Angstrom sides)
  UnitCell* cell = new UnitCell(10.0, 10.0, 10.0, M_PI / 2, M_PI / 2, M_PI / 2);
  molecule.setUnitCell(cell);

  // Add 8 corner atoms (each at a corner of the unit cell)
  // Each corner atom should count as 1/8, so 8 corners = 1 atom
  Vector3 corners[8] = { Vector3(0, 0, 0),   Vector3(10, 0, 0),
                         Vector3(0, 10, 0),  Vector3(0, 0, 10),
                         Vector3(10, 10, 0), Vector3(10, 0, 10),
                         Vector3(0, 10, 10), Vector3(10, 10, 10) };

  for (int i = 0; i < 8; ++i) {
    Atom a = molecule.addAtom(11); // Sodium
    a.setPosition3d(corners[i]);
  }

  std::map<std::string, size_t> comp = molecule.formulaComposition();
  // 8 corners * 1/8 = 1
  EXPECT_EQ(comp["Na"], 1);
}

TEST_F(MoleculeTest, formulaCompositionUnitCellEdge)
{
  Molecule molecule;

  // Create a simple cubic unit cell (10 Angstrom sides)
  UnitCell* cell = new UnitCell(10.0, 10.0, 10.0, M_PI / 2, M_PI / 2, M_PI / 2);
  molecule.setUnitCell(cell);

  // Add 4 edge atoms (each on an edge of the unit cell, 2 coords at 0 or 1)
  // Each edge atom should count as 1/4, so 4 edges = 1 atom
  Vector3 edges[4] = {
    Vector3(5, 0, 0),  // edge along x at y=0, z=0
    Vector3(5, 10, 0), // edge along x at y=1, z=0
    Vector3(5, 0, 10), // edge along x at y=0, z=1
    Vector3(5, 10, 10) // edge along x at y=1, z=1
  };

  for (int i = 0; i < 4; ++i) {
    Atom a = molecule.addAtom(17); // Chlorine
    a.setPosition3d(edges[i]);
  }

  std::map<std::string, size_t> comp = molecule.formulaComposition();
  // 4 edges * 1/4 = 1
  EXPECT_EQ(comp["Cl"], 1);
}

TEST_F(MoleculeTest, formulaCompositionUnitCellFace)
{
  Molecule molecule;

  // Create a simple cubic unit cell (10 Angstrom sides)
  UnitCell* cell = new UnitCell(10.0, 10.0, 10.0, M_PI / 2, M_PI / 2, M_PI / 2);
  molecule.setUnitCell(cell);

  // Add 2 face atoms (each on a face of the unit cell, 1 coord at 0 or 1)
  // Each face atom should count as 1/2, so 2 faces = 1 atom
  Vector3 faces[2] = {
    Vector3(5, 5, 0), // face at z=0
    Vector3(5, 5, 10) // face at z=1
  };

  for (int i = 0; i < 2; ++i) {
    Atom a = molecule.addAtom(35); // Bromine
    a.setPosition3d(faces[i]);
  }

  std::map<std::string, size_t> comp = molecule.formulaComposition();
  // 2 faces * 1/2 = 1
  EXPECT_EQ(comp["Br"], 1);
}

TEST_F(MoleculeTest, formulaCompositionUnitCellInterior)
{
  Molecule molecule;

  // Create a simple cubic unit cell (10 Angstrom sides)
  UnitCell* cell = new UnitCell(10.0, 10.0, 10.0, M_PI / 2, M_PI / 2, M_PI / 2);
  molecule.setUnitCell(cell);

  // Add an interior atom (no coords at 0 or 1)
  // Should count as 1
  Atom a = molecule.addAtom(26); // Iron
  a.setPosition3d(Vector3(5, 5, 5));

  std::map<std::string, size_t> comp = molecule.formulaComposition();
  EXPECT_EQ(comp["Fe"], 1);
}

TEST_F(MoleculeTest, formulaCompositionUnitCellMixed)
{
  Molecule molecule;

  // Create a simple cubic unit cell (10 Angstrom sides)
  UnitCell* cell = new UnitCell(10.0, 10.0, 10.0, M_PI / 2, M_PI / 2, M_PI / 2);
  molecule.setUnitCell(cell);

  // NaCl rock salt structure simulation:
  // 8 Na at corners = 8 * 1/8 = 1 Na
  Vector3 corners[8] = { Vector3(0, 0, 0),   Vector3(10, 0, 0),
                         Vector3(0, 10, 0),  Vector3(0, 0, 10),
                         Vector3(10, 10, 0), Vector3(10, 0, 10),
                         Vector3(0, 10, 10), Vector3(10, 10, 10) };
  for (int i = 0; i < 8; ++i) {
    Atom a = molecule.addAtom(11); // Na
    a.setPosition3d(corners[i]);
  }

  // 6 Cl at face centers = 6 * 1/2 = 3 Cl... but we want 1 Cl
  // So add 2 face atoms for 1 Cl
  Atom cl1 = molecule.addAtom(17);
  cl1.setPosition3d(Vector3(5, 5, 0)); // z=0 face
  Atom cl2 = molecule.addAtom(17);
  cl2.setPosition3d(Vector3(5, 5, 10)); // z=1 face

  std::map<std::string, size_t> comp = molecule.formulaComposition();
  EXPECT_EQ(comp["Na"], 1);
  EXPECT_EQ(comp["Cl"], 1);
}

// --- PropertyMap standalone tests ---

TEST(PropertyMapTest, DoubleProperties)
{
  PropertyMap pm;
  pm.setDouble("charge", 0, -0.3);
  pm.setDouble("charge", 1, 0.15);

  auto val0 = pm.getDouble("charge", 0);
  auto val1 = pm.getDouble("charge", 1);
  ASSERT_TRUE(val0.has_value());
  ASSERT_TRUE(val1.has_value());
  EXPECT_DOUBLE_EQ(*val0, -0.3);
  EXPECT_DOUBLE_EQ(*val1, 0.15);

  // Missing index
  EXPECT_FALSE(pm.getDouble("charge", 5).has_value());
  // Missing name
  EXPECT_FALSE(pm.getDouble("nonexistent", 0).has_value());
}

TEST(PropertyMapTest, IntProperties)
{
  PropertyMap pm;
  pm.setInt("type", 0, 42);
  pm.setInt("type", 2, 7);

  EXPECT_EQ(*pm.getInt("type", 0), 42);
  // Index 1 was auto-filled with sentinel
  EXPECT_FALSE(pm.getInt("type", 1).has_value());
  EXPECT_EQ(*pm.getInt("type", 2), 7);
}

TEST(PropertyMapTest, StringProperties)
{
  PropertyMap pm;
  pm.setString("label", 0, "C.ar");
  pm.setString("label", 1, "N.am");

  EXPECT_EQ(*pm.getString("label", 0), "C.ar");
  EXPECT_EQ(*pm.getString("label", 1), "N.am");
  EXPECT_FALSE(pm.getString("label", 5).has_value());
}

TEST(PropertyMapTest, SparseMatrices)
{
  PropertyMap pm;
  MatrixX tensor(3, 3);
  tensor << 1, 0, 0, 0, 2, 0, 0, 0, 3;
  pm.setMatrix("nmr_tensor", 5, tensor);

  EXPECT_TRUE(pm.hasMatrix("nmr_tensor", 5));
  EXPECT_FALSE(pm.hasMatrix("nmr_tensor", 0));

  auto result = pm.getMatrix("nmr_tensor", 5);
  ASSERT_TRUE(result.has_value());
  EXPECT_EQ(result->rows(), 3);
  EXPECT_EQ(result->cols(), 3);
  EXPECT_DOUBLE_EQ((*result)(0, 0), 1.0);
  EXPECT_DOUBLE_EQ((*result)(2, 2), 3.0);

  EXPECT_FALSE(pm.getMatrix("nmr_tensor", 0).has_value());
}

TEST(PropertyMapTest, BulkSetGet)
{
  PropertyMap pm;
  Array<double> charges(3, 0.0);
  charges[0] = -0.3;
  charges[1] = 0.15;
  charges[2] = 0.15;
  pm.setDoubles("charge", charges);

  auto retrieved = pm.doubles("charge");
  EXPECT_EQ(retrieved.size(), 3);
  EXPECT_DOUBLE_EQ(retrieved[0], -0.3);

  // Non-existent column returns empty
  EXPECT_TRUE(pm.doubles("nope").empty());
}

TEST(PropertyMapTest, NameEnumeration)
{
  PropertyMap pm;
  pm.setDouble("charge", 0, 1.0);
  pm.setDouble("spin", 0, 0.5);
  pm.setInt("type", 0, 1);
  pm.setString("label", 0, "C");

  auto dnames = pm.doubleNames();
  EXPECT_EQ(dnames.size(), 2);
  EXPECT_TRUE(dnames.count("charge"));
  EXPECT_TRUE(dnames.count("spin"));
  EXPECT_EQ(pm.intNames().size(), 1);
  EXPECT_EQ(pm.stringNames().size(), 1);
}

TEST(PropertyMapTest, AddEntry)
{
  PropertyMap pm;
  pm.setDouble("charge", 0, 1.0);
  pm.setInt("type", 0, 5);
  pm.addEntry(2);

  // Column should now be size 2
  auto col = pm.doubles("charge");
  EXPECT_EQ(col.size(), 2);
  // New entry should be sentinel (nullopt via getter)
  EXPECT_FALSE(pm.getDouble("charge", 1).has_value());
  EXPECT_FALSE(pm.getInt("type", 1).has_value());
}

TEST(PropertyMapTest, RemoveEntry)
{
  PropertyMap pm;
  pm.setDouble("charge", 0, 1.0);
  pm.setDouble("charge", 1, 2.0);
  pm.setDouble("charge", 2, 3.0);

  // Remove index 0 (swap with last, then pop)
  pm.removeEntry(0, 3);

  auto col = pm.doubles("charge");
  EXPECT_EQ(col.size(), 2);
  // Index 0 should now have old index 2's value
  EXPECT_DOUBLE_EQ(*pm.getDouble("charge", 0), 3.0);
  EXPECT_DOUBLE_EQ(*pm.getDouble("charge", 1), 2.0);
}

TEST(PropertyMapTest, RemoveEntrySparseMatrix)
{
  PropertyMap pm;
  MatrixX m1(2, 2);
  m1 << 1, 0, 0, 1;
  MatrixX m2(2, 2);
  m2 << 2, 0, 0, 2;

  pm.setMatrix("tensor", 0, m1);
  pm.setMatrix("tensor", 2, m2);

  // Remove index 0 (swap with last index=2, then pop)
  pm.removeEntry(0, 3);

  // m2 (was at index 2) should now be at index 0
  EXPECT_TRUE(pm.hasMatrix("tensor", 0));
  EXPECT_DOUBLE_EQ((*pm.getMatrix("tensor", 0))(0, 0), 2.0);
  EXPECT_FALSE(pm.hasMatrix("tensor", 2));
}

TEST(PropertyMapTest, SwapEntries)
{
  PropertyMap pm;
  pm.setDouble("charge", 0, 1.0);
  pm.setDouble("charge", 1, 2.0);

  pm.swapEntries(0, 1);
  EXPECT_DOUBLE_EQ(*pm.getDouble("charge", 0), 2.0);
  EXPECT_DOUBLE_EQ(*pm.getDouble("charge", 1), 1.0);
}

TEST(PropertyMapTest, Clear)
{
  PropertyMap pm;
  pm.setDouble("a", 0, 1.0);
  pm.setInt("b", 0, 2);
  pm.setString("c", 0, "x");
  EXPECT_FALSE(pm.empty());

  pm.clear();
  EXPECT_TRUE(pm.empty());
  EXPECT_TRUE(pm.doubleNames().empty());
}

// --- Molecule integration tests ---

TEST_F(MoleculeTest, AtomProperties)
{
  m_testMolecule.atomProperties().setDouble("charge", 0, -0.3);
  m_testMolecule.atomProperties().setDouble("charge", 1, 0.15);
  m_testMolecule.atomProperties().setDouble("charge", 2, 0.15);

  EXPECT_DOUBLE_EQ(*m_testMolecule.atomProperties().getDouble("charge", 0),
                   -0.3);
  EXPECT_DOUBLE_EQ(*m_testMolecule.atomProperties().getDouble("charge", 2),
                   0.15);
}

TEST_F(MoleculeTest, AtomProxyProperties)
{
  Atom o1 = m_testMolecule.atom(0);
  o1.setProperty("spin_density", 0.42);
  o1.setProperty("type_index", 3);
  o1.setProperty("symmetry_label", std::string("C2v"));

  auto spin = o1.property<double>("spin_density");
  ASSERT_TRUE(spin.has_value());
  EXPECT_DOUBLE_EQ(*spin, 0.42);

  auto typeIdx = o1.property<int>("type_index");
  ASSERT_TRUE(typeIdx.has_value());
  EXPECT_EQ(*typeIdx, 3);

  auto symLabel = o1.property<std::string>("symmetry_label");
  ASSERT_TRUE(symLabel.has_value());
  EXPECT_EQ(*symLabel, "C2v");

  // Wrong type returns nullopt
  EXPECT_FALSE(o1.property<int>("spin_density").has_value());
  EXPECT_FALSE(o1.property<double>("symmetry_label").has_value());

  // Numeric to string conversion
  auto spinStr = o1.property<std::string>("spin_density");
  ASSERT_TRUE(spinStr.has_value());
  // Should be a string representation of 0.42
  EXPECT_NE(spinStr->find("0.42"), std::string::npos);
}

TEST_F(MoleculeTest, BondProxyProperties)
{
  Bond b = m_testMolecule.bond(0);
  b.setProperty("wiberg_index", 0.95);

  auto wi = b.property<double>("wiberg_index");
  ASSERT_TRUE(wi.has_value());
  EXPECT_DOUBLE_EQ(*wi, 0.95);
}

TEST_F(MoleculeTest, AtomPropertyMatrices)
{
  Atom o1 = m_testMolecule.atom(0);
  MatrixX tensor(3, 3);
  tensor << 1, 2, 3, 4, 5, 6, 7, 8, 9;
  o1.setProperty("nmr_tensor", tensor);

  auto result = o1.property<MatrixX>("nmr_tensor");
  ASSERT_TRUE(result.has_value());
  EXPECT_EQ(result->rows(), 3);
  EXPECT_DOUBLE_EQ((*result)(1, 1), 5.0);

  // Other atoms don't have it
  Atom h2 = m_testMolecule.atom(1);
  EXPECT_FALSE(h2.property<MatrixX>("nmr_tensor").has_value());
}

TEST_F(MoleculeTest, RemoveAtomPreservesProperties)
{
  // Set properties on all 3 atoms (water: O, H, H)
  m_testMolecule.atomProperties().setDouble("charge", 0, -0.8);
  m_testMolecule.atomProperties().setDouble("charge", 1, 0.4);
  m_testMolecule.atomProperties().setDouble("charge", 2, 0.4);

  // Remove atom 0 (oxygen) — swap-and-pop with atom 2
  m_testMolecule.removeAtom(0);

  EXPECT_EQ(m_testMolecule.atomCount(), 2);
  // Index 0 should now have old atom 2's charge
  auto charge0 = m_testMolecule.atomProperties().getDouble("charge", 0);
  ASSERT_TRUE(charge0.has_value());
  EXPECT_DOUBLE_EQ(*charge0, 0.4);
}

TEST_F(MoleculeTest, CopyMoleculePreservesProperties)
{
  m_testMolecule.atomProperties().setDouble("charge", 0, -0.3);
  m_testMolecule.bondProperties().setDouble("wiberg", 0, 0.95);

  Molecule copy(m_testMolecule);

  EXPECT_DOUBLE_EQ(*copy.atomProperties().getDouble("charge", 0), -0.3);
  EXPECT_DOUBLE_EQ(*copy.bondProperties().getDouble("wiberg", 0), 0.95);

  // Modify copy, verify original unchanged (COW)
  copy.atomProperties().setDouble("charge", 0, 999.0);
  EXPECT_DOUBLE_EQ(*m_testMolecule.atomProperties().getDouble("charge", 0),
                   -0.3);
}

TEST_F(MoleculeTest, ConformerProperties)
{
  // Set up two conformers
  Array<Vector3> coords1(3, Vector3::Zero());
  Array<Vector3> coords2(3, Vector3::Zero());
  m_testMolecule.setCoordinate3d(coords1, 0);
  m_testMolecule.setCoordinate3d(coords2, 1);

  // Store per-conformer energies
  m_testMolecule.conformerProperties().setDouble("energy", 0, -75.5);
  m_testMolecule.conformerProperties().setDouble("energy", 1, -74.2);

  auto e0 = m_testMolecule.conformerProperties().getDouble("energy", 0);
  auto e1 = m_testMolecule.conformerProperties().getDouble("energy", 1);
  ASSERT_TRUE(e0.has_value());
  ASSERT_TRUE(e1.has_value());
  EXPECT_DOUBLE_EQ(*e0, -75.5);
  EXPECT_DOUBLE_EQ(*e1, -74.2);

  // Store per-conformer forces as MatrixX (atomCount x 3)
  MatrixX forces(3, 3);
  forces << 0.1, 0.2, 0.3, -0.1, -0.2, -0.3, 0.0, 0.0, 0.0;
  m_testMolecule.conformerProperties().setMatrix("forces", 0, forces);

  auto f0 = m_testMolecule.conformerProperties().getMatrix("forces", 0);
  ASSERT_TRUE(f0.has_value());
  EXPECT_EQ(f0->rows(), 3);
  EXPECT_EQ(f0->cols(), 3);
  EXPECT_DOUBLE_EQ((*f0)(0, 0), 0.1);

  // Conformer 1 has no forces
  EXPECT_FALSE(m_testMolecule.conformerProperties().hasMatrix("forces", 1));

  // clearCoordinate3d should clear conformer properties
  m_testMolecule.clearCoordinate3d();
  EXPECT_TRUE(m_testMolecule.conformerProperties().empty());
}

// Residues are residue-indexed, not atom-indexed, but the Atom proxies in
// their name maps carry atom indices. swapAtom() has to reindex those too, or
// a residue keeps the names and silently adopts whichever atoms land on the
// old indices.
TEST_F(MoleculeTest, SwapAtomReindexesResidues)
{
  Avogadro::Core::Molecule molecule;
  molecule.addAtom(7).setPosition3d(Avogadro::Vector3(0.0, 0.0, 0.0)); // N
  molecule.addAtom(6).setPosition3d(Avogadro::Vector3(1.5, 0.0, 0.0)); // CA
  molecule.addAtom(8).setPosition3d(Avogadro::Vector3(2.5, 1.0, 0.0)); // O

  std::string resName = "ALA";
  Avogadro::Index resNumber = 1;
  char chain = 'A';
  Avogadro::Core::Residue& residue =
    molecule.addResidue(resName, resNumber, chain);
  residue.addResidueAtom("N", molecule.atom(0));
  residue.addResidueAtom("CA", molecule.atom(1));
  residue.addResidueAtom("O", molecule.atom(2));

  molecule.swapAtom(0, 2);

  // Each name must still resolve to the atom it was given, which is now at a
  // different index and is identified here by its element.
  const Avogadro::Core::Residue& swapped = molecule.residue(0);
  auto at = [&molecule](const Avogadro::Core::Residue& r, const char* name) {
    return molecule.atom(r.atomIndexByName(name));
  };
  EXPECT_EQ(static_cast<Avogadro::Index>(2), swapped.atomIndexByName("N"));
  EXPECT_EQ(7, at(swapped, "N").atomicNumber());
  EXPECT_EQ(static_cast<Avogadro::Index>(1), swapped.atomIndexByName("CA"));
  EXPECT_EQ(6, at(swapped, "CA").atomicNumber());
  EXPECT_EQ(static_cast<Avogadro::Index>(0), swapped.atomIndexByName("O"));
  EXPECT_EQ(8, at(swapped, "O").atomicNumber());

  // Swapping back restores the original numbering.
  molecule.swapAtom(0, 2);
  EXPECT_EQ(static_cast<Avogadro::Index>(0),
            molecule.residue(0).atomIndexByName("N"));
  EXPECT_EQ(static_cast<Avogadro::Index>(2),
            molecule.residue(0).atomIndexByName("O"));
}

// An atom outside the residue must not be dragged into it by a swap.
TEST_F(MoleculeTest, SwapAtomLeavesUnrelatedAtomsOutOfResidues)
{
  Avogadro::Core::Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(static_cast<unsigned char>(6 + i));

  std::string resName = "LIG";
  Avogadro::Index resNumber = 1;
  char chain = 'A';
  Avogadro::Core::Residue& residue =
    molecule.addResidue(resName, resNumber, chain);
  residue.addResidueAtom("C1", molecule.atom(0));

  // Atom 3 belongs to no residue; swapping it with the residue's only atom
  // must move the membership, not duplicate or drop it.
  molecule.swapAtom(0, 3);

  const Avogadro::Core::Residue& swapped = molecule.residue(0);
  EXPECT_EQ(static_cast<size_t>(1), swapped.atomIndices().size());
  EXPECT_EQ(static_cast<Avogadro::Index>(3), swapped.atomIndexByName("C1"));
  EXPECT_EQ(6, molecule.atom(swapped.atomIndexByName("C1")).atomicNumber());
}

// Constraints name atoms by index without being atom-indexed themselves, so
// swapAtom() has to reindex them or a constraint silently starts restraining
// different atoms.
TEST_F(MoleculeTest, SwapAtomReindexesConstraints)
{
  Avogadro::Core::Molecule molecule;
  for (int i = 0; i < 5; ++i)
    molecule.addAtom(static_cast<unsigned char>(6 + i));

  // A distance constraint on atoms 0-1, and a torsion on 0-1-2-3.
  molecule.addConstraint(1.5, 0, 1);
  molecule.addConstraint(60.0, 0, 1, 2, 3);

  molecule.swapAtom(0, 4);

  const auto& distance = molecule.constraints()[0];
  EXPECT_EQ(static_cast<Avogadro::Index>(4), distance.aIndex());
  EXPECT_EQ(static_cast<Avogadro::Index>(1), distance.bIndex());
  EXPECT_EQ(1.5, distance.value());
  // An unused reference stays unused rather than being reindexed onto an atom.
  EXPECT_EQ(Avogadro::MaxIndex, distance.cIndex());
  EXPECT_EQ(Avogadro::MaxIndex, distance.dIndex());
  EXPECT_EQ(Avogadro::Core::Constraint::DistanceConstraint, distance.type());

  const auto& torsion = molecule.constraints()[1];
  EXPECT_EQ(static_cast<Avogadro::Index>(4), torsion.aIndex());
  EXPECT_EQ(static_cast<Avogadro::Index>(1), torsion.bIndex());
  EXPECT_EQ(static_cast<Avogadro::Index>(2), torsion.cIndex());
  EXPECT_EQ(static_cast<Avogadro::Index>(3), torsion.dIndex());
  EXPECT_EQ(60.0, torsion.value());
  EXPECT_EQ(Avogadro::Core::Constraint::TorsionConstraint, torsion.type());

  // A swap between two atoms a constraint names must exchange them, not drop
  // one of them.
  molecule.swapAtom(1, 2);
  const auto& swapped = molecule.constraints()[1];
  EXPECT_EQ(static_cast<Avogadro::Index>(2), swapped.bIndex());
  EXPECT_EQ(static_cast<Avogadro::Index>(1), swapped.cIndex());
}

// A basis set records which atom each basis function sits on. Renumbering
// atoms under a wavefunction has to carry those references across, or the
// orbitals are silently attributed to the wrong nuclei.
TEST_F(MoleculeTest, SwapAtomReindexesGaussianBasis)
{
  Avogadro::Core::Molecule molecule;
  for (int i = 0; i < 3; ++i)
    molecule.addAtom(static_cast<unsigned char>(6 + i));

  auto* basis = new Avogadro::Core::GaussianSet;
  basis->setMolecule(&molecule);
  // One shell on atom 0, two on atom 2, one on atom 1.
  basis->addBasis(0, Avogadro::Core::GaussianSet::S);
  basis->addBasis(2, Avogadro::Core::GaussianSet::S);
  basis->addBasis(2, Avogadro::Core::GaussianSet::P);
  basis->addBasis(1, Avogadro::Core::GaussianSet::S);
  molecule.setBasisSet(basis);

  molecule.swapAtom(0, 2);

  // Shell order is untouched -- only the atom each shell names moves, which
  // is what keeps MO coefficients valid.
  const std::vector<unsigned int> expected = { 2, 0, 0, 1 };
  EXPECT_EQ(expected, basis->atomIndices());
}

// Normal mode displacements are stored per mode per atom, so they have to
// follow their atom through a renumbering.
TEST_F(MoleculeTest, SwapAtomCarriesVibrationalDisplacements)
{
  Avogadro::Core::Molecule molecule;
  for (int i = 0; i < 3; ++i)
    molecule.addAtom(static_cast<unsigned char>(6 + i));

  Avogadro::Core::Array<double> frequencies;
  frequencies.push_back(1000.0);
  frequencies.push_back(2000.0);
  molecule.setVibrationFrequencies(frequencies);

  // Two modes, each giving atom i the displacement (i, 0, 0) or (0, i, 0).
  Avogadro::Core::Array<Avogadro::Core::Array<Avogadro::Vector3>> lx;
  for (int mode = 0; mode < 2; ++mode) {
    Avogadro::Core::Array<Avogadro::Vector3> displacements;
    for (int i = 0; i < 3; ++i)
      displacements.push_back(mode == 0 ? Avogadro::Vector3(i, 0.0, 0.0)
                                        : Avogadro::Vector3(0.0, i, 0.0));
    lx.push_back(displacements);
  }
  molecule.setVibrationLx(lx);

  molecule.swapAtom(0, 2);

  // Atom 0's displacement is now at index 2, and vice versa, in every mode.
  const Avogadro::Core::Array<Avogadro::Vector3> mode0 =
    molecule.vibrationLx(0);
  const Avogadro::Core::Array<Avogadro::Vector3> mode1 =
    molecule.vibrationLx(1);
  ASSERT_EQ(static_cast<size_t>(3), mode0.size());
  EXPECT_EQ(Avogadro::Vector3(2.0, 0.0, 0.0), mode0[0]);
  EXPECT_EQ(Avogadro::Vector3(0.0, 0.0, 0.0), mode0[2]);
  EXPECT_EQ(Avogadro::Vector3(0.0, 2.0, 0.0), mode1[0]);
  EXPECT_EQ(Avogadro::Vector3(0.0, 0.0, 0.0), mode1[2]);
  // The frequencies are mode-indexed and must not move.
  ASSERT_EQ(static_cast<size_t>(2), molecule.vibrationFrequencies().size());
  EXPECT_EQ(1000.0, molecule.vibrationFrequencies()[0]);
}

TEST_F(MoleculeTest, scanCoordinatesFollowTheirAtoms)
{
  // Scan coordinates name atoms by index, like constraints, but are stored in
  // the property map, so none of the per-atom bookkeeping reaches them. A
  // stale index measures whatever atom lands in that slot and plots a
  // believable curve for the wrong thing.
  Molecule molecule;
  for (int i = 0; i < 5; ++i)
    molecule.addAtom(6);

  molecule.addScanCoordinate(Avogadro::Core::Constraint(0, 4));
  molecule.addScanCoordinate(Avogadro::Core::Constraint(1, 2, 3));

  // A swap only relabels the structure, so both coordinates survive it.
  molecule.swapAtom(0, 3);
  std::vector<Avogadro::Core::Constraint> coordinates =
    molecule.scanCoordinates();
  ASSERT_EQ(coordinates.size(), 2u);
  EXPECT_EQ(coordinates[0].aIndex(), 3u);
  EXPECT_EQ(coordinates[0].bIndex(), 4u);
  EXPECT_EQ(coordinates[1].aIndex(), 1u);
  EXPECT_EQ(coordinates[1].bIndex(), 2u);
  EXPECT_EQ(coordinates[1].cIndex(), 0u);
  // Unused slots must stay unused, or the type changes.
  EXPECT_EQ(coordinates[0].cIndex(), Avogadro::MaxIndex);
  EXPECT_EQ(coordinates[0].type(),
            Avogadro::Core::Constraint::DistanceConstraint);
  EXPECT_EQ(coordinates[1].type(), Avogadro::Core::Constraint::AngleConstraint);
}

TEST_F(MoleculeTest, scanCoordinatesDropTheirRemovedAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 5; ++i)
    molecule.addAtom(6);

  molecule.addScanCoordinate(Avogadro::Core::Constraint(0, 1)); // untouched
  molecule.addScanCoordinate(Avogadro::Core::Constraint(2, 4)); // names both
  molecule.addScanCoordinate(Avogadro::Core::Constraint(0, 1, 2, 3));

  // removeAtom() swaps the last atom into the hole, so a coordinate naming
  // atom 4 has to follow it to index 2, and one naming atom 2 is gone.
  ASSERT_TRUE(molecule.removeAtom(2));
  EXPECT_EQ(molecule.atomCount(), 4);

  std::vector<Avogadro::Core::Constraint> coordinates =
    molecule.scanCoordinates();
  ASSERT_EQ(coordinates.size(), 1u);
  EXPECT_EQ(coordinates[0].aIndex(), 0u);
  EXPECT_EQ(coordinates[0].bIndex(), 1u);

  // Every surviving index still has to name a real atom.
  for (const auto& coordinate : coordinates)
    EXPECT_TRUE(coordinate.isValid(molecule.atomCount()));
}

TEST_F(MoleculeTest, scanCoordinatesFollowTheSwappedInAtom)
{
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.addScanCoordinate(Avogadro::Core::Constraint(0, 3));

  // Atom 3 lands at index 1, so the coordinate must now read 0-1.
  ASSERT_TRUE(molecule.removeAtom(1));
  std::vector<Avogadro::Core::Constraint> coordinates =
    molecule.scanCoordinates();
  ASSERT_EQ(coordinates.size(), 1u);
  EXPECT_EQ(coordinates[0].aIndex(), 0u);
  EXPECT_EQ(coordinates[0].bIndex(), 1u);
}

TEST_F(MoleculeTest, scanCoordinatesGoWithTheAtoms)
{
  Molecule molecule;
  for (int i = 0; i < 3; ++i)
    molecule.addAtom(6);
  molecule.addScanCoordinate(Avogadro::Core::Constraint(0, 1, 2));

  // Whatever atoms are added next are not the ones that were measured.
  molecule.clearAtoms();
  EXPECT_TRUE(molecule.scanCoordinates().empty());

  for (int i = 0; i < 3; ++i)
    molecule.addAtom(8);
  EXPECT_TRUE(molecule.scanCoordinates().empty());
}

TEST_F(MoleculeTest, scanCoordinatesRejectValuesThatAreNotAtomIndices)
{
  // The property map holds doubles, and the matrix can arrive from a file
  // rather than from setScanCoordinates(). A fractional or absurd value must
  // not be rounded or cast into some unrelated atom.
  Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);

  MatrixX matrix(4, 4);
  matrix << 0.0, 1.0, -1.0, -1.0, // usable
    2.5, 1.0, -1.0, -1.0,         // fractional
    0.0, 1.0e300, -1.0, -1.0,     // far outside Index
    0.0, std::numeric_limits<double>::quiet_NaN(), -1.0, -1.0;
  molecule.setData("scanCoordinates", matrix);

  std::vector<Avogadro::Core::Constraint> coordinates =
    molecule.scanCoordinates();
  ASSERT_EQ(coordinates.size(), 1u);
  EXPECT_EQ(coordinates[0].aIndex(), 0u);
  EXPECT_EQ(coordinates[0].bIndex(), 1u);
}

TEST_F(MoleculeTest, RemoveAtomDropsConstraintsThatLoseAnAtom)
{
  Avogadro::Core::Molecule molecule;
  for (int i = 0; i < 5; ++i)
    molecule.addAtom(6);

  molecule.addConstraint(1.5, 0, 1);        // untouched by the removal
  molecule.addConstraint(1.4, 2, 3);        // names the atom being removed
  molecule.addConstraint(60.0, 0, 1, 2, 3); // also names it

  // Removing atom 2 leaves only the constraint that never mentioned it. A
  // constraint that lost an atom must go rather than be shortened onto the
  // atoms that remain: an optimizer would hold that different coordinate just
  // as stiffly as the one actually asked for.
  ASSERT_TRUE(molecule.removeAtom(2));
  ASSERT_EQ(molecule.constraints().size(), 1u);

  const auto& kept = molecule.constraints()[0];
  EXPECT_EQ(kept.aIndex(), static_cast<Avogadro::Index>(0));
  EXPECT_EQ(kept.bIndex(), static_cast<Avogadro::Index>(1));
  EXPECT_EQ(kept.value(), 1.5);
  EXPECT_EQ(kept.type(), Avogadro::Core::Constraint::DistanceConstraint);
}

TEST_F(MoleculeTest, RemoveAtomFollowsTheSwappedInConstraintAtom)
{
  Avogadro::Core::Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);

  molecule.addConstraint(1.5, 0, 3);
  molecule.constraints()[0].setK(500.0);

  // removeAtom() swaps the last atom into the hole, so the constraint on atom
  // 3 now holds atom 1. Left alone it would hold whatever landed there.
  ASSERT_TRUE(molecule.removeAtom(1));
  ASSERT_EQ(molecule.constraints().size(), 1u);

  const auto& moved = molecule.constraints()[0];
  EXPECT_EQ(moved.aIndex(), static_cast<Avogadro::Index>(0));
  EXPECT_EQ(moved.bIndex(), static_cast<Avogadro::Index>(1));
  // The restraint itself is unchanged: same target, same force constant.
  EXPECT_EQ(moved.value(), 1.5);
  EXPECT_EQ(moved.k(), 500.0);
  EXPECT_EQ(moved.type(), Avogadro::Core::Constraint::DistanceConstraint);

  // And every surviving reference still names a real atom.
  EXPECT_TRUE(moved.isValid(molecule.atomCount()));
}

TEST_F(MoleculeTest, RemoveAtomKeepsAnExplicitConstraintType)
{
  // An out-of-plane constraint has the same four references as a torsion, so
  // its type cannot be inferred and must survive the reindexing.
  Avogadro::Core::Molecule molecule;
  for (int i = 0; i < 5; ++i)
    molecule.addAtom(6);

  molecule.addConstraint(10.0, 0, 1, 2, 4);
  molecule.constraints()[0].setType(
    Avogadro::Core::Constraint::OutOfPlaneConstraint);

  ASSERT_TRUE(molecule.removeAtom(3));
  ASSERT_EQ(molecule.constraints().size(), 1u);
  EXPECT_EQ(molecule.constraints()[0].dIndex(),
            static_cast<Avogadro::Index>(3));
  EXPECT_EQ(molecule.constraints()[0].type(),
            Avogadro::Core::Constraint::OutOfPlaneConstraint);
}

TEST_F(MoleculeTest, ClearAtomsClearsConstraints)
{
  Avogadro::Core::Molecule molecule;
  for (int i = 0; i < 4; ++i)
    molecule.addAtom(6);
  molecule.addConstraint(1.5, 0, 1);
  molecule.addConstraint(60.0, 0, 1, 2, 3);

  // Whatever atoms are added next are not the ones that were constrained.
  molecule.clearAtoms();
  EXPECT_TRUE(molecule.constraints().empty());

  for (int i = 0; i < 4; ++i)
    molecule.addAtom(8);
  EXPECT_TRUE(molecule.constraints().empty());
}

// Three geometries a fixed distance apart, with the timing supplied by the
// caller rather than stored on the molecule -- which is the usual case, since
// hardly any trajectory format records when each frame was written.
TEST_F(MoleculeTest, estimateVelocitiesUniformTimeStep)
{
  Molecule molecule;
  molecule.addAtom(1);
  molecule.addAtom(1);

  for (int i = 0; i < 3; ++i) {
    Array<Vector3> coords;
    coords.push_back(Vector3(i, 0.0, 0.0));
    coords.push_back(Vector3(i + 1.0, 0.0, 0.0));
    molecule.setCoordinate3d(coords, i);
  }

  // No timesteps stored, so the no-argument overload has nothing to work with.
  molecule.estimateVelocities();
  EXPECT_TRUE(molecule.velocities(0).empty());

  // 1 Angstrom every 0.5 ps is 2 Angstrom/ps.
  molecule.estimateVelocities(0.5);

  for (int i = 0; i < 3; ++i) {
    Array<Vector3> v = molecule.velocities(i);
    ASSERT_EQ(v.size(), static_cast<size_t>(2));
    EXPECT_NEAR(v[0].x(), 2.0, 1e-9);
    EXPECT_NEAR(v[1].x(), 2.0, 1e-9);
  }

  // The per-coordinate-set scalars land in the property map next to
  // "energies" and "forces".
  ASSERT_TRUE(molecule.hasData("velocities"));
  std::vector<double> speeds = molecule.data("velocities").toList();
  ASSERT_EQ(speeds.size(), static_cast<size_t>(3));
  for (double speed : speeds)
    EXPECT_NEAR(speed, 2.0, 1e-9);

  // Both atoms move alike, so there is no spread in their speeds.
  std::vector<double> deviations = molecule.data("velocityDeviations").toList();
  ASSERT_EQ(deviations.size(), static_cast<size_t>(3));
  for (double deviation : deviations)
    EXPECT_NEAR(deviation, 0.0, 1e-9);

  // ... and the motion is pure translation of the whole molecule, which is
  // drift rather than heat, so the temperature is zero.
  std::vector<double> temperatures = molecule.data("temperatures").toList();
  ASSERT_EQ(temperatures.size(), static_cast<size_t>(3));
  for (double temperature : temperatures)
    EXPECT_NEAR(temperature, 0.0, 1e-9);
}

// Two hydrogens flying apart along x at the same speed: the center of mass
// stays put, so all of the kinetic energy is thermal.
TEST_F(MoleculeTest, estimateVelocitiesTemperature)
{
  const double speed = 19.0; // Angstrom/ps
  const double dt = 0.25;    // ps

  Molecule molecule;
  molecule.addAtom(1);
  molecule.addAtom(1);

  Array<Vector3> coords0;
  coords0.push_back(Vector3(0.0, 0.0, 0.0));
  coords0.push_back(Vector3(2.0, 0.0, 0.0));
  molecule.setCoordinate3d(coords0, 0);

  Array<Vector3> coords1;
  coords1.push_back(Vector3(-speed * dt, 0.0, 0.0));
  coords1.push_back(Vector3(2.0 + speed * dt, 0.0, 0.0));
  molecule.setCoordinate3d(coords1, 1);

  molecule.estimateVelocities(dt);

  Array<Vector3> v = molecule.velocities(1);
  ASSERT_EQ(v.size(), static_cast<size_t>(2));
  EXPECT_NEAR(v[0].x(), -speed, 1e-9);
  EXPECT_NEAR(v[1].x(), speed, 1e-9);

  // T = 2 KE / (N_df k_B), with KE = 1/2 sum m v^2 = m * speed^2 here, three
  // degrees of freedom left after the center-of-mass translation is removed,
  // and k_B = 0.831446261815324 amu A^2 / (ps^2 K).
  const double mass = Avogadro::Core::Elements::mass(1);
  const double expected =
    2.0 * (mass * speed * speed) / (3.0 * 0.831446261815324);

  std::vector<double> temperatures = molecule.data("temperatures").toList();
  ASSERT_EQ(temperatures.size(), static_cast<size_t>(2));
  EXPECT_NEAR(temperatures[1], expected, 1e-6);
  // The first set takes a forward difference over the same pair of geometries.
  EXPECT_NEAR(temperatures[0], expected, 1e-6);

  std::vector<double> speeds = molecule.data("velocities").toList();
  ASSERT_EQ(speeds.size(), static_cast<size_t>(2));
  EXPECT_NEAR(speeds[1], speed, 1e-9);
}

// The spread of the atomic speeds is what the plot's error bars show, so it
// has to follow the distribution rather than the average.
TEST_F(MoleculeTest, estimateVelocitiesSpeedSpread)
{
  Molecule molecule;
  molecule.addAtom(1);
  molecule.addAtom(1);

  Array<Vector3> coords0;
  coords0.push_back(Vector3(0.0, 0.0, 0.0));
  coords0.push_back(Vector3(5.0, 0.0, 0.0));
  molecule.setCoordinate3d(coords0, 0);

  Array<Vector3> coords1;
  coords1.push_back(Vector3(-1.0, 0.0, 0.0)); // 1 Angstrom/ps
  coords1.push_back(Vector3(8.0, 0.0, 0.0));  // 3 Angstrom/ps
  molecule.setCoordinate3d(coords1, 1);

  molecule.estimateVelocities(1.0);

  // Speeds of 1 and 3: mean 2, population standard deviation 1.
  std::vector<double> speeds = molecule.data("velocities").toList();
  std::vector<double> deviations = molecule.data("velocityDeviations").toList();
  ASSERT_EQ(speeds.size(), static_cast<size_t>(2));
  ASSERT_EQ(deviations.size(), static_cast<size_t>(2));
  EXPECT_NEAR(speeds[1], 2.0, 1e-9);
  EXPECT_NEAR(deviations[1], 1.0, 1e-9);
}

// A single geometry is not a trajectory, and must not leave stale scalars
// behind for something else to plot.
TEST_F(MoleculeTest, estimateVelocitiesSingleGeometry)
{
  Molecule molecule;
  molecule.addAtom(1);
  molecule.addAtom(1);

  Array<Vector3> coords;
  coords.push_back(Vector3(0.0, 0.0, 0.0));
  coords.push_back(Vector3(1.0, 0.0, 0.0));
  molecule.setCoordinate3d(coords, 0);

  molecule.estimateVelocities(1.0);

  EXPECT_TRUE(molecule.velocities(0).empty());
  EXPECT_TRUE(molecule.data("velocities").toList().empty());
  EXPECT_TRUE(molecule.data("temperatures").toList().empty());
  // Removed outright, not left as empty lists for a file writer to trip on.
  EXPECT_FALSE(molecule.hasData("velocities"));
  EXPECT_FALSE(molecule.hasData("velocityDeviations"));
  EXPECT_FALSE(molecule.hasData("temperatures"));
}

// A labeled atom weighs what its isotope weighs, which is the difference
// between the right temperature and one several percent out.
TEST_F(MoleculeTest, estimateVelocitiesTemperatureUsesIsotopeMasses)
{
  const double speed = 19.0; // Angstrom/ps
  const double dt = 0.25;    // ps

  const auto build = [speed, dt](unsigned short isotope) {
    Molecule molecule;
    molecule.addAtom(1);
    molecule.addAtom(1);
    if (isotope > 0) {
      molecule.setIsotope(0, isotope);
      molecule.setIsotope(1, isotope);
    }

    Array<Vector3> coords0;
    coords0.push_back(Vector3(0.0, 0.0, 0.0));
    coords0.push_back(Vector3(2.0, 0.0, 0.0));
    molecule.setCoordinate3d(coords0, 0);

    Array<Vector3> coords1;
    coords1.push_back(Vector3(-speed * dt, 0.0, 0.0));
    coords1.push_back(Vector3(2.0 + speed * dt, 0.0, 0.0));
    molecule.setCoordinate3d(coords1, 1);

    molecule.estimateVelocities(dt);
    return molecule.data("temperatures").toList()[1];
  };

  const double hydrogen = build(0);
  const double deuterium = build(2);

  // The kinetic energy is linear in the mass, so deuterium at the same speed
  // is hotter by exactly the mass ratio.
  const double ratio = Avogadro::Core::Elements::isotopeMass(1, 2) /
                       Avogadro::Core::Elements::mass(1);
  EXPECT_GT(ratio, 1.9);
  EXPECT_NEAR(deuterium, hydrogen * ratio, 1e-6);
}

// An atom added after the position arrays were filled has an index past the
// end of them while they are still non-empty. position3d() used to guard only
// on the arrays being non-empty, so it indexed straight past the end -- an
// out-of-bounds read reached from centerOfGeometry(), centerOfMass(),
// radius() and anything else that walks atomCount().
//
// Found by the Windows fuzz job, core/molecule, on a one-byte input: ten
// atoms with positions, then one more atom appended without one.
//
// The force array is not exposed the same way -- addAtom() runs
// clearCalculatedResults(), which empties it -- but forceVector() carried the
// identical guard, so it is checked here too.
TEST_F(MoleculeTest, atomWithoutPosition)
{
  Molecule molecule;
  molecule.addAtom(1);
  molecule.setAtomPosition3d(0, Vector3(1.0, 2.0, 3.0));
  molecule.setAtomPosition2d(0, Vector2(1.0, 2.0));

  Array<Vector3> forces;
  forces.push_back(Vector3(0.5, 0.5, 0.5));
  ASSERT_TRUE(molecule.setForceVectors(forces));
  EXPECT_EQ(molecule.atom(0).forceVector(), Vector3(0.5, 0.5, 0.5));

  // Every array is now exactly as long as the molecule. Appending an atom
  // leaves the position arrays one short, which is the state that used to
  // read off the end.
  molecule.addAtom(6);

  ASSERT_EQ(molecule.atomCount(), static_cast<Index>(2));
  ASSERT_EQ(molecule.atomPositions3d().size(), static_cast<size_t>(1));
  ASSERT_EQ(molecule.atomPositions2d().size(), static_cast<size_t>(1));

  EXPECT_EQ(molecule.atom(0).position3d(), Vector3(1.0, 2.0, 3.0));
  EXPECT_EQ(molecule.atom(0).position2d(), Vector2(1.0, 2.0));

  // The atom with no position reads as the origin rather than off the end.
  EXPECT_EQ(molecule.atom(1).position3d(), Vector3::Zero());
  EXPECT_EQ(molecule.atom(1).position2d(), Vector2::Zero());

  // These walk atomCount() through the accessors above, so they are the paths
  // the fuzzer actually crashed in.
  EXPECT_EQ(molecule.centerOfGeometry(), Vector3(0.5, 1.0, 1.5));
  EXPECT_TRUE(std::isfinite(molecule.radius()));
}

TEST_F(MoleculeTest, swapBondIgnoresOutOfRangeIndices)
{
  // See Graph::swapEdgeIndices(): an undo command can hold a bond index that
  // is no longer a bond. m_bondOrders was indexed with it unchecked.
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(1);
  molecule.addBond(0, 1, 1);

  molecule.swapBond(0, 3);
  molecule.swapBond(2, 0);
  molecule.swapAtom(0, 5);
  molecule.swapAtom(8, 1);

  EXPECT_EQ(static_cast<Index>(2), molecule.atomCount());
  EXPECT_EQ(static_cast<Index>(1), molecule.bondCount());
  EXPECT_EQ(1, molecule.bondOrder(0));
  EXPECT_EQ(6, molecule.atom(0).atomicNumber());
}

namespace {

// Every array Molecule keeps that is indexed by atom or by bond, checked
// against atomCount()/bondCount() and against each other. An array that
// setXxx() grows lazily (positions, labels, colors, ...) is allowed to be
// shorter than the count it is keyed by -- see atomWithoutPosition above --
// but never longer, and every stored atom/bond index has to name a real
// atom or bond. SCOPED_TRACE names the mutation under test, so a failure
// says which step broke it.
//
// This checks structure, not content: a ragged (partially populated) array
// can pass every check here while still holding a removed atom's data at
// the index a different atom now occupies, because its size never leaves
// the allowed range either way. See
// RemoveAtomInRaggedOptionalArrayClearsStaleEntry, which needs known content
// to catch that instead. The bond-label bound below is a real guarantee now
// that removeBond()/swapBond() keep m_bondLabels in step (see
// RemoveBondLabelFollowsSwappedInBond) -- makeDecoratedMolecule() exercises
// it on every call below rather than leaving it untested.
//
// The element mask is included here too, now that removeAtom() updates it
// correctly (see RemoveAtomElementMaskDropsExtinctElement); it used to be
// checked separately to avoid tripping that bug on every test that used more
// than one element.
void expectConsistent(const Molecule& mol, const std::string& step)
{
  SCOPED_TRACE(step);
  const Index n = mol.atomCount();
  const Index m = mol.bondCount(); // asserts m_graph/m_bondOrders agree

  EXPECT_EQ(mol.graph().vertexCount(), static_cast<size_t>(n));
  EXPECT_EQ(mol.bondOrders().size(), static_cast<size_t>(m));
  EXPECT_EQ(mol.bondPairs().size(), static_cast<size_t>(m));
  EXPECT_LE(mol.bondLabels().size(), static_cast<size_t>(m));
  EXPECT_EQ(mol.layer().atomCount(), static_cast<size_t>(n));

  Molecule::ElementMask expectedElements;
  for (Index i = 0; i < n; ++i) {
    const unsigned char z = mol.atomicNumber(i);
    expectedElements.set(z < Avogadro::Core::element_count
                           ? z
                           : Avogadro::Core::element_count - 1);
  }
  EXPECT_EQ(expectedElements, mol.elements());

  for (Index i = 0; i < m; ++i) {
    const auto& pair = mol.bondPairs()[i];
    EXPECT_LT(pair.first, n) << "bond " << i << " endpoint a";
    EXPECT_LT(pair.second, n) << "bond " << i << " endpoint b";
  }

  EXPECT_LE(mol.atomPositions2d().size(), static_cast<size_t>(n));
  EXPECT_LE(mol.atomPositions3d().size(), static_cast<size_t>(n));
  EXPECT_LE(mol.atomLabels().size(), static_cast<size_t>(n));
  EXPECT_LE(mol.hybridizations().size(), static_cast<size_t>(n));
  EXPECT_LE(mol.formalCharges().size(), static_cast<size_t>(n));
  EXPECT_LE(mol.isotopes().size(), static_cast<size_t>(n));
  EXPECT_LE(mol.colors().size(), static_cast<size_t>(n));
  EXPECT_LE(mol.forceVectors().size(), static_cast<size_t>(n));

  // Stored as 3 rows per atom; see setFrozenAtom().
  const Eigen::Index maskRows = mol.frozenAtomMask().rows();
  EXPECT_EQ(maskRows % 3, 0);
  EXPECT_LE(maskRows / 3, static_cast<Eigen::Index>(n));

  // Residue-indexed, but the Atom proxies in each name map carry atom
  // indices. swapAtom() reindexes them (SwapAtomReindexesResidues);
  // removeAtom() deliberately does not -- see the comment above
  // swapAtom() in molecule.cpp -- so a reference can silently name the
  // wrong atom after a removal without ever going out of bounds. Bounds
  // is all this checks.
  for (const auto& residue : mol.residues()) {
    for (Avogadro::Index index : residue.atomIndices())
      EXPECT_LT(index, n) << "residue atom";
  }

  auto expectAtomReference = [n](Index index, const char* what) {
    if (index != Avogadro::MaxIndex)
      EXPECT_LT(index, n) << what;
  };
  for (const auto& constraint : mol.constraints()) {
    expectAtomReference(constraint.aIndex(), "constraint a");
    expectAtomReference(constraint.bIndex(), "constraint b");
    expectAtomReference(constraint.cIndex(), "constraint c");
    expectAtomReference(constraint.dIndex(), "constraint d");
  }
  for (const auto& coordinate : mol.scanCoordinates()) {
    expectAtomReference(coordinate.aIndex(), "scan a");
    expectAtomReference(coordinate.bIndex(), "scan b");
    expectAtomReference(coordinate.cIndex(), "scan c");
    expectAtomReference(coordinate.dIndex(), "scan d");
  }
}

// A molecule with every optional per-atom array populated, a multi-order
// bond, a residue, a constraint, a selection, a frozen atom, partial
// charges, two coordinate sets and a mesh -- the shape most likely to
// expose an array removeAtom()/swapAtom() forgot. Bond labels are populated
// too, now that removeBond()/swapBond() keep m_bondLabels in step (see
// RemoveBondLabelFollowsSwappedInBond); expectConsistent() checks its bound
// on every use of this fixture rather than the fixture dodging the array.
Molecule makeDecoratedMolecule()
{
  Molecule mol;
  mol.addAtom(6); // 0: C
  mol.addAtom(7); // 1: N
  mol.addAtom(8); // 2: O
  mol.addAtom(1); // 3: H
  mol.addAtom(1); // 4: H

  for (Index i = 0; i < mol.atomCount(); ++i) {
    const auto fi = static_cast<double>(i);
    mol.setAtomPosition3d(i, Vector3(fi, fi * 0.1, 0.0));
    mol.setAtomPosition2d(i, Vector2(fi, 0.0));
    mol.setAtomLabel(i, "atom" + std::to_string(i));
    mol.setFormalCharge(i, static_cast<signed char>(i == 2 ? -1 : 0));
    mol.setIsotope(i, i == 3 ? 2 : 0);
    mol.setHybridization(i, Avogadro::Core::SP3);
    mol.setColor(i,
                 Avogadro::Vector3ub(static_cast<unsigned char>(10 * i), 0, 0));
  }
  mol.setAtomSelected(1, true);
  mol.setAtomSelected(3, true);
  mol.setFrozenAtom(4, true);

  mol.addBond(0, 1, 1);
  mol.addBond(0, 2, 2);
  mol.addBond(1, 3, 1);
  mol.addBond(1, 4, 1);
  for (Index i = 0; i < mol.bondCount(); ++i)
    mol.setBondLabel(i, "bond" + std::to_string(i));

  std::string resName = "LIG";
  Index resNumber = 1;
  char chain = 'A';
  Avogadro::Core::Residue& residue = mol.addResidue(resName, resNumber, chain);
  residue.addResidueAtom("C1", mol.atom(0));

  mol.addConstraint(1.4, 0, 1);

  Array<Vector3> secondSet;
  for (Index i = 0; i < mol.atomCount(); ++i)
    secondSet.push_back(Vector3(static_cast<double>(i) * 2.0, 0.0, 0.0));
  mol.setCoordinate3d(mol.atomPositions3d(), 0);
  mol.setCoordinate3d(secondSet, 1);

  MatrixX charges(static_cast<Eigen::Index>(mol.atomCount()), 1);
  for (Eigen::Index i = 0; i < charges.rows(); ++i)
    charges(i, 0) = 0.1 * static_cast<double>(i);
  mol.setPartialCharges("gasteiger", charges);

  Mesh* mesh = mol.addMesh();
  Array<Vector3f> vertices;
  vertices.push_back(Vector3f(1.0f, 2.0f, 3.0f));
  mesh->setVertices(vertices);

  return mol;
}

} // namespace

TEST_F(MoleculeTest, RemoveAtomFirstFromDecoratedMoleculeStaysConsistent)
{
  Molecule molecule = makeDecoratedMolecule();
  expectConsistent(molecule, "before removeAtom(first)");

  // removeAtom() swaps the last atom (4: H, frozen) into the hole, so slot 0
  // must end up with atom 4's own data, not atom 0's leftovers.
  ASSERT_TRUE(molecule.removeAtom(static_cast<Index>(0)));
  expectConsistent(molecule, "after removeAtom(first)");

  ASSERT_EQ(molecule.atomCount(), static_cast<Index>(4));
  EXPECT_EQ(1, molecule.atom(0).atomicNumber());
  EXPECT_EQ(molecule.atomLabel(0), "atom4");
  EXPECT_EQ(molecule.atomPosition3d(0), Vector3(4.0, 0.4, 0.0));
  EXPECT_EQ(molecule.color(0), Avogadro::Vector3ub(40, 0, 0));
  EXPECT_EQ(molecule.formalCharge(0), 0);
  EXPECT_TRUE(molecule.frozenAtom(0));
  EXPECT_FALSE(molecule.atomSelected(0));

  // Atoms untouched by the swap-and-pop keep their own data.
  EXPECT_EQ(molecule.atomLabel(1), "atom1");
  EXPECT_TRUE(molecule.atomSelected(1));
}

TEST_F(MoleculeTest, RemoveAtomMiddleFromDecoratedMoleculeStaysConsistent)
{
  Molecule molecule = makeDecoratedMolecule();
  expectConsistent(molecule, "before removeAtom(middle)");

  // Removing atom 2 (O) swaps atom 4 (H, frozen) into slot 2.
  ASSERT_TRUE(molecule.removeAtom(static_cast<Index>(2)));
  expectConsistent(molecule, "after removeAtom(middle)");

  ASSERT_EQ(molecule.atomCount(), static_cast<Index>(4));
  EXPECT_EQ(1, molecule.atom(2).atomicNumber());
  EXPECT_EQ(molecule.atomLabel(2), "atom4");
  EXPECT_EQ(molecule.atomPosition3d(2), Vector3(4.0, 0.4, 0.0));
  EXPECT_TRUE(molecule.frozenAtom(2));
  EXPECT_FALSE(molecule.atomSelected(2));

  EXPECT_EQ(molecule.atomLabel(0), "atom0");
  EXPECT_EQ(molecule.atomLabel(1), "atom1");
  EXPECT_TRUE(molecule.atomSelected(1));
}

TEST_F(MoleculeTest, RemoveAtomLastFromDecoratedMoleculeStaysConsistent)
{
  Molecule molecule = makeDecoratedMolecule();
  expectConsistent(molecule, "before removeAtom(last)");

  // Atom 4 is already last, so removeAtom() is a plain pop: nothing is
  // swapped in, and every surviving atom keeps its own index and data.
  ASSERT_TRUE(molecule.removeAtom(static_cast<Index>(4)));
  expectConsistent(molecule, "after removeAtom(last)");

  ASSERT_EQ(molecule.atomCount(), static_cast<Index>(4));
  for (Index i = 0; i < molecule.atomCount(); ++i) {
    EXPECT_EQ(molecule.atomLabel(i), "atom" + std::to_string(i))
      << "atom " << i;
  }
  EXPECT_TRUE(molecule.atomSelected(1));
  EXPECT_TRUE(molecule.atomSelected(3));
}

TEST_F(MoleculeTest, RemoveOnlyAtomStaysConsistent)
{
  Molecule molecule;
  molecule.addAtom(8);
  molecule.setAtomLabel(0, "lone");
  molecule.setAtomSelected(0, true);
  molecule.setFrozenAtom(0, true);
  ASSERT_TRUE(molecule.elements().test(8));

  ASSERT_TRUE(molecule.removeAtom(static_cast<Index>(0)));
  expectConsistent(molecule, "after removing the only atom");

  EXPECT_EQ(molecule.atomCount(), static_cast<Index>(0));
  // With no other atom to loop over, removeAtom()'s element-mask update
  // takes this path trivially -- see RemoveAtomElementMaskKeepsSurvivingElement
  // and RemoveAtomElementMaskDropsExtinctElement for the cases that
  // distinguish "another atom of the same element" from "any other atom".
  EXPECT_FALSE(molecule.elements().test(8));
}

TEST_F(MoleculeTest, SwapAtomOnDecoratedMoleculeCarriesEveryArray)
{
  Molecule molecule = makeDecoratedMolecule();
  expectConsistent(molecule, "before swapAtom");

  molecule.swapAtom(0, 4);
  expectConsistent(molecule, "after swapAtom");

  // Atom 0's data (C, unselected, unfrozen) is now at index 4.
  EXPECT_EQ(6, molecule.atom(4).atomicNumber());
  EXPECT_EQ(molecule.atomLabel(4), "atom0");
  EXPECT_EQ(molecule.atomPosition3d(4), Vector3(0.0, 0.0, 0.0));
  EXPECT_EQ(molecule.atomPosition2d(4), Vector2(0.0, 0.0));
  EXPECT_EQ(molecule.color(4), Avogadro::Vector3ub(0, 0, 0));
  EXPECT_FALSE(molecule.atomSelected(4));
  EXPECT_FALSE(molecule.frozenAtom(4));

  // Atom 4's data (H, frozen) is now at index 0.
  EXPECT_EQ(1, molecule.atom(0).atomicNumber());
  EXPECT_EQ(molecule.atomLabel(0), "atom4");
  EXPECT_EQ(molecule.atomPosition3d(0), Vector3(4.0, 0.4, 0.0));
  EXPECT_TRUE(molecule.frozenAtom(0));
  EXPECT_FALSE(molecule.atomSelected(0));

  // Atom count and bond count are unchanged by a relabeling.
  EXPECT_EQ(molecule.atomCount(), static_cast<Index>(5));
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(4));
}

TEST_F(MoleculeTest, SwapAtomSameIndexIsANoOp)
{
  Molecule before = makeDecoratedMolecule();
  Molecule after = before;

  after.swapAtom(2, 2);
  expectConsistent(after, "after swapAtom(i, i)");

  ASSERT_EQ(before.atomCount(), after.atomCount());
  for (Index i = 0; i < before.atomCount(); ++i) {
    EXPECT_EQ(before.atomLabel(i), after.atomLabel(i)) << "atom " << i;
    EXPECT_EQ(before.atomPosition3d(i), after.atomPosition3d(i))
      << "atom " << i;
    EXPECT_EQ(before.frozenAtom(i), after.frozenAtom(i)) << "atom " << i;
    EXPECT_EQ(before.atomSelected(i), after.atomSelected(i)) << "atom " << i;
  }
}

TEST_F(MoleculeTest, RemoveBondFromDecoratedMoleculeStaysConsistent)
{
  Molecule molecule = makeDecoratedMolecule();
  expectConsistent(molecule, "before removeBond");
  ASSERT_EQ(molecule.bondCount(), static_cast<Index>(4));

  ASSERT_TRUE(molecule.removeBond(static_cast<Index>(0)));
  expectConsistent(molecule, "after removeBond");
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(3));

  // A structural edit invalidates calculated results.
  EXPECT_TRUE(molecule.partialCharges("gasteiger").isZero());

  // Atom-level decoration is untouched by removing a bond.
  EXPECT_EQ(molecule.atomLabel(0), "atom0");
  EXPECT_EQ(molecule.atomCount(), static_cast<Index>(5));
}

TEST_F(MoleculeTest, ClearBondsOnDecoratedMoleculeStaysConsistent)
{
  Molecule molecule = makeDecoratedMolecule();

  molecule.clearBonds();
  expectConsistent(molecule, "after clearBonds");

  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(0));
  EXPECT_EQ(molecule.atomCount(), static_cast<Index>(5));
  // clearBonds() is "re-perceive connectivity", not a structural edit to the
  // atoms -- see the comment on it in molecule.cpp -- so atom decoration
  // survives it.
  EXPECT_EQ(molecule.atomLabel(0), "atom0");
  EXPECT_TRUE(molecule.atomSelected(1));
}

TEST_F(MoleculeTest, ClearAtomsOnDecoratedMoleculeStaysConsistent)
{
  Molecule molecule = makeDecoratedMolecule();

  molecule.clearAtoms();
  expectConsistent(molecule, "after clearAtoms");

  EXPECT_EQ(molecule.atomCount(), static_cast<Index>(0));
  EXPECT_EQ(molecule.bondCount(), static_cast<Index>(0));
  EXPECT_EQ(molecule.residueCount(), static_cast<Index>(0));
  EXPECT_TRUE(molecule.constraints().empty());
  EXPECT_TRUE(molecule.scanCoordinates().empty());
}

TEST_F(MoleculeTest, AddAtomAfterRemovalGetsDefaultsNotStaleData)
{
  Molecule molecule = makeDecoratedMolecule();
  ASSERT_TRUE(molecule.removeAtom(static_cast<Index>(2)));
  ASSERT_TRUE(molecule.removeAtom(static_cast<Index>(0)));

  Atom fresh = molecule.addAtom(6);
  expectConsistent(molecule, "after addAtom following removals");

  // The new atom's optional-array entries read as defaults, not whatever a
  // removed atom happened to leave in that slot. Position and force are
  // covered separately, by AtomPositionAndForceDefaultToZero: their default
  // is Vector::Zero(), not whatever an uninitialized Eigen vector holds.
  EXPECT_EQ(molecule.atomLabel(fresh.index()), "");
  EXPECT_EQ(molecule.formalCharge(fresh.index()), 0);
  EXPECT_EQ(molecule.isotope(fresh.index()), static_cast<unsigned short>(0));
  EXPECT_FALSE(molecule.atomSelected(fresh.index()));
  EXPECT_FALSE(molecule.frozenAtom(fresh.index()));
  EXPECT_EQ(molecule.color(fresh.index()),
            Avogadro::Vector3ub(Avogadro::Core::Elements::color(6)));
}

TEST_F(MoleculeTest, RemoveAtomElementMaskKeepsSurvivingElement)
{
  // The counterpart to RemoveAtomElementMaskDropsExtinctElement: with a
  // second oxygen still present, the mask is right either way, so this one
  // was never disabled.
  Molecule molecule;
  Atom o1 = molecule.addAtom(8);
  molecule.addAtom(8);
  expectConsistent(molecule, "before removing one of two oxygens");

  ASSERT_TRUE(molecule.removeAtom(o1));
  expectConsistent(molecule, "after removing one of two oxygens");
  EXPECT_TRUE(molecule.elements().test(8));
}

TEST_F(MoleculeTest, RandomMixedMutationsStayConsistent)
{
  // ~500 mixed structural and per-atom-state mutations, checked after every
  // one. This is the pattern the 2.1 bug hunt is aimed at: a parallel array
  // drifting out of step with atomCount()/bondCount() after some mutation,
  // then getting indexed later. Op 8 (setBondLabel) also exercises the
  // ragged case: labeling a bond and then adding atoms/bonds afterwards
  // (ops 0/1, already in the mix) leaves m_bondLabels short of bondCount(),
  // the state RemoveBondLabelFollowsSwappedInBond covers with known
  // content. Fixed seed for reproducibility.
  Molecule molecule;
  std::mt19937 rng(20260922u);
  std::uniform_int_distribution<int> opPicker(0, 8);
  std::uniform_int_distribution<int> elementPicker(1, 10);
  std::uniform_int_distribution<int> boolPicker(0, 1);

  for (int step = 0; step < 500; ++step) {
    const Index n = molecule.atomCount();
    const int op = (n == 0) ? 0 : opPicker(rng);
    std::uniform_int_distribution<Index> pickAtom(0, n == 0 ? 0 : n - 1);

    switch (op) {
      case 0:
        molecule.addAtom(static_cast<unsigned char>(elementPicker(rng)));
        break;
      case 1: {
        if (n >= 2) {
          const Index a = pickAtom(rng);
          const Index b = pickAtom(rng);
          if (a != b)
            molecule.addBond(a, b, 1);
        }
        break;
      }
      case 2:
        molecule.removeAtom(pickAtom(rng));
        break;
      case 3: {
        const Index bc = molecule.bondCount();
        if (bc > 0) {
          std::uniform_int_distribution<Index> pickBond(0, bc - 1);
          molecule.removeBond(pickBond(rng));
        }
        break;
      }
      case 4:
        molecule.swapAtom(pickAtom(rng), pickAtom(rng));
        break;
      case 5:
        molecule.setAtomSelected(pickAtom(rng), boolPicker(rng) != 0);
        break;
      case 6:
        molecule.setFrozenAtom(pickAtom(rng), boolPicker(rng) != 0);
        break;
      case 7:
        molecule.setAtomLabel(pickAtom(rng), "step" + std::to_string(step));
        break;
      case 8: {
        const Index bc = molecule.bondCount();
        if (bc > 0) {
          std::uniform_int_distribution<Index> pickBond(0, bc - 1);
          molecule.setBondLabel(pickBond(rng), "step" + std::to_string(step));
        }
        break;
      }
      default:
        break;
    }

    expectConsistent(molecule, "random step " + std::to_string(step) + " (op " +
                                 std::to_string(op) + ")");
  }
}

// ---------------------------------------------------------------------------
// Shadow-model test. RandomMixedMutationsStayConsistent above only proves the
// arrays keep their sizes; this one proves every value is still on the atom
// or bond it was given to. See shadowmolecule.h for the model. The molecule
// has no unique ids of its own (QtGui::Molecule does, and
// RWMoleculeTest.shadowModelSurvivesUndoRedo checks those), so identity is
// tracked entirely in the shadow, which applies the documented swap-and-pop
// rules to its own records.
// ---------------------------------------------------------------------------

namespace {

using ShadowModel::Model;

class ShadowRunner
{
public:
  explicit ShadowRunner(unsigned seed) : m_seed(seed), m_rng(seed)
  {
    m_mol = std::make_unique<Molecule>();
  }

  // Run one random operation, then check everything. Returns false (after
  // reporting) on the first disagreement.
  bool step(int stepNumber);

private:
  enum Op
  {
    AddAtom,
    AddAtomAt,
    RemoveAtom,
    SwapAtom,
    AddBond,
    RemoveBond,
    SwapBond,
    SetBondOrder,
    SetBondLabel,
    SetBondProperties,
    SetBondPair,
    ClearBonds,
    SetAllBondOrders,
    SetAllBondLabels,
    SetAtomicNumber,
    SetPosition3d,
    SetPosition2d,
    SetLabel,
    SetFormalCharge,
    SetHybridization,
    SetIsotope,
    SetOccupancy,
    SetDisorder,
    SetColor,
    SetSelected,
    SetFrozenAtom,
    SetFrozenAxis,
    SetLayer,
    SetForce,
    SetPartialCharges,
    SetAtomProperties,
    SetAllPositions3d,
    SetAllLabels,
    AddCoordinateSet,
    ReplaceCoordinateSet,
    ActivateCoordinateSet,
    SetVelocities,
    SetVibrations,
    AddConstraint,
    RemoveConstraint,
    SetScanCoordinates,
    AddResidue,
    ClearAtoms,
    SnapshotRemoveAtom,
    SnapshotRemoveBond,
    CopyConstruct,
    CopyAssign,
    MoveConstruct,
    MoveAssign,
    SetResidueLabel,
    SetResidueProperty,
    RemoveResidue,
    OpCount
  };

  static const char* name(int op)
  {
    static const char* names[] = {
      "addAtom",
      "addAtom(position)",
      "removeAtom",
      "swapAtom",
      "addBond",
      "removeBond",
      "swapBond",
      "setBondOrder",
      "setBondLabel",
      "bondProperties",
      "setBondPair",
      "clearBonds",
      "setBondOrders",
      "setBondLabels",
      "setAtomicNumber",
      "setAtomPosition3d",
      "setAtomPosition2d",
      "setAtomLabel",
      "setFormalCharge",
      "setHybridization",
      "setIsotope",
      "setOccupancy",
      "setDisorder",
      "setColor",
      "setAtomSelected",
      "setFrozenAtom",
      "setFrozenAtomAxis",
      "setLayer",
      "setForceVector",
      "setPartialCharges",
      "atomProperties",
      "setAtomPositions3d",
      "setAtomLabels",
      "setCoordinate3d(new set)",
      "setCoordinate3d(replace set)",
      "setCoordinate3d(activate)",
      "setVelocities",
      "setVibrationData",
      "addConstraint",
      "removeConstraint",
      "setScanCoordinates",
      "addResidue",
      "clearAtoms",
      "removeAtom and restoreAtomSnapshot",
      "removeBond and restoreBondSnapshot",
      "copy construct",
      "copy assign",
      "move construct",
      "move assign",
      "setResidueLabel",
      "setResidueProperty",
      "removeResidue",
    };
    return names[op];
  }

  // Relative likelihood of each operation. Setters outweigh structural edits
  // so that data is usually present when a swap or removal comes along, and
  // addAtom is the only operation that needs no atoms.
  static int weight(int op)
  {
    switch (op) {
      case AddAtom:
      case AddAtomAt:
        return 6;
      case RemoveAtom:
      case SwapAtom:
      case AddBond:
        return 5;
      case SnapshotRemoveAtom:
      case SnapshotRemoveBond:
        return 4;
      case RemoveBond:
      case SwapBond:
        return 3;
      case SetVelocities:
      case SetVibrations:
      case SetForce:
      case SetPartialCharges:
      case AddConstraint:
      case RemoveConstraint:
      case SetScanCoordinates:
      case AddResidue:
      case SetResidueLabel:
      case SetResidueProperty:
      case RemoveResidue:
        return 2;
      case AddCoordinateSet:
      case ReplaceCoordinateSet:
      case ActivateCoordinateSet:
      case SetAllPositions3d:
      case SetAllLabels:
      case ClearBonds:
      case SetAllBondOrders:
      case SetAllBondLabels:
      case ClearAtoms:
        return 1;
      case CopyConstruct:
      case CopyAssign:
      case MoveConstruct:
      case MoveAssign:
        return 1;
      default:
        return 3;
    }
  }

  Index pickIndex(Index count)
  {
    return std::uniform_int_distribution<Index>(0, count - 1)(m_rng);
  }

  int pickInt(int lo, int hi)
  {
    return std::uniform_int_distribution<int>(lo, hi)(m_rng);
  }

  bool chance(int percent) { return pickInt(0, 99) < percent; }

  // @p count distinct atom indices (between @p fewest and @p most of them),
  // the rest MaxIndex, as a constraint or scan coordinate names them.
  std::array<Index, 4> pickAtoms(Index n, int fewest, int most)
  {
    std::array<Index, 4> atoms = { Avogadro::MaxIndex, Avogadro::MaxIndex,
                                   Avogadro::MaxIndex, Avogadro::MaxIndex };
    const int count = std::min<int>(pickInt(fewest, most), static_cast<int>(n));
    for (int k = 0; k < count; ++k) {
      Index index = pickIndex(n);
      while (std::find(atoms.begin(), atoms.end(), index) != atoms.end())
        index = (index + 1) % n;
      atoms[static_cast<size_t>(k)] = index;
    }
    return atoms;
  }

  // Small integers keep the values exactly comparable and easy to read.
  Vector3 pickVector()
  {
    return Vector3(pickInt(-50, 50), pickInt(-50, 50), pickInt(-50, 50));
  }

  unsigned char pickElement()
  {
    if (chance(4))
      return Avogadro::CustomElementMin;
    return static_cast<unsigned char>(pickInt(1, 10));
  }

  Array<Vector3> pickCoordinates(Index n)
  {
    // Usually one per atom; sometimes fewer, the way a short frame is read.
    const Index length = chance(70) ? n : pickIndex(n + 1);
    Array<Vector3> coords;
    for (Index i = 0; i < length; ++i)
      coords.push_back(pickVector());
    return coords;
  }

  // A molecule with unrelated contents, to assign over.
  std::unique_ptr<Molecule> junkMolecule()
  {
    auto junk = std::make_unique<Molecule>();
    for (int i = 0; i < 4; ++i)
      junk->addAtom(static_cast<unsigned char>(pickInt(1, 10)));
    junk->addBond(0, 1, 2);
    junk->addBond(2, 3, 1);
    junk->setAtomLabel(2, "junk");
    junk->setAtomPosition3d(3, pickVector());
    junk->setFormalCharge(1, 1);
    junk->setColor(0, Avogadro::Vector3ub(1, 2, 3));
    junk->setFrozenAtomAxis(3, 1, true);
    junk->setAtomSelected(1, true);
    junk->setBondLabel(1, "junkbond");
    junk->setCoordinate3d(pickCoordinates(4), 0);
    junk->atomProperties().setDouble(ShadowModel::kAtomDoubleProperty, 1, 9.0);
    // Constraints, scan coordinates and residues that an assignment must
    // replace rather than add to.
    junk->addConstraint(1.5, 0, 1);
    junk->addConstraint(90.0, 1, 2, 3);
    junk->setScanCoordinates({ Avogadro::Core::Constraint(2, 3) });
    std::string residueName = "JNK";
    Index residueNumber = 7;
    char chain = 'Z';
    Avogadro::Core::Residue& residue =
      junk->addResidue(residueName, residueNumber, chain);
    residue.addResidueAtom("J0", junk->atom(2));
    residue.addResidueAtom("J1", junk->atom(3));
    return junk;
  }

  bool check(const Molecule& mol, const Model& model, const char* what)
  {
    const std::string error = ShadowModel::verify(mol, model);
    if (error.empty())
      return true;
    ADD_FAILURE() << "seed " << m_seed << ", step " << m_step << ", op "
                  << name(m_op) << " [" << what << "]: " << error;
    return false;
  }

  bool checkAll(const char* what)
  {
    if (!check(*m_mol, m_model, what))
      return false;
    for (size_t i = 0; i < m_witnesses.size(); ++i) {
      if (!check(*m_witnesses[i].first, m_witnesses[i].second,
                 "earlier copy, which must not have changed"))
        return false;
    }
    return true;
  }

  // The documented contract: a moved-from Molecule is a default-constructed
  // one. It must also still be usable.
  bool checkMovedFrom(Molecule& moved)
  {
    Model empty;
    if (!check(moved, empty, "moved-from molecule"))
      return false;
    if (moved.vibrationData(0) != nullptr || moved.coordinate3d() != 0 ||
        moved.hasData("shadow")) {
      ADD_FAILURE() << "seed " << m_seed << ", step " << m_step << ", op "
                    << name(m_op) << ": moved-from molecule is not empty";
      return false;
    }
    Model usable;
    usable.addAtom(8);
    moved.addAtom(8);
    return check(moved, usable, "moved-from molecule after addAtom");
  }

  void keepWitness(std::unique_ptr<Molecule> mol, const Model& model)
  {
    if (!chance(60))
      return;
    if (m_witnesses.size() >= 3)
      m_witnesses.erase(m_witnesses.begin());
    m_witnesses.emplace_back(std::move(mol), model);
  }

  unsigned m_seed;
  std::mt19937 m_rng;
  int m_step = 0;
  int m_op = 0;
  std::unique_ptr<Molecule> m_mol;
  Model m_model;
  // Earlier states of the molecule, kept after a copy so that the two copies
  // keep being edited independently: a shared array that was not detached on
  // write shows up as the witness changing.
  std::vector<std::pair<std::unique_ptr<Molecule>, Model>> m_witnesses;
};

bool ShadowRunner::step(int stepNumber)
{
  m_step = stepNumber;
  Molecule& mol = *m_mol;
  Model& model = m_model;
  Index n = mol.atomCount();
  const Index bonds = mol.bondCount();

  int total = 0;
  for (int op = 0; op < OpCount; ++op)
    total += weight(op);
  int roll = pickInt(0, total - 1);
  int op = 0;
  for (; op < OpCount; ++op) {
    if (roll < weight(op))
      break;
    roll -= weight(op);
  }

  // Keep the molecules small so that removals and swaps keep landing on
  // index 0, the last atom, and an emptied molecule.
  if ((op == AddAtom || op == AddAtomAt) && n >= 9)
    op = RemoveAtom;
  // Everything else needs an atom (or a bond, or a coordinate set) to act on.
  const bool needsAtom = op != AddAtom && op != AddAtomAt && op < CopyConstruct;
  if (needsAtom && n == 0)
    op = AddAtom;
  if ((op == AddBond || op == SwapAtom) && n < 2)
    op = AddAtom;
  if ((op == RemoveBond || op == SetBondOrder || op == SetBondLabel ||
       op == SetBondProperties || op == SetBondPair) &&
      bonds == 0)
    op = AddBond;
  if (op == SwapBond && bonds < 2)
    op = AddBond;
  if (op == SnapshotRemoveBond && bonds == 0)
    op = AddBond;
  if (op == AddBond && n < 2)
    op = AddAtom;
  // Keep the lists short so that removals keep hitting them.
  if (op == AddConstraint && model.constraints.size() >= 6)
    op = RemoveConstraint;
  if (op == RemoveConstraint && model.constraints.empty())
    op = AddConstraint;
  if (op == AddResidue && model.residues.size() >= 4)
    op = SwapAtom;
  // The residue edits need a residue (and no atoms: they may be the first
  // thing a molecule gets, since a residue can be empty).
  if ((op == SetResidueLabel || op == SetResidueProperty ||
       op == RemoveResidue) &&
      model.residues.empty())
    op = AddResidue;
  if ((op == AddConstraint || op == SetScanCoordinates) && n < 2)
    op = AddAtom;
  if (op == ActivateCoordinateSet && model.frameCount == 0)
    op = AddCoordinateSet;
  if (op == AddCoordinateSet && model.frameCount >= 4)
    op = ReplaceCoordinateSet;
  if (op == ReplaceCoordinateSet && model.frameCount == 0)
    op = AddCoordinateSet;
  m_op = op;
  n = mol.atomCount();

  switch (op) {
    case AddAtom: {
      const unsigned char z = pickElement();
      mol.addAtom(z);
      model.addAtom(z);
      break;
    }
    case AddAtomAt: {
      const unsigned char z = pickElement();
      const Vector3 p = pickVector();
      const bool covered = mol.atomPositions3d().size() == n;
      std::vector<bool> fullFrames(model.frameCount);
      for (size_t f = 0; f < model.frameCount; ++f)
        fullFrames[f] = mol.coordinate3dRef(f).size() == n;
      mol.addAtom(z, p);
      model.addAtom(z, &p, covered, fullFrames);
      break;
    }
    case RemoveAtom: {
      const Index i = chance(25) ? n - 1 : (chance(25) ? 0 : pickIndex(n));
      if (!mol.removeAtom(i)) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": removeAtom(" << i << ") refused, count " << n;
        return false;
      }
      model.removeAtom(i);
      const std::string error = model.syncBondOrder(mol);
      if (!error.empty()) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ", op removeAtom(" << i << "): " << error;
        return false;
      }
      break;
    }
    case SnapshotRemoveAtom: {
      // Removing an atom and restoring the snapshot puts everything back
      // except what the removal discards for good.
      const Index i = chance(25) ? n - 1 : (chance(25) ? 0 : pickIndex(n));
      const Model before = model;
      const Avogadro::Core::AtomSnapshot snapshot = mol.atomSnapshot(i);
      if (snapshot.isEmpty() || !mol.removeAtom(i)) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": atomSnapshot/removeAtom(" << i << ") refused";
        return false;
      }
      model.removeAtom(i);
      const std::string error = model.syncBondOrder(mol);
      if (!error.empty()) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ", op removeAtom(" << i << "): " << error;
        return false;
      }
      if (!check(mol, model, "after removing with a snapshot"))
        return false;
      if (!mol.restoreAtomSnapshot(i, snapshot)) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": restoreAtomSnapshot(" << i << ") refused";
        return false;
      }
      model = before;
      model.discardCalculated();
      // Restoring twice must be refused and change nothing.
      if (mol.restoreAtomSnapshot(i, snapshot)) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": a second restoreAtomSnapshot was accepted";
        return false;
      }
      break;
    }
    case SnapshotRemoveBond: {
      const Index i = chance(25) ? bonds - 1 : pickIndex(bonds);
      const Model before = model;
      const Avogadro::Core::BondSnapshot snapshot = mol.bondSnapshot(i);
      if (snapshot.isEmpty() || !mol.removeBond(i)) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": bondSnapshot/removeBond(" << i << ") refused";
        return false;
      }
      model.removeBond(i);
      if (!check(mol, model, "after removing a bond with a snapshot"))
        return false;
      if (!mol.restoreBondSnapshot(i, snapshot)) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": restoreBondSnapshot(" << i << ") refused";
        return false;
      }
      model = before;
      model.discardCalculated();
      if (mol.restoreBondSnapshot(i, snapshot)) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": a second restoreBondSnapshot was accepted";
        return false;
      }
      break;
    }
    case SwapAtom: {
      const Index a = pickIndex(n);
      const Index b = chance(10) ? a : pickIndex(n);
      mol.swapAtom(a, b);
      model.swapAtom(a, b);
      break;
    }
    case AddBond: {
      const Index a = pickIndex(n);
      Index b = pickIndex(n);
      if (a == b)
        b = (a + 1) % n;
      const unsigned char order = static_cast<unsigned char>(pickInt(1, 3));
      mol.addBond(a, b, order);
      model.addBond(a, b, order);
      break;
    }
    case RemoveBond: {
      const Index i = chance(25) ? bonds - 1 : pickIndex(bonds);
      mol.removeBond(i);
      model.removeBond(i);
      break;
    }
    case SwapBond: {
      const Index a = pickIndex(bonds);
      const Index b = pickIndex(bonds);
      mol.swapBond(a, b);
      model.swapBond(a, b);
      break;
    }
    case SetBondOrder: {
      const Index i = pickIndex(bonds);
      const auto order = static_cast<unsigned char>(pickInt(1, 3));
      mol.setBondOrder(i, order);
      model.bonds[i].order = order;
      break;
    }
    case SetBondLabel: {
      const Index i = pickIndex(bonds);
      const std::string label = "b" + std::to_string(m_step);
      mol.setBondLabel(i, label);
      model.bonds[i].label = label;
      break;
    }
    case SetBondPair: {
      // Mostly valid targets, but also self-bonds, out-of-range atoms and
      // pairs another bond already joins: those must be refused and change
      // nothing. A valid edit moves only the bond's endpoints; its identity,
      // order, label and properties stay.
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
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": setBondPair(" << i << ", " << a << ", " << b
                      << ") returned " << accepted << ", expected " << expected;
        return false;
      }
      if (expected) {
        model.bonds[i].atomA = model.atoms[a].id;
        model.bonds[i].atomB = model.atoms[b].id;
      }
      break;
    }
    case SetBondProperties: {
      const Index i = pickIndex(bonds);
      const double d = pickInt(-1000, 1000) / 8.0;
      const int v = pickInt(-1000, 1000);
      mol.bondProperties().setDouble(ShadowModel::kBondDoubleProperty, i, d);
      model.bonds[i].doubleProperty = d;
      if (chance(50)) {
        mol.bondProperties().setInt(ShadowModel::kBondIntProperty, i, v);
        model.bonds[i].intProperty = v;
      }
      break;
    }
    // setBondPair() is not here: Graph::editEdgeInPlace() corrupts the edge
    // lists (the loops that drop the old endpoints' entries pop the wrong
    // ones), after which removeAtom() never finishes.
    case AddConstraint: {
      const std::array<Index, 4> atoms = pickAtoms(n, 2, 4);
      const double value = pickInt(1, 180);
      mol.addConstraint(value, atoms[0], atoms[1], atoms[2], atoms[3]);
      model.addConstraint(value, atoms);
      break;
    }
    case RemoveConstraint: {
      // Usually one that exists, named in either direction; sometimes a pair
      // that probably does not.
      std::array<Index, 4> atoms = pickAtoms(n, 2, 2);
      if (chance(85)) {
        const auto& r = model.constraints[pickIndex(
          static_cast<Index>(model.constraints.size()))];
        atoms = model.indicesOf(r);
        if (chance(50)) {
          size_t used = 0;
          while (used < 4 && atoms[used] != Avogadro::MaxIndex)
            ++used;
          std::reverse(atoms.begin(), atoms.begin() + used);
        }
      }
      mol.removeConstraint(atoms[0], atoms[1], atoms[2], atoms[3]);
      model.removeConstraint(atoms);
      break;
    }
    case SetScanCoordinates: {
      if (chance(30)) {
        const std::array<Index, 4> atoms = pickAtoms(n, 2, 4);
        mol.addScanCoordinate(
          Avogadro::Core::Constraint(atoms[0], atoms[1], atoms[2], atoms[3]));
        model.addScanCoordinate(atoms);
        break;
      }
      std::vector<std::array<Index, 4>> coordinates;
      std::vector<Avogadro::Core::Constraint> constraints;
      const int count = pickInt(0, 3);
      for (int i = 0; i < count; ++i) {
        const std::array<Index, 4> atoms = pickAtoms(n, 2, 4);
        coordinates.push_back(atoms);
        constraints.emplace_back(atoms[0], atoms[1], atoms[2], atoms[3]);
      }
      mol.setScanCoordinates(constraints);
      model.setScanCoordinates(coordinates);
      break;
    }
    case AddResidue: {
      std::string name = "R" + std::to_string(m_step);
      Index number = static_cast<Index>(pickInt(1, 99));
      char chain = static_cast<char>('A' + pickInt(0, 2));
      Avogadro::Core::Residue& residue = mol.addResidue(name, number, chain);
      ShadowModel::ResidueRecord record;
      record.name = name;
      record.number = number;
      record.chain = chain;
      record.heterogen = chance(50);
      record.secondary = chance(50) ? Avogadro::Core::Residue::alphaHelix
                                    : Avogadro::Core::Residue::coil;
      residue.setHeterogen(record.heterogen);
      residue.setSecondaryStructure(record.secondary);
      // A few distinct atoms, each under its own name; an atom may be in
      // several residues.
      const std::array<Index, 4> chosen = pickAtoms(n, 1, 4);
      for (size_t i = 0; i < chosen.size() && chosen[i] != Avogadro::MaxIndex;
           ++i) {
        const std::string atomName = "A" + std::to_string(i);
        residue.addResidueAtom(atomName, mol.atom(chosen[i]));
        record.members[atomName] = model.atoms[chosen[i]].id;
      }
      // Labels and a custom property on about half of the residues, so that
      // the arrays are ragged (a label on a later residue only, say).
      if (chance(50)) {
        record.label = "label" + std::to_string(m_step);
        mol.setResidueLabel(mol.residueCount() - 1, record.label);
      }
      if (chance(50)) {
        record.doubleProperty = static_cast<double>(pickInt(1, 99));
        mol.residueProperties().setDouble(ShadowModel::kResidueDoubleProperty,
                                          mol.residueCount() - 1,
                                          *record.doubleProperty);
      }
      model.addResidue(record);
      break;
    }
    case SetResidueLabel: {
      const Index r = pickIndex(mol.residueCount());
      const std::string label = chance(20) ? "" : "L" + std::to_string(m_step);
      mol.setResidueLabel(r, label);
      model.residues[r].label = label;
      break;
    }
    case SetResidueProperty: {
      const Index r = pickIndex(mol.residueCount());
      const double value = static_cast<double>(pickInt(1, 99));
      mol.residueProperties().setDouble(ShadowModel::kResidueDoubleProperty, r,
                                        value);
      model.residues[r].doubleProperty = value;
      break;
    }
    case RemoveResidue: {
      const Index r =
        chance(25) ? mol.residueCount() - 1 : pickIndex(mol.residueCount());
      if (!mol.removeResidue(r)) {
        ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                      << ": removeResidue(" << r << ") refused, count "
                      << mol.residueCount();
        return false;
      }
      model.removeResidue(r);
      break;
    }
    case ClearAtoms: {
      mol.clearAtoms();
      model.clearAtoms();
      break;
    }
    case ClearBonds: {
      mol.clearBonds();
      model.clearBonds();
      break;
    }
    case SetAllBondOrders: {
      Array<unsigned char> all;
      for (Index i = 0; i < bonds; ++i)
        all.push_back(static_cast<unsigned char>(pickInt(1, 3)));
      // Orders must cover every bond; a short array is refused.
      if (chance(20) && bonds > 0) {
        Array<unsigned char> shortArray;
        for (Index i = 0; i + 1 < bonds; ++i)
          shortArray.push_back(2);
        if (mol.setBondOrders(shortArray)) {
          ADD_FAILURE() << "seed " << m_seed << ", step " << m_step
                        << ": setBondOrders accepted a short array";
          return false;
        }
      }
      mol.setBondOrders(all);
      for (Index i = 0; i < bonds; ++i)
        model.bonds[i].order = all[i];
      break;
    }
    case SetAllBondLabels: {
      Array<std::string> all;
      // An empty array clears every label.
      if (chance(25)) {
        mol.setBondLabels(all);
        for (auto& bond : model.bonds)
          bond.label.clear();
        break;
      }
      for (Index i = 0; i < bonds; ++i)
        all.push_back("bl" + std::to_string(i) + "." + std::to_string(m_step));
      mol.setBondLabels(all);
      for (Index i = 0; i < bonds; ++i)
        model.bonds[i].label = all[i];
      break;
    }
    case SetAtomicNumber: {
      const Index i = pickIndex(n);
      const unsigned char z = pickElement();
      mol.setAtomicNumber(i, z);
      model.atoms[i].atomicNumber = z;
      // Resets an explicit color to the new element's.
      model.atoms[i].color.reset();
      break;
    }
    case SetPosition3d: {
      const Index i = pickIndex(n);
      const Vector3 p = pickVector();
      mol.setAtomPosition3d(i, p);
      model.atoms[i].position3d = p;
      break;
    }
    case SetPosition2d: {
      const Index i = pickIndex(n);
      const Vector2 p(pickInt(-50, 50), pickInt(-50, 50));
      mol.setAtomPosition2d(i, p);
      model.atoms[i].position2d = p;
      break;
    }
    case SetLabel: {
      const Index i = pickIndex(n);
      const std::string label = "a" + std::to_string(m_step);
      mol.setAtomLabel(i, label);
      model.atoms[i].label = label;
      break;
    }
    case SetFormalCharge: {
      const Index i = pickIndex(n);
      const auto charge = static_cast<signed char>(pickInt(-3, 3));
      mol.setFormalCharge(i, charge);
      model.atoms[i].formalCharge = charge;
      break;
    }
    case SetHybridization: {
      const Index i = pickIndex(n);
      const auto hyb =
        static_cast<Avogadro::Core::AtomHybridization>(pickInt(-6, 6));
      mol.setHybridization(i, hyb);
      model.atoms[i].hybridization = hyb;
      break;
    }
    case SetIsotope: {
      const Index i = pickIndex(n);
      const auto isotope = static_cast<unsigned short>(pickInt(1, 300));
      mol.setIsotope(i, isotope);
      model.atoms[i].isotope = isotope;
      break;
    }
    case SetOccupancy: {
      const Index i = pickIndex(n);
      const double occupancy = 0.25 * pickInt(0, 4);
      mol.setOccupancy(i, occupancy);
      model.atoms[i].occupancy = occupancy;
      break;
    }
    case SetDisorder: {
      const Index i = pickIndex(n);
      const std::string assembly = pickInt(0, 1) == 0 ? "" : "A";
      const std::string group = std::to_string(pickInt(0, 2) - 1);
      mol.setDisorder(i, assembly, group == "0" ? "" : group);
      model.atoms[i].disorderAssembly = assembly;
      model.atoms[i].disorderGroup = group == "0" ? "" : group;
      break;
    }
    case SetColor: {
      const Index i = pickIndex(n);
      const Avogadro::Vector3ub c(pickInt(0, 255), pickInt(0, 255),
                                  pickInt(0, 255));
      mol.setColor(i, c);
      model.atoms[i].color = c;
      break;
    }
    case SetSelected: {
      const Index i = pickIndex(n);
      const bool selected = chance(50);
      mol.setAtomSelected(i, selected);
      model.atoms[i].selected = selected;
      break;
    }
    case SetFrozenAtom: {
      const Index i = pickIndex(n);
      const bool frozen = chance(50);
      mol.setFrozenAtom(i, frozen);
      for (bool& flag : model.atoms[i].frozen)
        flag = frozen;
      break;
    }
    case SetFrozenAxis: {
      const Index i = pickIndex(n);
      const int axis = pickInt(0, 2);
      const bool frozen = chance(60);
      mol.setFrozenAtomAxis(i, axis, frozen);
      model.atoms[i].frozen[axis] = frozen;
      break;
    }
    case SetLayer: {
      const Index i = pickIndex(n);
      const size_t layer = static_cast<size_t>(pickInt(0, 2));
      mol.setLayer(i, layer);
      model.atoms[i].layer = layer;
      break;
    }
    case SetForce: {
      const Index i = pickIndex(n);
      const Vector3 f = pickVector();
      mol.setForceVector(i, f);
      model.atoms[i].force = f;
      break;
    }
    case SetPartialCharges: {
      const std::string type = chance(50) ? "mmff94" : "gasteiger";
      std::vector<double> values;
      MatrixX charges(n, 1);
      for (Index i = 0; i < n; ++i) {
        values.push_back(pickInt(-100, 100) / 16.0);
        charges(static_cast<Eigen::Index>(i), 0) = values.back();
      }
      mol.setPartialCharges(type, charges);
      model.setPartialCharges(type, values);
      break;
    }
    case SetAtomProperties: {
      const Index i = pickIndex(n);
      const double d = pickInt(-1000, 1000) / 8.0;
      mol.atomProperties().setDouble(ShadowModel::kAtomDoubleProperty, i, d);
      model.atoms[i].doubleProperty = d;
      if (chance(50)) {
        const std::string s = "p" + std::to_string(m_step);
        mol.atomProperties().setString(ShadowModel::kAtomStringProperty, i, s);
        model.atoms[i].stringProperty = s;
      }
      if (chance(50)) {
        const double m = pickInt(-1000, 1000) / 8.0;
        MatrixX matrix(1, 1);
        matrix(0, 0) = m;
        mol.atomProperties().setMatrix(ShadowModel::kAtomMatrixProperty, i,
                                       matrix);
        model.atoms[i].matrixProperty = m;
      }
      break;
    }
    case SetAllPositions3d: {
      Array<Vector3> all;
      for (Index i = 0; i < n; ++i)
        all.push_back(pickVector());
      mol.setAtomPositions3d(all);
      for (Index i = 0; i < n; ++i)
        model.atoms[i].position3d = all[i];
      break;
    }
    case SetAllLabels: {
      Array<std::string> all;
      for (Index i = 0; i < n; ++i)
        all.push_back("all" + std::to_string(i) + "." + std::to_string(m_step));
      mol.setAtomLabels(all);
      for (Index i = 0; i < n; ++i)
        model.atoms[i].label = all[i];
      break;
    }
    case AddCoordinateSet:
    case ReplaceCoordinateSet: {
      const size_t index = op == AddCoordinateSet
                             ? model.frameCount
                             : static_cast<size_t>(pickInt(
                                 0, static_cast<int>(model.frameCount) - 1));
      const Array<Vector3> coords = pickCoordinates(n);
      mol.setCoordinate3d(coords, index);
      model.setCoordinateSet(
        index, std::vector<Vector3>(coords.begin(), coords.end()));
      break;
    }
    case ActivateCoordinateSet: {
      const int index = pickInt(0, static_cast<int>(model.frameCount) - 1);
      mol.setCoordinate3d(index);
      model.activateCoordinateSet(static_cast<size_t>(index));
      break;
    }
    case SetVelocities: {
      const size_t index = model.velocitySetCount < 3
                             ? model.velocitySetCount
                             : static_cast<size_t>(pickInt(0, 2));
      const Array<Vector3> values = pickCoordinates(n);
      mol.setVelocities(values, static_cast<int>(index));
      model.setVelocitySet(index,
                           std::vector<Vector3>(values.begin(), values.end()));
      break;
    }
    case SetVibrations: {
      Molecule::VibrationData data;
      std::vector<std::vector<Vector3>> modes;
      const int count = pickInt(1, 2);
      for (int m = 0; m < count; ++m) {
        data.frequencies.push_back(100.0 * (m + 1));
        const Array<Vector3> mode = pickCoordinates(n);
        data.lx.push_back(mode);
        modes.emplace_back(mode.begin(), mode.end());
      }
      mol.setVibrationData(data, 0);
      model.setVibrations(modes);
      break;
    }
    case CopyConstruct: {
      auto copy = std::make_unique<Molecule>(mol);
      if (!check(*copy, model, "copy-constructed") ||
          !check(mol, model, "source of a copy"))
        return false;
      // Either keep the source around to be compared later, or destroy it
      // and carry on with the copy alone.
      std::unique_ptr<Molecule> source = std::move(m_mol);
      m_mol = std::move(copy);
      keepWitness(std::move(source), model);
      break;
    }
    case CopyAssign: {
      auto target = junkMolecule();
      *target = mol;
      if (!check(*target, model, "copy-assigned") ||
          !check(mol, model, "source of a copy assignment"))
        return false;
      std::unique_ptr<Molecule> source = std::move(m_mol);
      m_mol = std::move(target);
      keepWitness(std::move(source), model);
      break;
    }
    case MoveConstruct: {
      auto target = std::make_unique<Molecule>(std::move(mol));
      if (!check(*target, model, "move-constructed"))
        return false;
      if (!checkMovedFrom(mol))
        return false;
      m_mol = std::move(target);
      break;
    }
    case MoveAssign: {
      auto target = junkMolecule();
      *target = std::move(mol);
      if (!check(*target, model, "move-assigned"))
        return false;
      if (!checkMovedFrom(mol))
        return false;
      m_mol = std::move(target);
      break;
    }
    default:
      break;
  }

  return checkAll("after the operation");
}

} // namespace

// Six fixed seeds of 3000 steps each (AVOGADRO_SHADOW_SEEDS=N for more), on
// molecules of at most nine atoms.
TEST_F(MoleculeTest, ShadowModelAgreesAfterEveryStep)
{
  const unsigned seeds = ShadowModel::seedCount(6);
  for (unsigned seed = 1; seed <= seeds; ++seed) {
    SCOPED_TRACE("loop seed " + std::to_string(seed));
    ShadowRunner runner(seed * 7919u);
    for (int step = 0; step < 3000; ++step) {
      if (!runner.step(step))
        return; // the failure already names the seed and step
    }
  }
}

// Invariant: the "is there another atom of this element" scan in
// removeAtom() must compare each remaining atom's element against the one
// being removed, not the removed element against itself -- so the mask
// drops an element once its last atom is gone, even with other atoms (of
// other elements) still present.
TEST_F(MoleculeTest, RemoveAtomElementMaskDropsExtinctElement)
{
  Molecule molecule;
  molecule.addAtom(6);               // C, stays
  Atom oxygen = molecule.addAtom(8); // the molecule's only O
  ASSERT_TRUE(molecule.elements().test(8));

  ASSERT_TRUE(molecule.removeAtom(oxygen));

  EXPECT_FALSE(molecule.elements().test(8));
}

// Invariant: a custom element's atomic number (CustomElementMin..Max, well
// above element_count) is folded onto bit element_count - 1 -- the same
// clamp addAtom()/setAtomicNumber() apply, see the comment in addAtom() --
// so removeAtom()'s element-mask scan has to compare and reset that folded
// bit, not the raw atomic number. Comparing/resetting the raw number would
// call std::bitset::reset() with an out-of-range bit and throw.
TEST_F(MoleculeTest, RemoveAtomElementMaskClampsCustomElement)
{
  Molecule molecule;
  molecule.addAtom(6); // C, stays
  Atom custom = molecule.addAtom(Avogadro::CustomElementMin);
  ASSERT_TRUE(molecule.elements().test(6));
  ASSERT_TRUE(molecule.elements().test(Avogadro::Core::element_count - 1));

  ASSERT_TRUE(molecule.removeAtom(custom)); // must not throw

  EXPECT_TRUE(molecule.elements().test(6));
  EXPECT_FALSE(molecule.elements().test(Avogadro::Core::element_count - 1));
}

// Invariant: the counterpart to the extinct-element case above, for custom
// elements. Two different custom atomic numbers fold onto the same bit, so
// removing the atom that holds one of them must not clear that bit while a
// different custom element is still present -- which raw-number comparison
// would get wrong, since the two numbers are never equal.
TEST_F(MoleculeTest, RemoveAtomElementMaskKeepsSharedBitForOtherCustomElement)
{
  Molecule molecule;
  Atom first = molecule.addAtom(Avogadro::CustomElementMin);
  molecule.addAtom(static_cast<unsigned char>(Avogadro::CustomElementMin + 1));
  ASSERT_TRUE(molecule.elements().test(Avogadro::Core::element_count - 1));

  ASSERT_TRUE(molecule.removeAtom(first));

  EXPECT_TRUE(molecule.elements().test(Avogadro::Core::element_count - 1));
}

// Invariant: setAtomicNumbers() rebuilds the element mask whether or not
// per-atom colors are set (it used to rebuild it only alongside the
// colors, leaving it empty otherwise), and folds custom elements onto bit
// element_count - 1 like addAtom() -- the raw number would throw.
TEST_F(MoleculeTest, SetAtomicNumbersRebuildsElementMask)
{
  Molecule molecule;
  molecule.addAtom(1);
  molecule.addAtom(1);
  ASSERT_TRUE(molecule.colors().empty());

  Array<unsigned char> numbers;
  numbers.push_back(6);
  numbers.push_back(Avogadro::CustomElementMin);
  ASSERT_TRUE(molecule.setAtomicNumbers(numbers)); // must not throw

  EXPECT_FALSE(molecule.elements().test(1));
  EXPECT_TRUE(molecule.elements().test(6));
  EXPECT_TRUE(molecule.elements().test(Avogadro::Core::element_count - 1));
}

// Invariant: removeBond()'s swap-and-pop must carry m_bondLabels along with
// every other per-bond array (m_bondOrders, m_bondProperties, the graph
// edges), so a label follows the bond it was set on rather than staying
// behind at the bond's old index.
TEST_F(MoleculeTest, RemoveBondLabelFollowsSwappedInBond)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(6);
  molecule.addAtom(6);
  molecule.addBond(0, 1, 1); // bond 0
  molecule.addBond(1, 2, 1); // bond 1
  molecule.setBondLabel(1, "target");

  // removeBond(0) swaps bond 1 into slot 0 (swap-and-pop), so the label
  // should follow it there.
  ASSERT_TRUE(molecule.removeBond(static_cast<Index>(0)));
  ASSERT_EQ(molecule.bondCount(), static_cast<Index>(1));

  EXPECT_EQ(molecule.bondLabel(0), "target");
}

// Invariant: an optional per-atom array shorter than atomCount() (because an
// atom was added after the array was last set) must still behave correctly
// under swap-and-pop removal -- the atom that moves into the removed slot
// has no entry of its own, so that slot has to read back as the default,
// never as the removed atom's stale value.
TEST_F(MoleculeTest, RemoveAtomInRaggedOptionalArrayClearsStaleEntry)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(6);
  molecule.addAtom(6);
  molecule.setAtomLabel(0, "zero");
  molecule.setAtomLabel(1, "one");
  molecule.setAtomLabel(2,
                        "two"); // the labels column is now exactly atomCount().

  // Added after the labels were set, so it has none: the labels column
  // stays at 3 while atomCount() becomes 4.
  molecule.addAtom(6);

  ASSERT_TRUE(molecule.removeAtom(static_cast<Index>(1)));
  ASSERT_EQ(molecule.atomCount(), static_cast<Index>(3));

  // Atom 3 (never labeled) swapped into slot 1; the stale "one" must be
  // gone, not left behind from the atom that used to be there.
  EXPECT_EQ(molecule.atomLabel(1), "");
}

// Invariant: the "reset a stale entry" and "grow to cover a new atom" cases
// above must fill with a real value, not a default-constructed T(). For an
// Eigen fixed-size type like Vector3, T() is left uninitialized rather than
// zeroed, so m_positions3d and friends used to pick up garbage instead of
// Vector3::Zero(). m_colors has no zero-like default at all -- it has to
// fall back to the atom's own element color, the same fallback
// Molecule::color() uses for an atom past the end of m_colors (see color()
// in molecule.h).
TEST_F(MoleculeTest, RemoveAtomInRaggedOptionalArrayResetsWithRealValues)
{
  Molecule molecule;
  molecule.addAtom(6); // 0: C, stays
  molecule.addAtom(7); // 1: N, removed
  molecule.addAtom(8); // 2: O, positioned/colored
  molecule.addAtom(1); // 3: H, the last atom -- never positioned/colored

  molecule.setAtomPosition3d(0, Vector3(1.0, 1.0, 1.0));
  molecule.setAtomPosition3d(1, Vector3(2.0, 2.0, 2.0));
  molecule.setAtomPosition3d(2, Vector3(3.0, 3.0, 3.0));
  molecule.setColor(0, Avogadro::Vector3ub(10, 10, 10));
  molecule.setColor(1, Avogadro::Vector3ub(20, 20, 20));
  molecule.setColor(2, Avogadro::Vector3ub(30, 30, 30));
  // m_positions3d/m_colors now cover atoms 0-2 (3 entries); atom 3 (H) has
  // none, so atomCount() (4) is one ahead of them.

  // removeAtom(1) swaps the last atom (3, H, uncovered) into slot 1.
  ASSERT_TRUE(molecule.removeAtom(static_cast<Index>(1)));
  ASSERT_EQ(molecule.atomCount(), static_cast<Index>(3));

  EXPECT_EQ(molecule.atomPositions3d()[1], Vector3::Zero());
  EXPECT_EQ(molecule.colors()[1],
            Avogadro::Vector3ub(Avogadro::Core::Elements::color(1))); // H
}

// Invariant: the counterpart to the removal case above, for swapAtom(). One
// side of the swap has a label and the other (added afterwards) does not, so
// the short array has to grow enough for the label to travel to its atom's
// new index instead of being silently dropped because the array never
// reached that far.
TEST_F(MoleculeTest, SwapAtomInRaggedOptionalArrayMovesLabelToNewIndex)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(6);
  molecule.setAtomLabel(0, "zero");
  molecule.setAtomLabel(1,
                        "one"); // the labels column is now exactly atomCount().

  // Added after the labels were set: the labels column stays at 2 while
  // atomCount() becomes 3.
  molecule.addAtom(6);

  molecule.swapAtom(1, 2);

  // Atom 1's label travels to index 2 ...
  EXPECT_EQ(molecule.atomLabel(2), "one");
  // ... and the atom swapped into index 1 (never labeled) reads back
  // unlabeled, not still showing "one".
  EXPECT_EQ(molecule.atomLabel(1), "");
}

// Invariant: the counterpart to
// RemoveAtomInRaggedOptionalArrayResetsWithRealValues, for the growth case in
// swapAtom(): every newly-covered index -- not just the one the swap lands
// on -- has to be filled with a real value rather than an uninitialized
// Eigen vector or a meaningless "no color".
TEST_F(MoleculeTest, SwapAtomInRaggedOptionalArrayFillsGrowthWithRealValues)
{
  Molecule molecule;
  molecule.addAtom(6); // 0: C, positioned/colored below
  molecule.addAtom(7); // 1: N, positioned/colored below
  molecule.addAtom(8); // 2: O, never positioned/colored
  molecule.addAtom(1); // 3: H, never positioned/colored

  molecule.setAtomPosition3d(0, Vector3(1.0, 2.0, 3.0));
  molecule.setAtomPosition3d(1, Vector3(4.0, 5.0, 6.0));
  molecule.setColor(0, Avogadro::Vector3ub(10, 20, 30));
  molecule.setColor(1, Avogadro::Vector3ub(40, 50, 60));
  // m_positions3d/m_colors are now exactly 2 long; atoms 2 and 3 have none.

  // Swap atom 1 (covered) with atom 3 (not covered): grows the arrays to
  // cover index 3, filling the newly-covered index 2 along the way -- a tail
  // atom that is not itself part of the swap.
  molecule.swapAtom(1, 3);

  // Index 2 (O, untouched by the swap) reads back as the real defaults.
  EXPECT_EQ(molecule.atomPositions3d()[2], Vector3::Zero());
  EXPECT_EQ(molecule.colors()[2],
            Avogadro::Vector3ub(Avogadro::Core::Elements::color(8))); // O

  // Atom 3 (H, also never covered) swapped into index 1, and reads back the
  // same way.
  EXPECT_EQ(molecule.atomPositions3d()[1], Vector3::Zero());
  EXPECT_EQ(molecule.colors()[1],
            Avogadro::Vector3ub(Avogadro::Core::Elements::color(1))); // H

  // Atom 1's own data (N) traveled to index 3.
  EXPECT_EQ(molecule.atomPositions3d()[3], Vector3(4.0, 5.0, 6.0));
  EXPECT_EQ(molecule.colors()[3], Avogadro::Vector3ub(40, 50, 60));
}

// Invariant: the same growth rule applies to m_frozenAtomMask, which is
// stored as 3 doubles per atom rather than as an Array<T>.
TEST_F(MoleculeTest, SwapAtomInRaggedFrozenMaskMovesFrozenStateToNewIndex)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(6);
  molecule.setFrozenAtom(0, true);
  molecule.setFrozenAtom(1, true); // m_frozenAtomMask now covers both atoms.

  // Added after the mask was set: it stays sized for 2 atoms while
  // atomCount() becomes 3.
  molecule.addAtom(6);
  ASSERT_FALSE(molecule.frozenAtom(2));

  molecule.swapAtom(1, 2);

  // Atom 1's frozen state travels to index 2 ...
  EXPECT_TRUE(molecule.frozenAtom(2));
  // ... and the atom swapped into index 1 (never frozen) reads back
  // unfrozen.
  EXPECT_FALSE(molecule.frozenAtom(1));
}

// Invariant: selection follows the same ragged-array rules. An atom added
// after the last setAtomSelected() has no entry, so it reads unselected
// wherever a swap or removal moves it.
TEST_F(MoleculeTest, SwapAndRemoveAtomInRaggedSelection)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(6);
  molecule.setAtomSelected(1, true); // the selection column is now 2 long.
  molecule.addAtom(6);
  molecule.addAtom(6);

  molecule.swapAtom(1, 3);
  EXPECT_FALSE(molecule.atomSelected(1));
  EXPECT_TRUE(molecule.atomSelected(3));

  molecule.swapAtom(1, 3); // Back to atom 1, with the array now full length.
  molecule.addAtom(6);     // Short again: 4 entries, 5 atoms.
  molecule.removeAtom(1);  // Unselected atom 4 moves into slot 1.
  EXPECT_FALSE(molecule.atomSelected(1));
  EXPECT_TRUE(molecule.isSelectionEmpty());
}

// boundingBox() used to index the selection for every atom, reading past the
// end for atoms added after the last selection change.
TEST_F(MoleculeTest, BoundingBoxWithRaggedSelectionUsesOnlySelectedAtoms)
{
  Molecule molecule;
  molecule.addAtom(6).setPosition3d(Vector3(0.0, 0.0, 0.0));
  molecule.addAtom(6).setPosition3d(Vector3(1.0, 0.0, 0.0));
  molecule.setAtomSelected(0, true);
  molecule.addAtom(6).setPosition3d(Vector3(10.0, 0.0, 0.0));

  Vector3 boxMin, boxMax;
  molecule.boundingBox(boxMin, boxMax, 0.5);
  EXPECT_DOUBLE_EQ(boxMin.x(), -0.5);
  EXPECT_DOUBLE_EQ(boxMax.x(), 0.5);
}

// Invariant: Molecule::atomPosition2d(), Molecule::atomPosition3d() and
// Molecule::forceVector() must return Vector2::Zero() / Vector3::Zero() for
// an atom with no position or force set, as their doc comments in molecule.h
// promise -- not a default-constructed Vector2()/Vector3(), whose fixed-size
// Eigen coefficients are left uninitialized rather than zeroed.
TEST_F(MoleculeTest, AtomPositionAndForceDefaultToZero)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.setAtomPosition3d(0, Vector3(1.0, 2.0, 3.0));
  molecule.setAtomPosition2d(0, Vector2(1.0, 2.0));
  Array<Vector3> forces;
  forces.push_back(Vector3(0.5, 0.5, 0.5));
  ASSERT_TRUE(molecule.setForceVectors(forces));

  // Every optional array is now exactly as long as the molecule; appending
  // an atom leaves them one short, the same ragged state atomWithoutPosition
  // exercises above -- but read here through Molecule's own getters rather
  // than the Atom proxy, which does not have this bug.
  molecule.addAtom(1);

  EXPECT_EQ(molecule.atomPosition3d(1), Vector3::Zero());
  EXPECT_EQ(molecule.atomPosition2d(1), Vector2::Zero());
  EXPECT_EQ(molecule.forceVector(1), Vector3::Zero());
}

TEST_F(MoleculeTest, hallNumberSupersedesInternationalNumber)
{
  const char* key = Avogadro::Core::SpaceGroups::internationalNumberKey();
  Molecule molecule;
  molecule.setData("name", std::string("keep me"));
  molecule.setData(key, 74);
  ASSERT_TRUE(molecule.hasData(key));

  // 0 means "no space group": the number that a reader kept stays
  molecule.setHallNumber(0);
  EXPECT_TRUE(molecule.hasData(key));
  EXPECT_EQ(molecule.hallNumber(), 0);

  // a Hall number makes it obsolete, and only it is removed
  molecule.setHallNumber(5);
  EXPECT_FALSE(molecule.hasData(key));
  EXPECT_EQ(molecule.hallNumber(), 5);
  EXPECT_TRUE(molecule.hasData("name"));

  // nothing to remove the second time
  molecule.setHallNumber(6);
  EXPECT_EQ(molecule.hallNumber(), 6);
}

// --- Custom property columns shorter than the entity count ---
//
// setDouble() and friends only grow a column as far as the entity they were
// given, so a column can be shorter than atomCount()/bondCount(). Swapping or
// removing entities must still move each value with its entity.

TEST_F(MoleculeTest, swapAtomMovesValuesOfShortPropertyColumns)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(7);
  m.addAtom(8);
  PropertyMap& props = m.atomProperties();
  props.setDouble("d", 0, 1.5);
  props.setInt("i", 0, 42);
  props.setString("s", 0, "first");

  m.swapAtom(0, 2);

  // The values travel with the atom (now at index 2) ...
  ASSERT_TRUE(props.getDouble("d", 2).has_value());
  EXPECT_DOUBLE_EQ(1.5, *props.getDouble("d", 2));
  ASSERT_TRUE(props.getInt("i", 2).has_value());
  EXPECT_EQ(42, *props.getInt("i", 2));
  ASSERT_TRUE(props.getString("s", 2).has_value());
  EXPECT_EQ("first", *props.getString("s", 2));
  // ... and the atom swapped into index 0 never had any.
  EXPECT_FALSE(props.getDouble("d", 0).has_value());
  EXPECT_FALSE(props.getInt("i", 0).has_value());
  EXPECT_FALSE(props.getString("s", 0).has_value());
  EXPECT_FALSE(props.getDouble("d", 1).has_value());
}

TEST_F(MoleculeTest, swapAtomWithPartiallyCoveredPropertyColumn)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(7);
  m.addAtom(8);
  PropertyMap& props = m.atomProperties();
  props.setDouble("d", 0, 1.0);
  props.setDouble("d", 1, 2.0); // column covers atoms 0 and 1, not 2

  m.swapAtom(1, 2);

  EXPECT_DOUBLE_EQ(1.0, *props.getDouble("d", 0));
  EXPECT_FALSE(props.getDouble("d", 1).has_value());
  ASSERT_TRUE(props.getDouble("d", 2).has_value());
  EXPECT_DOUBLE_EQ(2.0, *props.getDouble("d", 2));
}

TEST_F(MoleculeTest, removeAtomClearsStaleValueOfShortPropertyColumns)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(7);
  m.addAtom(8);
  PropertyMap& props = m.atomProperties();
  props.setDouble("d", 0, 1.5);
  props.setInt("i", 0, 42);
  props.setString("s", 0, "first");

  // Atom 2 (no entries) is swapped into index 0, so atom 0's values must go.
  ASSERT_TRUE(m.removeAtom(0));

  ASSERT_EQ(static_cast<Index>(2), m.atomCount());
  EXPECT_FALSE(props.getDouble("d", 0).has_value());
  EXPECT_FALSE(props.getInt("i", 0).has_value());
  EXPECT_FALSE(props.getString("s", 0).has_value());
}

TEST_F(MoleculeTest, removeAtomBeyondShortPropertyColumnKeepsValues)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(7);
  m.addAtom(8);
  m.atomProperties().setDouble("d", 0, 1.5);

  ASSERT_TRUE(m.removeAtom(1));

  ASSERT_EQ(static_cast<Index>(2), m.atomCount());
  ASSERT_TRUE(m.atomProperties().getDouble("d", 0).has_value());
  EXPECT_DOUBLE_EQ(1.5, *m.atomProperties().getDouble("d", 0));
  EXPECT_FALSE(m.atomProperties().getDouble("d", 1).has_value());
}

TEST_F(MoleculeTest, removeAtomFullPropertyColumnSwapsAndPops)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(7);
  m.addAtom(8);
  PropertyMap& props = m.atomProperties();
  props.setDouble("d", 0, 1.0);
  props.setDouble("d", 1, 2.0);
  props.setDouble("d", 2, 3.0);
  props.setString("s", 2, "last");
  props.setString("s", 0, "zero");
  props.setString("s", 1, "one");

  m.swapAtom(0, 1);
  EXPECT_DOUBLE_EQ(2.0, *props.getDouble("d", 0));
  EXPECT_DOUBLE_EQ(1.0, *props.getDouble("d", 1));
  EXPECT_EQ("one", *props.getString("s", 0));

  ASSERT_TRUE(m.removeAtom(0));

  // The former last atom took index 0 and the column shrank with it.
  ASSERT_EQ(static_cast<Index>(2), m.atomCount());
  EXPECT_EQ(static_cast<size_t>(2), props.doubles("d").size());
  EXPECT_DOUBLE_EQ(3.0, *props.getDouble("d", 0));
  EXPECT_DOUBLE_EQ(1.0, *props.getDouble("d", 1));
  EXPECT_EQ("last", *props.getString("s", 0));
  EXPECT_EQ("zero", *props.getString("s", 1));
}

TEST_F(MoleculeTest, removeAtomOverlongPropertyColumnSwapsAndPops)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(7);
  m.addAtom(8);
  PropertyMap& props = m.atomProperties();
  props.setDouble("d", 0, 1.0);
  props.setDouble("d", 1, 2.0);
  props.setDouble("d", 2, 3.0);
  // The setters don't check the index, so a column can outgrow the atoms.
  props.setDouble("d", 5, 9.0);

  ASSERT_TRUE(m.removeAtom(0));

  // The entries past the old atom count are dropped, and the former last
  // atom's value follows it to index 0.
  ASSERT_EQ(static_cast<Index>(2), m.atomCount());
  EXPECT_EQ(static_cast<size_t>(2), props.doubles("d").size());
  EXPECT_DOUBLE_EQ(3.0, *props.getDouble("d", 0));
  EXPECT_DOUBLE_EQ(2.0, *props.getDouble("d", 1));
}

TEST_F(MoleculeTest, addAtomDropsPropertyEntriesPastTheAtomCount)
{
  Molecule m;
  m.addAtom(6);
  PropertyMap& props = m.atomProperties();
  props.setDouble("d", 0, 1.0);
  // The setters don't check the index, so values can sit past the atoms.
  props.setDouble("d", 1, 2.0);
  props.setDouble("d", 3, 4.0);
  props.setInt("i", 1, 5);
  props.setString("s", 1, "stale");
  MatrixX tensor(2, 2);
  tensor << 1.0, 2.0, 3.0, 4.0;
  props.setMatrix("m", 0, tensor);
  props.setMatrix("m", 1, tensor);

  m.addAtom(7);

  // The new atom starts unset, and the existing atom keeps its values.
  EXPECT_EQ(static_cast<size_t>(2), props.doubles("d").size());
  EXPECT_DOUBLE_EQ(1.0, *props.getDouble("d", 0));
  EXPECT_FALSE(props.getDouble("d", 1).has_value());
  EXPECT_FALSE(props.getInt("i", 1).has_value());
  EXPECT_FALSE(props.getString("s", 1).has_value());
  EXPECT_TRUE(props.getMatrix("m", 0).has_value());
  EXPECT_FALSE(props.getMatrix("m", 1).has_value());

  // Nothing stale is left for the next atom either.
  m.addAtom(8);
  EXPECT_FALSE(props.getDouble("d", 2).has_value());
  EXPECT_FALSE(props.getDouble("d", 3).has_value());
}

TEST_F(MoleculeTest, addBondDropsPropertyEntriesPastTheBondCount)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(6);
  m.addAtom(8);
  m.addBond(0, 1, 1);
  PropertyMap& props = m.bondProperties();
  props.setDouble("d", 0, 1.0);
  props.setDouble("d", 1, 2.0);
  props.setString("s", 1, "stale");

  m.addBond(1, 2, 1);

  EXPECT_DOUBLE_EQ(1.0, *props.getDouble("d", 0));
  EXPECT_FALSE(props.getDouble("d", 1).has_value());
  EXPECT_FALSE(props.getString("s", 1).has_value());
}

TEST_F(MoleculeTest, swapBondMovesValuesOfShortPropertyColumns)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(6);
  m.addAtom(6);
  m.addAtom(6);
  m.addBond(0, 1);
  m.addBond(1, 2);
  m.addBond(2, 3);
  m.bondProperties().setDouble("d", 0, 1.5);
  m.bondProperties().setString("s", 0, "first");

  m.swapBond(0, 2);

  ASSERT_TRUE(m.bondProperties().getDouble("d", 2).has_value());
  EXPECT_DOUBLE_EQ(1.5, *m.bondProperties().getDouble("d", 2));
  EXPECT_EQ("first", *m.bondProperties().getString("s", 2));
  EXPECT_FALSE(m.bondProperties().getDouble("d", 0).has_value());
  EXPECT_FALSE(m.bondProperties().getString("s", 0).has_value());
}

TEST_F(MoleculeTest, removeBondClearsStaleValueOfShortPropertyColumns)
{
  Molecule m;
  m.addAtom(6);
  m.addAtom(6);
  m.addAtom(6);
  m.addAtom(6);
  m.addBond(0, 1);
  m.addBond(1, 2);
  m.addBond(2, 3);
  m.bondProperties().setDouble("d", 0, 1.5);
  m.bondProperties().setInt("i", 0, 7);

  ASSERT_TRUE(m.removeBond(static_cast<Index>(0)));

  ASSERT_EQ(static_cast<Index>(2), m.bondCount());
  EXPECT_FALSE(m.bondProperties().getDouble("d", 0).has_value());
  EXPECT_FALSE(m.bondProperties().getInt("i", 0).has_value());
}

TEST_F(MoleculeTest, removePartialCharges)
{
  Molecule molecule;
  molecule.addAtom(1);
  molecule.addAtom(8);
  MatrixX charges(2, 1);
  charges << 0.25, -0.25;
  molecule.setPartialCharges("a", charges);
  molecule.setPartialCharges("b", charges);

  molecule.removePartialCharges("a");
  EXPECT_EQ(molecule.partialChargeTypes().count("a"), 0u);
  EXPECT_EQ(molecule.partialChargeTypes().count("b"), 1u);
  EXPECT_DOUBLE_EQ(molecule.partialCharges("b")(0, 0), 0.25);
  EXPECT_TRUE(molecule.partialCharges("a").isZero());

  // Removing a type that is not stored is harmless.
  molecule.removePartialCharges("missing");
  EXPECT_EQ(molecule.partialChargeTypes().size(), 1u);
}

TEST_F(MoleculeTest, unitCellCopyIsDeep)
{
  Molecule a;
  a.setUnitCell(new UnitCell(5.0, 6.0, 7.0, M_PI / 2, M_PI / 2, M_PI / 2));

  Molecule b(a);
  ASSERT_NE(b.unitCell(), nullptr);
  EXPECT_NE(b.unitCell(), a.unitCell());
  EXPECT_DOUBLE_EQ(b.unitCell()->a(), 5.0);

  Molecule c;
  c.setUnitCell(new UnitCell(1.0, 1.0, 1.0, M_PI / 2, M_PI / 2, M_PI / 2));
  c = a;
  ASSERT_NE(c.unitCell(), nullptr);
  EXPECT_NE(c.unitCell(), a.unitCell());
  EXPECT_DOUBLE_EQ(c.unitCell()->b(), 6.0);

  // Assigning a molecule without a cell clears the target's cell.
  Molecule empty;
  c = empty;
  EXPECT_EQ(c.unitCell(), nullptr);
}

TEST_F(MoleculeTest, unitCellMoveTransfersOwnership)
{
  Molecule a;
  a.setUnitCell(new UnitCell(5.0, 6.0, 7.0, M_PI / 2, M_PI / 2, M_PI / 2));
  const UnitCell* original = a.unitCell();

  Molecule b(std::move(a));
  EXPECT_EQ(b.unitCell(), original);
  EXPECT_EQ(a.unitCell(), nullptr);

  Molecule c;
  c = std::move(b);
  EXPECT_EQ(c.unitCell(), original);
  EXPECT_EQ(b.unitCell(), nullptr);
}

TEST_F(MoleculeTest, setUnitCellSamePointerIsNoOp)
{
  Molecule m;
  UnitCell* cell = new UnitCell(5.0, 5.0, 5.0, M_PI / 2, M_PI / 2, M_PI / 2);
  m.setUnitCell(cell);
  m.setUnitCell(cell); // must not free the cell it already owns
  EXPECT_EQ(m.unitCell(), cell);
  EXPECT_DOUBLE_EQ(m.unitCell()->a(), 5.0);

  m.setUnitCell(nullptr);
  EXPECT_EQ(m.unitCell(), nullptr);
}

// Every coordinate set (conformer, trajectory frame) holds one entry per atom,
// so adding an atom has to extend them, as removing one shrinks them.
TEST(MoleculeCoordinateSetTest, addAtomKeepsEveryCoordinateSetTheSize)
{
  Molecule m;
  m.addAtom(8, Vector3(0.0, 0.0, 0.0));
  m.addAtom(1, Vector3(1.0, 0.0, 0.0));
  Array<Vector3> frame0 = m.atomPositions3d();
  Array<Vector3> frame1(2), frame2(2);
  frame1[0] = Vector3(0.0, 0.0, 0.1);
  frame1[1] = Vector3(1.0, 0.0, 0.1);
  frame2[0] = Vector3(0.0, 0.0, 0.2);
  frame2[1] = Vector3(1.0, 0.0, 0.2);
  m.setCoordinate3d(frame0, 0);
  m.setCoordinate3d(frame1, 1);
  m.setCoordinate3d(frame2, 2);
  ASSERT_EQ(3u, m.coordinate3dCount());

  // With a position the atom stays put in every frame...
  m.addAtom(1, Vector3(0.0, 1.0, 0.0));
  ASSERT_EQ(3u, m.atomCount());
  for (size_t i = 0; i < m.coordinate3dCount(); ++i) {
    ASSERT_EQ(3u, m.coordinate3dRef(i).size()) << "frame " << i;
    EXPECT_EQ(Vector3(0.0, 1.0, 0.0), m.coordinate3dRef(i)[2]) << "frame " << i;
  }
  // ...and the frames still hold the other atoms where they were.
  EXPECT_EQ(Vector3(1.0, 0.0, 0.2), m.coordinate3dRef(2)[1]);

  // Without one it has no position yet: the origin, which is what
  // atomPosition3d() says for an atom that has none.
  m.addAtom(6);
  ASSERT_EQ(4u, m.atomCount());
  for (size_t i = 0; i < m.coordinate3dCount(); ++i) {
    ASSERT_EQ(4u, m.coordinate3dRef(i).size()) << "frame " << i;
    EXPECT_EQ(Vector3::Zero(), m.coordinate3dRef(i)[3]) << "frame " << i;
  }

  // Removing them again gives back the frames exactly.
  m.removeAtom(3);
  m.removeAtom(2);
  ASSERT_EQ(2u, m.atomCount());
  EXPECT_EQ(frame0, m.coordinate3dRef(0));
  EXPECT_EQ(frame1, m.coordinate3dRef(1));
  EXPECT_EQ(frame2, m.coordinate3dRef(2));
}

// A frame that does not have an entry for each atom (not populated yet, say)
// is not ours to extend: removeAtom() leaves such frames alone too.
TEST(MoleculeCoordinateSetTest, addAtomLeavesOddlySizedCoordinateSetsAlone)
{
  Molecule m;
  m.addAtom(8, Vector3(0.0, 0.0, 0.0));
  m.addAtom(1, Vector3(1.0, 0.0, 0.0));
  m.setCoordinate3d(m.atomPositions3d(), 0);
  m.setCoordinate3d(Array<Vector3>(), 1);
  m.setCoordinate3d(Array<Vector3>(1, Vector3(5.0, 5.0, 5.0)), 2);

  m.addAtom(1, Vector3(0.0, 1.0, 0.0));
  EXPECT_EQ(3u, m.coordinate3dRef(0).size());
  EXPECT_EQ(0u, m.coordinate3dRef(1).size());
  EXPECT_EQ(1u, m.coordinate3dRef(2).size());
}

// A set that is already one entry too long is not one addAtom() extended, and
// the entry it has for the next atom is not ours to overwrite.
TEST(MoleculeCoordinateSetTest, addAtomLeavesAnOverlongCoordinateSetUntouched)
{
  Molecule m;
  m.addAtom(8, Vector3(0.0, 0.0, 0.0));
  m.addAtom(1, Vector3(1.0, 0.0, 0.0));
  Array<Vector3> full = m.atomPositions3d();
  Array<Vector3> overlong(3);
  overlong[0] = Vector3(0.0, 0.0, 0.1);
  overlong[1] = Vector3(1.0, 0.0, 0.1);
  overlong[2] = Vector3(7.0, 7.0, 7.0);
  m.setCoordinate3d(full, 0);
  m.setCoordinate3d(overlong, 1);

  m.addAtom(1, Vector3(0.0, 1.0, 0.0));
  EXPECT_EQ(3u, m.coordinate3dRef(0).size());
  EXPECT_EQ(Vector3(0.0, 1.0, 0.0), m.coordinate3dRef(0)[2]);
  EXPECT_EQ(overlong, m.coordinate3dRef(1));
}

namespace {
// A molecule with two cubes and two meshes, the second cube active.
void fillCubesAndMeshes(Molecule& m)
{
  for (int i = 0; i < 2; ++i) {
    Cube* c = m.addCube();
    c->setLimits(Vector3(0.0, 0.0, 0.0), Vector3i(2 + i, 2, 2), 0.5f);
    std::vector<float> values(c->data()->size(), 1.0f + static_cast<float>(i));
    c->setData(values);
    Mesh* mesh = m.addMesh();
    Array<Vector3f> verts(3 + i, Vector3f::Zero());
    mesh->setVertices(verts);
  }
  m.setActiveCubeIndex(1);
}

// b is a copy of a: both share every cube and mesh until one is written.
void expectSharedThenDetach(const Molecule& a, Molecule& b)
{
  const Molecule& ca = a;
  const Molecule& cb = b;
  ASSERT_EQ(cb.cubeCount(), ca.cubeCount());
  ASSERT_EQ(cb.meshCount(), ca.meshCount());
  for (Index i = 0; i < ca.cubeCount(); ++i)
    EXPECT_EQ(cb.cube(i), ca.cube(i));
  for (Index i = 0; i < ca.meshCount(); ++i)
    EXPECT_EQ(cb.mesh(i), ca.mesh(i));

  const Cube* aCube = ca.cube(0);
  const Mesh* aMesh = ca.mesh(0);

  // A mutable access detaches only the molecule that asked.
  Cube* bCube = b.cube(0);
  EXPECT_NE(bCube, aCube);
  EXPECT_EQ(ca.cube(0), aCube);
  EXPECT_EQ(bCube->dimensions(), aCube->dimensions());
  EXPECT_EQ(*bCube->data(), *aCube->data());
  (*bCube->data())[0] = 42.0f;
  EXPECT_FLOAT_EQ((*aCube->data())[0], 1.0f);
  EXPECT_EQ(cb.cube(1), ca.cube(1)); // the other cube is still shared

  Mesh* bMesh = b.mesh(0);
  EXPECT_NE(bMesh, aMesh);
  EXPECT_EQ(ca.mesh(0), aMesh);
  EXPECT_EQ(bMesh->numVertices(), aMesh->numVertices());
  bMesh->setVertices(Array<Vector3f>(10, Vector3f::Zero()));
  EXPECT_EQ(aMesh->numVertices(), 3u);
  EXPECT_EQ(cb.mesh(1), ca.mesh(1));
}
} // namespace

TEST_F(MoleculeTest, copyConstructSharesCubesMeshes)
{
  Molecule a;
  fillCubesAndMeshes(a);
  Molecule b(a);
  EXPECT_EQ(b.activeCubeIndex(), 1u);
  expectSharedThenDetach(a, b);
}

TEST_F(MoleculeTest, copyAssignSharesCubesMeshes)
{
  Molecule a;
  fillCubesAndMeshes(a);
  Molecule b;
  b.addCube();
  b.addMesh();
  b = a;
  EXPECT_EQ(b.activeCubeIndex(), 1u);
  expectSharedThenDetach(a, b);
}

TEST_F(MoleculeTest, readPropertiesSharesCubesMeshes)
{
  Molecule a;
  fillCubesAndMeshes(a);
  Molecule b;
  b.readProperties(a);
  expectSharedThenDetach(a, b);
}

TEST_F(MoleculeTest, activeCubeDetachesOnlyWhenShared)
{
  Molecule a;
  fillCubesAndMeshes(a);
  Molecule b(a);
  const Cube* shared = static_cast<const Molecule&>(a).activeCube();
  ASSERT_EQ(static_cast<const Molecule&>(b).activeCube(), shared);

  Cube* detached = b.activeCube();
  EXPECT_NE(detached, shared);
  EXPECT_EQ(static_cast<const Molecule&>(a).activeCube(), shared);
  EXPECT_EQ(static_cast<const Molecule&>(b).cube(1), detached);
  (*detached->data())[0] = 42.0f;
  EXPECT_FLOAT_EQ((*shared->data())[0], 2.0f);

  // Now b is the sole owner of that cube; a still owns its own copy.
  EXPECT_EQ(b.activeCube(), detached);
  EXPECT_EQ(a.activeCube(), shared);
}

TEST_F(MoleculeTest, cubesDetachesEveryCube)
{
  Molecule a;
  fillCubesAndMeshes(a);
  Molecule b(a);
  const Molecule& ca = a;
  std::vector<Cube*> mine = b.cubes();
  ASSERT_EQ(mine.size(), 2u);
  for (Index i = 0; i < 2; ++i) {
    EXPECT_NE(mine[i], ca.cube(i));
    EXPECT_EQ(static_cast<const Molecule&>(b).cube(i), mine[i]);
  }
  // The const overload never detaches.
  Molecule c(a);
  std::vector<const Cube*> peek = static_cast<const Molecule&>(c).cubes();
  EXPECT_EQ(peek[0], ca.cube(0));
  EXPECT_EQ(peek[1], ca.cube(1));
}

TEST_F(MoleculeTest, soleOwnerDoesNotDetach)
{
  Molecule a;
  fillCubesAndMeshes(a);
  const Cube* c0 = static_cast<const Molecule&>(a).cube(0);
  const Mesh* m0 = static_cast<const Molecule&>(a).mesh(0);
  EXPECT_EQ(a.cube(0), c0);
  EXPECT_EQ(a.mesh(0), m0);
  EXPECT_EQ(a.cube(0), c0);
  EXPECT_EQ(a.cubes()[0], c0);

  // Once the only other owner is gone, the survivor is sole again.
  {
    Molecule b(a);
    EXPECT_NE(b.cube(0), c0);
  }
  EXPECT_EQ(a.cube(0), c0);
  EXPECT_EQ(a.mesh(0), m0);
}

TEST_F(MoleculeTest, heldHandleMakesNextMutableAccessDetach)
{
  Molecule a;
  fillCubesAndMeshes(a);
  std::shared_ptr<const Cube> cubeHandle = a.sharedCube(0);
  std::shared_ptr<const Mesh> meshHandle = a.sharedMesh(0);
  // Taking a handle never detaches.
  EXPECT_EQ(static_cast<const Molecule&>(a).cube(0), cubeHandle.get());

  Cube* cube = a.cube(0);
  Mesh* mesh = a.mesh(0);
  EXPECT_NE(cube, cubeHandle.get());
  EXPECT_NE(mesh, meshHandle.get());
  (*cube->data())[0] = 42.0f;
  mesh->setVertices(Array<Vector3f>(10, Vector3f::Zero()));
  EXPECT_FLOAT_EQ(cubeHandle->data()->front(), 1.0f);
  EXPECT_EQ(meshHandle->numVertices(), 3u);
  EXPECT_FLOAT_EQ(a.sharedCube(0)->data()->front(), 42.0f);
  EXPECT_EQ(a.sharedMesh(0)->numVertices(), 10u);
}

TEST_F(MoleculeTest, addCubeTakesOwnership)
{
  Molecule m;
  EXPECT_EQ(m.addCube(std::unique_ptr<Cube>()), nullptr);
  EXPECT_EQ(m.cubeCount(), 0u);

  auto cube = std::make_unique<Cube>();
  Cube* raw = cube.get();
  EXPECT_EQ(m.addCube(std::move(cube)), raw);
  EXPECT_EQ(m.cubeCount(), 1u);
  EXPECT_EQ(m.cube(0), raw);
}

TEST_F(MoleculeTest, setCubeReplaces)
{
  Molecule m;
  Cube* first = m.addCube();
  m.addCube();
  m.setActiveCubeIndex(1);

  auto cube = std::make_unique<Cube>();
  Cube* raw = cube.get();
  EXPECT_TRUE(m.setCube(0, std::move(cube)));
  EXPECT_EQ(m.cube(0), raw);
  EXPECT_NE(m.cube(0), first);
  EXPECT_EQ(m.cubeCount(), 2u);
  EXPECT_EQ(m.activeCubeIndex(), 1u);

  EXPECT_FALSE(m.setCube(2, std::make_unique<Cube>()));
  EXPECT_FALSE(m.setCube(0, std::unique_ptr<Cube>()));
  EXPECT_EQ(m.cube(0), raw);
  EXPECT_EQ(m.cubeCount(), 2u);
}

TEST_F(MoleculeTest, addMeshTakesOwnership)
{
  Molecule m;
  EXPECT_EQ(m.addMesh(std::unique_ptr<Mesh>()), nullptr);
  EXPECT_EQ(m.meshCount(), 0u);

  auto mesh = std::make_unique<Mesh>();
  Mesh* raw = mesh.get();
  EXPECT_EQ(m.addMesh(std::move(mesh)), raw);
  EXPECT_EQ(m.meshCount(), 1u);
  EXPECT_EQ(m.mesh(0), raw);
}

TEST_F(MoleculeTest, setMeshReplaces)
{
  Molecule m;
  Mesh* first = m.addMesh();

  auto mesh = std::make_unique<Mesh>();
  Mesh* raw = mesh.get();
  EXPECT_TRUE(m.setMesh(0, std::move(mesh)));
  EXPECT_EQ(m.mesh(0), raw);
  EXPECT_NE(m.mesh(0), first);
  EXPECT_EQ(m.meshCount(), 1u);

  EXPECT_FALSE(m.setMesh(1, std::make_unique<Mesh>()));
  EXPECT_FALSE(m.setMesh(0, std::unique_ptr<Mesh>()));
  EXPECT_EQ(m.mesh(0), raw);
  EXPECT_EQ(m.meshCount(), 1u);
}

TEST_F(MoleculeTest, moveTransfersCubesAndMeshes)
{
  Molecule a;
  fillCubesAndMeshes(a);
  const Cube* c0 = a.cube(0);
  const Cube* c1 = a.cube(1);
  const Mesh* m0 = a.mesh(0);
  const Mesh* m1 = a.mesh(1);

  Molecule b(std::move(a));
  EXPECT_EQ(b.cube(0), c0);
  EXPECT_EQ(b.cube(1), c1);
  EXPECT_EQ(b.mesh(0), m0);
  EXPECT_EQ(b.mesh(1), m1);
  EXPECT_EQ(a.cubeCount(), 0u);
  EXPECT_EQ(a.meshCount(), 0u);

  Molecule c;
  c = std::move(b);
  EXPECT_EQ(c.cube(0), c0);
  EXPECT_EQ(c.cube(1), c1);
  EXPECT_EQ(c.mesh(0), m0);
  EXPECT_EQ(c.mesh(1), m1);
  EXPECT_EQ(b.cubeCount(), 0u);
  EXPECT_EQ(b.meshCount(), 0u);
}

TEST_F(MoleculeTest, clearCubesResetsActiveIndex)
{
  Molecule m;
  fillCubesAndMeshes(m);
  EXPECT_EQ(m.activeCubeIndex(), 1u);
  m.clearCubes();
  EXPECT_EQ(m.cubeCount(), 0u);
  EXPECT_EQ(m.activeCubeIndex(), 0u);
  EXPECT_EQ(m.activeCube(), nullptr);
}

TEST_F(MoleculeTest, sharedCubeSurvivesClearAndReplace)
{
  Molecule m;
  fillCubesAndMeshes(m);
  const Cube* raw = m.cube(1);
  std::shared_ptr<const Cube> handle = m.sharedCube(1);
  ASSERT_EQ(handle.get(), raw);
  EXPECT_EQ(m.sharedCube(2), nullptr);
  EXPECT_EQ(m.sharedCube(Avogadro::MaxIndex), nullptr);

  // Replaced in place: the handle still holds the old cube and its data.
  EXPECT_TRUE(m.setCube(1, std::make_unique<Cube>()));
  EXPECT_NE(m.cube(1), raw);
  EXPECT_EQ(handle->dimensions(), Vector3i(3, 2, 2));
  EXPECT_EQ(handle->data()->front(), 2.0f);

  // Cleared: still alive, and a handle taken before the clear outlives it.
  std::shared_ptr<const Cube> first = m.sharedCube(0);
  m.clearCubes();
  EXPECT_EQ(m.sharedCube(0), nullptr);
  ASSERT_NE(first, nullptr);
  EXPECT_EQ(first->dimensions(), Vector3i(2, 2, 2));
  EXPECT_EQ(first->data()->front(), 1.0f);
  EXPECT_EQ(handle->data()->size(), 12u);
}

TEST_F(MoleculeTest, sharedMeshSurvivesClearAndReplace)
{
  Molecule m;
  fillCubesAndMeshes(m);
  const Mesh* raw = m.mesh(1);
  std::shared_ptr<const Mesh> handle = m.sharedMesh(1);
  ASSERT_EQ(handle.get(), raw);
  EXPECT_EQ(m.sharedMesh(2), nullptr);
  EXPECT_EQ(m.sharedMesh(Avogadro::MaxIndex), nullptr);

  EXPECT_TRUE(m.setMesh(1, std::make_unique<Mesh>()));
  EXPECT_NE(m.mesh(1), raw);
  EXPECT_EQ(handle->numVertices(), 4u);

  std::shared_ptr<const Mesh> first = m.sharedMesh(0);
  m.clearMeshes();
  EXPECT_EQ(m.sharedMesh(0), nullptr);
  ASSERT_NE(first, nullptr);
  EXPECT_EQ(first->numVertices(), 3u);
  EXPECT_EQ(handle->numVertices(), 4u);
}

TEST_F(MoleculeTest, sharedHandlesFromConstMolecule)
{
  Molecule m;
  fillCubesAndMeshes(m);
  const Molecule& cm = m;
  std::shared_ptr<const Cube> cube = cm.sharedCube(0);
  std::shared_ptr<const Mesh> mesh = cm.sharedMesh(1);
  EXPECT_EQ(cube.get(), cm.cube(0));
  EXPECT_EQ(mesh.get(), cm.mesh(1));

  // The handles keep the objects alive past the molecule itself.
  auto owner = std::make_unique<Molecule>(m);
  cube = static_cast<const Molecule&>(*owner).sharedCube(1);
  mesh = static_cast<const Molecule&>(*owner).sharedMesh(0);
  owner.reset();
  ASSERT_NE(cube, nullptr);
  ASSERT_NE(mesh, nullptr);
  EXPECT_EQ(cube->data()->front(), 2.0f);
  EXPECT_EQ(mesh->numVertices(), 3u);

  const Molecule empty;
  EXPECT_EQ(empty.sharedCube(0), nullptr);
  EXPECT_EQ(empty.sharedMesh(0), nullptr);
}

namespace {
using Avogadro::Core::BasisSet;
using Avogadro::Core::GaussianSet;

// Three atoms with two coordinate sets, and a two-function Gaussian basis set
// whose MO set has one matrix per coordinate set.
void fillBasisSet(Molecule& m)
{
  for (int i = 0; i < 3; ++i)
    m.addAtom(6);
  Array<Vector3> first(3, Vector3::Zero());
  Array<Vector3> second(3, Vector3(1.0, 2.0, 3.0));
  m.setCoordinate3d(first, 0);
  m.setCoordinate3d(second, 1);
  m.setCoordinate3d(0);

  auto* basis = new GaussianSet;
  basis->setMolecule(&m);
  basis->addBasis(0, GaussianSet::S);
  basis->addBasis(2, GaussianSet::S);
  const std::vector<double> identity = { 1.0, 0.0, 0.0, 1.0 };
  const std::vector<double> swapped = { 0.0, 1.0, 1.0, 0.0 };
  basis->setMolecularOrbitals(identity);
  for (auto type : { BasisSet::Alpha, BasisSet::Beta }) {
    basis->setMolecularOrbitals(identity, type, 0);
    basis->setMolecularOrbitals(swapped, type, 1);
  }
  m.setBasisSet(basis);
}

const GaussianSet* constGaussian(const Molecule& m)
{
  return dynamic_cast<const GaussianSet*>(m.basisSet());
}

GaussianSet* mutableGaussian(Molecule& m)
{
  return dynamic_cast<GaussianSet*>(m.basisSet());
}
} // namespace

TEST_F(MoleculeTest, copySharesBasisSetAndMutableAccessDetaches)
{
  Molecule a;
  fillBasisSet(a);
  const GaussianSet* shared = constGaussian(a);
  ASSERT_NE(shared, nullptr);

  Molecule b(a);
  EXPECT_EQ(constGaussian(b), shared);

  GaussianSet* mine = mutableGaussian(b);
  ASSERT_NE(mine, nullptr);
  EXPECT_NE(mine, shared);
  EXPECT_EQ(mine->molecule(), &b);
  EXPECT_EQ(constGaussian(a), shared);
  EXPECT_EQ(shared->molecule(), &a);

  // Stepping b's MO set changes b's matrix and b's geometry, not a's.
  ASSERT_TRUE(mine->setActiveSetStep(1));
  EXPECT_DOUBLE_EQ(mine->moMatrix()(0, 0), 0.0);
  EXPECT_DOUBLE_EQ(shared->moMatrix()(0, 0), 1.0);
  EXPECT_EQ(b.atomPosition3d(0), Vector3(1.0, 2.0, 3.0));
  EXPECT_EQ(a.atomPosition3d(0), Vector3::Zero());

  // b is now the sole owner of its copy, and a of the original.
  EXPECT_EQ(mutableGaussian(b), mine);
  EXPECT_EQ(mutableGaussian(a), shared);
}

TEST_F(MoleculeTest, copyAssignAndReadPropertiesShareBasisSet)
{
  Molecule a;
  fillBasisSet(a);
  const BasisSet* shared = std::as_const(a).basisSet();

  Molecule assigned;
  assigned.setBasisSet(new GaussianSet);
  assigned = a;
  EXPECT_EQ(std::as_const(assigned).basisSet(), shared);

  Molecule read;
  read.readProperties(a);
  EXPECT_EQ(std::as_const(read).basisSet(), shared);

  // Each writer detaches only its own side.
  EXPECT_NE(assigned.basisSet(), shared);
  EXPECT_NE(read.basisSet(), shared);
  EXPECT_NE(std::as_const(read).basisSet(), std::as_const(assigned).basisSet());
  EXPECT_EQ(std::as_const(a).basisSet(), shared);
}

// The source of a copy can go away while the copy still shares (and then
// solely owns) the basis set. Its molecule() would dangle; the mutable
// accessor has to repoint it before anything dereferences it.
TEST_F(MoleculeTest, basisSetBackPointerSurvivesTheSourceGoingAway)
{
  Molecule assigned;
  {
    Molecule temporary;
    fillBasisSet(temporary);
    assigned = temporary;
  }
  GaussianSet* basis = mutableGaussian(assigned);
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->molecule(), &assigned);
  EXPECT_TRUE(basis->setActiveSetStep(1));
  EXPECT_EQ(assigned.atomPosition3d(0), Vector3(1.0, 2.0, 3.0));

  auto source = std::make_unique<Molecule>();
  fillBasisSet(*source);
  Molecule copied(*source);
  source.reset();
  basis = mutableGaussian(copied);
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->molecule(), &copied);
  EXPECT_TRUE(basis->setActiveSetStep(1));
  EXPECT_EQ(copied.atomPosition3d(0), Vector3(1.0, 2.0, 3.0));
}

TEST_F(MoleculeTest, basisSetSoleOwnerDoesNotDetach)
{
  Molecule a;
  fillBasisSet(a);
  const BasisSet* own = std::as_const(a).basisSet();
  EXPECT_EQ(a.basisSet(), own);
  EXPECT_EQ(a.basisSet(), own);

  {
    Molecule b(a);
    EXPECT_NE(b.basisSet(), own);
  }
  EXPECT_EQ(a.basisSet(), own);
}

TEST_F(MoleculeTest, sharedBasisSetHandleMakesNextMutableAccessDetach)
{
  Molecule a;
  fillBasisSet(a);
  std::shared_ptr<const BasisSet> handle = a.sharedBasisSet();
  // Taking a handle never detaches.
  EXPECT_EQ(std::as_const(a).basisSet(), handle.get());

  GaussianSet* mine = mutableGaussian(a);
  ASSERT_NE(mine, nullptr);
  EXPECT_NE(mine, handle.get());
  ASSERT_TRUE(mine->setActiveSetStep(1));
  const auto* held = dynamic_cast<const GaussianSet*>(handle.get());
  ASSERT_NE(held, nullptr);
  EXPECT_DOUBLE_EQ(held->moMatrix()(0, 0), 1.0);
  EXPECT_DOUBLE_EQ(mine->moMatrix()(0, 0), 0.0);

  // The handle keeps the old basis set alive past its molecule.
  auto owner = std::make_unique<Molecule>(a);
  handle = std::as_const(*owner).sharedBasisSet();
  owner.reset();
  ASSERT_NE(handle, nullptr);
  EXPECT_EQ(handle->molecularOrbitalCount(), 2u);

  const Molecule empty;
  EXPECT_EQ(empty.sharedBasisSet(), nullptr);
}

TEST_F(MoleculeTest, swapAtomDetachesASharedBasisSet)
{
  Molecule a;
  fillBasisSet(a);
  Molecule b(a);
  b.swapAtom(0, 2);

  const std::vector<unsigned int> original = { 0, 2 };
  const std::vector<unsigned int> swappedIndices = { 2, 0 };
  EXPECT_EQ(constGaussian(a)->atomIndices(), original);
  EXPECT_EQ(constGaussian(b)->atomIndices(), swappedIndices);
  EXPECT_NE(constGaussian(a), constGaussian(b));
}

TEST_F(MoleculeTest, copiesShareBasisSetWithoutCloning)
{
  ASSERT_EQ(CountingBasisSet::liveCount, 0);
  {
    Molecule a;
    a.setBasisSet(new CountingBasisSet);
    Molecule b(a);
    Molecule c;
    c = b;
    EXPECT_EQ(CountingBasisSet::liveCount, 1);
    ASSERT_NE(c.basisSet(), nullptr);
    EXPECT_EQ(CountingBasisSet::liveCount, 2);
  }
  EXPECT_EQ(CountingBasisSet::liveCount, 0);
}

namespace {
// Every bond must be listed once at each of its atoms, and removing atoms
// must terminate.
void expectBondsConsistent(const Molecule& mol)
{
  size_t total = 0;
  for (Index a = 0; a < mol.atomCount(); ++a)
    total += mol.graph().edges(a).size();
  EXPECT_EQ(total, 2 * static_cast<size_t>(mol.bondCount()));
  for (Index b = 0; b < mol.bondCount(); ++b) {
    const auto pair = mol.bondPair(b);
    // (removeAtom() renumbers atoms without re-sorting pairs, so the order of
    // an endpoint pair is not checked here.)
    for (Index atom : { pair.first, pair.second }) {
      const auto edges = mol.graph().edges(atom);
      EXPECT_NE(std::find(edges.begin(), edges.end(), b), edges.end());
    }
  }
}
} // namespace

TEST_F(MoleculeTest, setBondPairThenRemoveAtom)
{
  Molecule mol;
  for (int i = 0; i < 6; ++i)
    mol.addAtom(i == 0 ? 6 : 1);
  mol.addBond(0, 1, 1); // 0
  mol.addBond(0, 2, 2); // 1
  mol.addBond(0, 3, 1); // 2
  mol.addBond(0, 4, 1); // 3
  mol.addBond(4, 5, 3); // 4

  // Move bond 3 (0-4) to 1-5; atom 0 and 4 both keep other bonds.
  ASSERT_TRUE(mol.setBondPair(3, Molecule::makeBondPair(5, 1)));
  EXPECT_EQ(mol.bondPair(3), Molecule::makeBondPair(1, 5));
  EXPECT_EQ(mol.bondOrder(3), 1);
  EXPECT_EQ(mol.bondOrder(4), 3);
  EXPECT_EQ(mol.bondCount(), 5);
  expectBondsConsistent(mol);
  EXPECT_EQ(mol.graph().edges(0).size(), 3u);
  EXPECT_EQ(mol.graph().edges(4).size(), 1u);

  // The old code lost incidence entries and this never returned.
  ASSERT_TRUE(mol.removeAtom(0));
  EXPECT_EQ(mol.bondCount(), 2);
  expectBondsConsistent(mol);
}

TEST_F(MoleculeTest, setBondPairRefusesInvalid)
{
  Molecule mol;
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6);
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 2);

  EXPECT_FALSE(mol.setBondPair(5, Molecule::makeBondPair(0, 3)));
  EXPECT_FALSE(mol.setBondPair(0, Molecule::makeBondPair(0, 9)));
  EXPECT_FALSE(mol.setBondPair(0, Molecule::makeBondPair(2, 2)));
  EXPECT_FALSE(mol.setBondPair(0, Molecule::makeBondPair(1, 2)));
  EXPECT_EQ(mol.bondPair(0), Molecule::makeBondPair(0, 1));
  EXPECT_EQ(mol.bondPair(1), Molecule::makeBondPair(1, 2));
  EXPECT_TRUE(mol.setBondPair(0, Molecule::makeBondPair(1, 0)));
  expectBondsConsistent(mol);
}

TEST_F(MoleculeTest, setBondPairsPermutationAndRefusal)
{
  Molecule mol;
  for (int i = 0; i < 4; ++i)
    mol.addAtom(6);
  mol.addBond(0, 1, 1);
  mol.addBond(1, 2, 2);
  mol.addBond(2, 3, 3);

  // A rotation of the existing pairs is valid as a whole even though each
  // single edit would momentarily duplicate a bond.
  Array<std::pair<Index, Index>> rotated;
  rotated.push_back(Molecule::makeBondPair(1, 2));
  rotated.push_back(Molecule::makeBondPair(3, 2));
  rotated.push_back(Molecule::makeBondPair(0, 1));
  ASSERT_TRUE(mol.setBondPairs(rotated));
  EXPECT_EQ(mol.bondPair(0), Molecule::makeBondPair(1, 2));
  EXPECT_EQ(mol.bondPair(1), Molecule::makeBondPair(2, 3));
  EXPECT_EQ(mol.bondPair(2), Molecule::makeBondPair(0, 1));
  EXPECT_EQ(mol.bondOrder(0), 1);
  EXPECT_EQ(mol.bondOrder(1), 2);
  EXPECT_EQ(mol.bondOrder(2), 3);
  expectBondsConsistent(mol);
  EXPECT_EQ(mol.graph().connectedComponents().size(), 1u);

  // Refused sets leave everything untouched.
  const Array<std::pair<Index, Index>> before(mol.bondPairs());
  Array<std::pair<Index, Index>> dup(before);
  dup[0] = dup[1];
  EXPECT_FALSE(mol.setBondPairs(dup));
  Array<std::pair<Index, Index>> bad(before);
  bad[2] = Molecule::makeBondPair(0, 7);
  EXPECT_FALSE(mol.setBondPairs(bad));
  Array<std::pair<Index, Index>> loop(before);
  loop[1] = std::make_pair(Index(2), Index(2));
  EXPECT_FALSE(mol.setBondPairs(loop));
  Array<std::pair<Index, Index>> wrongSize;
  wrongSize.push_back(before[0]);
  EXPECT_FALSE(mol.setBondPairs(wrongSize));
  EXPECT_TRUE(std::equal(before.begin(), before.end(), mol.bondPairs().begin(),
                         mol.bondPairs().end()));
  expectBondsConsistent(mol);
  ASSERT_TRUE(mol.removeAtom(1));
  expectBondsConsistent(mol);
}

// ---------------------------------------------------------------------------
// Residues follow their atoms on removal (plan section 4.6): removing an atom
// removes every residue that names it, whole, and keeps the order of the
// others; the residues that name the last atom follow it into the hole.
// ---------------------------------------------------------------------------

namespace {

// Adds residue "name" with the named atoms, in the order the names are given.
void addNamedResidue(Molecule& mol, const std::string& name,
                     const std::vector<std::pair<std::string, Index>>& atoms)
{
  std::string resName = name;
  Index number = mol.residueCount() + 1;
  char chain = 'A';
  Avogadro::Core::Residue& residue = mol.addResidue(resName, number, chain);
  for (const auto& atom : atoms)
    residue.addResidueAtom(atom.first, mol.atom(atom.second));
}

// Five atoms (atomic numbers 1-5, so each is recognizable), then residues
// R1 = {N: 0, CA: 1}, R2 = {N: 2, CA: 3}, R3 = {N: 4}, each with a label and
// a custom property; atom 4 is the last atom.
void buildThreeResidues(Molecule& mol)
{
  for (unsigned char z = 1; z <= 5; ++z)
    mol.addAtom(z);
  addNamedResidue(mol, "R1", { { "N", 0 }, { "CA", 1 } });
  addNamedResidue(mol, "R2", { { "N", 2 }, { "CA", 3 } });
  addNamedResidue(mol, "R3", { { "N", 4 } });
  for (Index r = 0; r < 3; ++r) {
    mol.setResidueLabel(r, "label" + std::to_string(r + 1));
    mol.residueProperties().setDouble("value", r, 10.0 * (r + 1));
  }
}

std::vector<std::string> residueNames(const Molecule& mol)
{
  std::vector<std::string> names;
  for (Index r = 0; r < mol.residueCount(); ++r)
    names.push_back(mol.residue(r).residueName());
  return names;
}

// The atomic number of the atom a residue calls @p name, 0 if it has none.
int atomicNumberOf(const Molecule& mol, Index residue, const char* name)
{
  return mol.atom(mol.residue(residue).atomIndexByName(name)).atomicNumber();
}

} // namespace

TEST(MoleculeResidueTest, removeResidueKeepsTheOrder)
{
  Molecule mol;
  buildThreeResidues(mol);

  EXPECT_FALSE(mol.removeResidue(3));
  EXPECT_FALSE(mol.removeResidue(Avogadro::MaxIndex));
  EXPECT_EQ(mol.residueCount(), 3u);

  ASSERT_TRUE(mol.removeResidue(1));
  EXPECT_EQ(residueNames(mol), (std::vector<std::string>{ "R1", "R3" }));
  EXPECT_EQ(mol.residueLabel(0), "label1");
  EXPECT_EQ(mol.residueLabel(1), "label3");
  EXPECT_EQ(mol.residueProperties().getDouble("value", 0), 10.0);
  EXPECT_EQ(mol.residueProperties().getDouble("value", 1), 30.0);
  EXPECT_FALSE(mol.residueProperties().getDouble("value", 2).has_value());
  // The atoms stay, in no residue.
  EXPECT_EQ(mol.atomCount(), 5u);

  ASSERT_TRUE(mol.removeResidue(1));
  ASSERT_TRUE(mol.removeResidue(0));
  EXPECT_EQ(mol.residueCount(), 0u);
  EXPECT_FALSE(mol.removeResidue(0));
}

TEST(MoleculeResidueTest, removeResidueWithShortLabelsAndProperties)
{
  // Only the first residue has a label and a property.
  Molecule mol;
  for (unsigned char z = 1; z <= 3; ++z)
    mol.addAtom(z);
  addNamedResidue(mol, "R1", { { "N", 0 } });
  addNamedResidue(mol, "R2", { { "N", 1 } });
  addNamedResidue(mol, "R3", { { "N", 2 } });
  mol.setResidueLabel(0, "first");
  mol.residueProperties().setDouble("value", 0, 1.0);

  ASSERT_TRUE(mol.removeResidue(2));
  EXPECT_EQ(mol.residueLabel(0), "first");
  ASSERT_TRUE(mol.removeResidue(1));
  EXPECT_EQ(mol.residueLabel(0), "first");
  EXPECT_EQ(mol.residueProperties().getDouble("value", 0), 1.0);
  ASSERT_TRUE(mol.removeResidue(0));
  EXPECT_EQ(mol.residueLabel(0), "");
  EXPECT_FALSE(mol.residueProperties().getDouble("value", 0).has_value());
}

TEST(MoleculeResidueTest, removeAtomInAMiddleResidueRemovesThatResidue)
{
  Molecule mol;
  buildThreeResidues(mol);

  // Atom 3 (CA of R2) goes; the last atom (4, in R3) moves into index 3.
  ASSERT_TRUE(mol.removeAtom(3));
  EXPECT_EQ(mol.atomCount(), 4u);
  EXPECT_EQ(residueNames(mol), (std::vector<std::string>{ "R1", "R3" }));
  EXPECT_EQ(mol.residueLabel(0), "label1");
  EXPECT_EQ(mol.residueLabel(1), "label3");
  EXPECT_EQ(mol.residueProperties().getDouble("value", 0), 10.0);
  EXPECT_EQ(mol.residueProperties().getDouble("value", 1), 30.0);

  // R1 is untouched.
  EXPECT_EQ(mol.residue(0).atomIndices(), (std::vector<Index>{ 0, 1 }));
  EXPECT_EQ(atomicNumberOf(mol, 0, "N"), 1);
  EXPECT_EQ(atomicNumberOf(mol, 0, "CA"), 2);
  // R3 followed its atom (atomic number 5) into the hole.
  EXPECT_EQ(mol.residue(1).atomIndexByName("N"), 3u);
  EXPECT_EQ(atomicNumberOf(mol, 1, "N"), 5);
  // R2's other atom (atomic number 3, index 2) is still there, in no residue.
  EXPECT_EQ(mol.atomicNumber(2), 3);
  for (Index r = 0; r < mol.residueCount(); ++r)
    EXPECT_FALSE(mol.residue(r).hasAtomByIndex(2));
  // Every proxy still belongs to this molecule.
  for (Index r = 0; r < mol.residueCount(); ++r) {
    for (Index i : mol.residue(r).atomIndices())
      EXPECT_EQ(mol.atom(i).molecule(), &mol);
  }
}

TEST(MoleculeResidueTest, removeTheLastAtomWhenItIsInAResidue)
{
  Molecule mol;
  buildThreeResidues(mol);

  ASSERT_TRUE(mol.removeAtom(4));
  EXPECT_EQ(mol.atomCount(), 4u);
  EXPECT_EQ(residueNames(mol), (std::vector<std::string>{ "R1", "R2" }));
  EXPECT_EQ(mol.residueLabel(1), "label2");
  EXPECT_EQ(mol.residueProperties().getDouble("value", 1), 20.0);
  EXPECT_EQ(mol.residue(1).atomIndices(), (std::vector<Index>{ 2, 3 }));
  EXPECT_EQ(atomicNumberOf(mol, 1, "CA"), 4);
}

TEST(MoleculeResidueTest, removeAnAtomInTwoResiduesRemovesBoth)
{
  Molecule mol;
  buildThreeResidues(mol);
  // Atom 1 is also named by R3.
  std::string name = "R4";
  Index number = 4;
  char chain = 'A';
  mol.addResidue(name, number, chain).addResidueAtom("X", mol.atom(1));
  mol.residue(2).addResidueAtom("Y", mol.atom(1));
  mol.setResidueLabel(3, "label4");

  ASSERT_TRUE(mol.removeAtom(1));
  // R1, R3 and R4 name atom 1; only R2 is left.
  EXPECT_EQ(residueNames(mol), (std::vector<std::string>{ "R2" }));
  EXPECT_EQ(mol.residueLabel(0), "label2");
  EXPECT_EQ(mol.residueProperties().getDouble("value", 0), 20.0);
  // The last atom (index 4) moved to 1; R2 named atoms 2 and 3 only.
  EXPECT_EQ(mol.residue(0).atomIndices(), (std::vector<Index>{ 2, 3 }));
}

TEST(MoleculeResidueTest, removeAnAtomInNoResidueRepointsTheLastAtom)
{
  Molecule mol;
  for (unsigned char z = 1; z <= 4; ++z)
    mol.addAtom(z);
  // Atom 0 belongs to no residue; atom 3, the last, belongs to R1.
  addNamedResidue(mol, "R1", { { "A", 3 }, { "B", 2 } });
  mol.setResidueLabel(0, "keep");

  ASSERT_TRUE(mol.removeAtom(0));
  ASSERT_EQ(mol.residueCount(), 1u);
  EXPECT_EQ(mol.residueLabel(0), "keep");
  EXPECT_EQ(mol.residue(0).atomIndexByName("A"), 0u);
  EXPECT_EQ(mol.residue(0).atomIndexByName("B"), 2u);
  EXPECT_EQ(atomicNumberOf(mol, 0, "A"), 4);
  EXPECT_EQ(atomicNumberOf(mol, 0, "B"), 3);

  // And the last atom, in no residue: nothing moves.
  ASSERT_TRUE(mol.removeAtom(2));
  ASSERT_EQ(mol.residueCount(), 0u);
}

TEST(MoleculeResidueTest, removeAnAtomIsRefusedOutOfRangeAndChangesNothing)
{
  Molecule mol;
  buildThreeResidues(mol);
  EXPECT_FALSE(mol.removeAtom(5));
  EXPECT_FALSE(mol.removeAtom(Avogadro::MaxIndex));
  EXPECT_EQ(mol.residueCount(), 3u);
  EXPECT_EQ(mol.residueLabel(2), "label3");
}

TEST(MoleculeResidueTest, removeAtomOnACopyLeavesTheOriginalResidues)
{
  // The residue array is shared copy-on-write with a copy.
  Molecule original;
  buildThreeResidues(original);
  Molecule copy(original);

  ASSERT_TRUE(copy.removeAtom(0));
  EXPECT_EQ(residueNames(copy), (std::vector<std::string>{ "R2", "R3" }));
  EXPECT_EQ(copy.residue(1).atomIndexByName("N"), 0u);

  EXPECT_EQ(residueNames(original),
            (std::vector<std::string>{ "R1", "R2", "R3" }));
  EXPECT_EQ(original.residue(2).atomIndexByName("N"), 4u);
  EXPECT_EQ(original.residueLabel(0), "label1");
  EXPECT_EQ(original.atom(4).molecule(), &original);
  EXPECT_EQ(copy.atom(0).molecule(), &copy);
}

TEST(MoleculeResidueTest, insertResidueUndoesRemoveResidue)
{
  Molecule mol;
  buildThreeResidues(mol);
  const Avogadro::Core::Residue saved = mol.residue(1);
  const auto properties = mol.residueProperties().slice(1, 3);

  ASSERT_TRUE(mol.removeResidue(1));
  EXPECT_FALSE(mol.insertResidue(3, saved));
  ASSERT_TRUE(mol.insertResidue(1, saved, "label2", properties));

  EXPECT_EQ(residueNames(mol), (std::vector<std::string>{ "R1", "R2", "R3" }));
  for (Index r = 0; r < 3; ++r) {
    EXPECT_EQ(mol.residueLabel(r), "label" + std::to_string(r + 1));
    EXPECT_EQ(mol.residueProperties().getDouble("value", r),
              10.0 * static_cast<double>(r + 1));
  }
  EXPECT_EQ(mol.residue(1).atomIndices(), (std::vector<Index>{ 2, 3 }));
  // Insert at the end is allowed.
  EXPECT_TRUE(mol.insertResidue(3, saved));
  EXPECT_EQ(mol.residueCount(), 4u);
  EXPECT_EQ(mol.residueLabel(3), "");
}

TEST(MoleculeResidueTest, insertResidueWithDefaultPropertiesKeepsAlignment)
{
  Molecule mol;
  buildThreeResidues(mol);
  for (Index r = 0; r < 3; ++r) {
    mol.residueProperties().setInt("count", r, static_cast<int>(r + 1));
    mol.residueProperties().setString("tag", r, "t" + std::to_string(r + 1));
  }
  const Avogadro::Core::Residue added = mol.residue(0);

  // No saved properties: the new residue has none, the others keep theirs.
  ASSERT_TRUE(mol.insertResidue(1, added));

  ASSERT_EQ(mol.residueCount(), 4u);
  const auto& props = mol.residueProperties();
  EXPECT_FALSE(props.getDouble("value", 1).has_value());
  EXPECT_FALSE(props.getInt("count", 1).has_value());
  EXPECT_FALSE(props.getString("tag", 1).has_value());
  const Index original[] = { 0, 2, 3 };
  for (Index r = 0; r < 3; ++r) {
    const Index now = original[r];
    EXPECT_EQ(props.getDouble("value", now), 10.0 * (r + 1));
    EXPECT_EQ(props.getInt("count", now), static_cast<int>(r + 1));
    EXPECT_EQ(props.getString("tag", now), "t" + std::to_string(r + 1));
    EXPECT_EQ(mol.residueLabel(now), "label" + std::to_string(r + 1));
  }
}

TEST_F(MoleculeTest, hasDisorder)
{
  Molecule molecule;
  molecule.addAtom(6);
  molecule.addAtom(8);
  EXPECT_FALSE(molecule.hasDisorder());
  ASSERT_TRUE(molecule.setDisorder(1, "A", "1"));
  EXPECT_TRUE(molecule.hasDisorder());
  molecule.setDisorders(Array<std::string>(), Array<std::string>());
  EXPECT_FALSE(molecule.hasDisorder());
}

TEST_F(MoleculeTest, copySiteProperties)
{
  Molecule source;
  source.addAtom(6);
  source.addAtom(8);
  source.setOccupancy(1, 0.5);
  source.setDisorder(1, "A", "2");

  Molecule dest;
  dest.addAtom(1);
  dest.addAtom(1);
  dest.copySiteProperties(0, source, 1);
  EXPECT_DOUBLE_EQ(dest.occupancy(0), 0.5);
  EXPECT_DOUBLE_EQ(dest.occupancy(1), 1.0);
  EXPECT_EQ(dest.disorderAssembly(0), "A");
  EXPECT_EQ(dest.disorderGroup(0), "2");
  EXPECT_EQ(dest.disorderGroup(1), "");

  // copying within one molecule
  dest.addAtom(1);
  dest.copySiteProperties(2, dest, 0);
  EXPECT_DOUBLE_EQ(dest.occupancy(2), 0.5);
  EXPECT_EQ(dest.disorderGroup(2), "2");

  // a source with neither does not give the destination either
  Molecule plain;
  plain.addAtom(6);
  Molecule other;
  other.addAtom(6);
  other.copySiteProperties(0, plain, 0);
  EXPECT_TRUE(other.occupancies().empty());
  EXPECT_FALSE(other.hasDisorder());
  EXPECT_TRUE(other.formalCharges().empty());
  EXPECT_TRUE(other.isotopes().empty());
}

TEST_F(MoleculeTest, copySitePropertiesChargeAndIsotope)
{
  Molecule source;
  source.addAtom(6);
  source.addAtom(8);
  source.setFormalCharge(1, -1);
  source.setIsotope(1, 18);

  Molecule dest;
  dest.addAtom(8);
  dest.copySiteProperties(0, source, 1);
  EXPECT_EQ(dest.formalCharge(0), -1);
  EXPECT_EQ(dest.isotope(0), 18);

  // copying within one molecule
  dest.addAtom(8);
  dest.copySiteProperties(1, dest, 0);
  EXPECT_EQ(dest.formalCharge(1), -1);
  EXPECT_EQ(dest.isotope(1), 18);
}

namespace {

// Methane with the carbon as atom 0, shifted by @a offset. C-H = 1.09 A.
Molecule methane(const Vector3& offset)
{
  Molecule mol;
  const double d = 1.09 / std::sqrt(3.0);
  mol.addAtom(6).setPosition3d(offset);
  mol.addAtom(1).setPosition3d(offset + Vector3(d, d, d));
  mol.addAtom(1).setPosition3d(offset + Vector3(d, -d, -d));
  mol.addAtom(1).setPosition3d(offset + Vector3(-d, d, -d));
  mol.addAtom(1).setPosition3d(offset + Vector3(-d, -d, d));
  return mol;
}

} // namespace

TEST_F(MoleculeTest, radiusIsFarthestAtomFromCenter)
{
  // The center of geometry is the carbon, so atom 0 is at distance 0 but the
  // radius is the C-H distance.
  Molecule mol = methane(Vector3(0.0, 0.0, 0.0));
  EXPECT_NEAR(mol.radius(), 1.09, 1.0e-12);

  // Translation does not change it.
  Molecule shifted = methane(Vector3(5.0, -3.0, 2.0));
  EXPECT_NEAR(shifted.radius(), 1.09, 1.0e-12);
}

TEST_F(MoleculeTest, radiusDegenerateCases)
{
  Molecule empty;
  EXPECT_EQ(empty.radius(), 0.0);

  Molecule single;
  single.addAtom(6).setPosition3d(Vector3(1.0, 2.0, 3.0));
  EXPECT_EQ(single.radius(), 0.0);

  // Two atoms 2 A apart: the center is the midpoint, so the radius is 1.
  Molecule pair;
  pair.addAtom(1).setPosition3d(Vector3(0.0, 0.0, 0.0));
  pair.addAtom(1).setPosition3d(Vector3(2.0, 0.0, 0.0));
  EXPECT_NEAR(pair.radius(), 1.0, 1.0e-12);
}

TEST_F(MoleculeTest, centersOfEmptyMolecule)
{
  Molecule empty;
  EXPECT_EQ(empty.centerOfGeometry(), Vector3::Zero());
  EXPECT_EQ(empty.centerOfMass(), Vector3::Zero());
}

TEST_F(MoleculeTest, centerOfMassOfDummyAtomsOnly)
{
  // Dummy atoms (Z = 0) have no mass; the center of mass falls back to the
  // center of geometry instead of dividing by zero.
  Molecule mol;
  mol.addAtom(0).setPosition3d(Vector3(0.0, 0.0, 0.0));
  mol.addAtom(0).setPosition3d(Vector3(2.0, 4.0, 6.0));
  const Vector3 com = mol.centerOfMass();
  EXPECT_TRUE(std::isfinite(com.x()));
  EXPECT_TRUE(std::isfinite(com.y()));
  EXPECT_TRUE(std::isfinite(com.z()));
  EXPECT_EQ(com, Vector3(1.0, 2.0, 3.0));
}

TEST_F(MoleculeTest, bestFitPlaneWithFewPoints)
{
  // Fewer than three points used to hit an assert (and, with NDEBUG, read
  // the wrong singular vector). Now: centroid plus a unit normal.
  Array<Vector3> none;
  auto p0 = Molecule::bestFitPlane(none);
  EXPECT_EQ(p0.first, Vector3::Zero());
  EXPECT_NEAR(p0.second.norm(), 1.0, 1.0e-12);

  Array<Vector3> one;
  one.push_back(Vector3(1.0, 2.0, 3.0));
  auto p1 = Molecule::bestFitPlane(one);
  EXPECT_EQ(p1.first, Vector3(1.0, 2.0, 3.0));
  EXPECT_NEAR(p1.second.norm(), 1.0, 1.0e-12);

  Array<Vector3> two;
  two.push_back(Vector3(0.0, 0.0, 0.0));
  two.push_back(Vector3(2.0, 0.0, 0.0));
  auto p2 = Molecule::bestFitPlane(two);
  EXPECT_EQ(p2.first, Vector3(1.0, 0.0, 0.0));
  EXPECT_NEAR(p2.second.norm(), 1.0, 1.0e-12);
  // The normal is perpendicular to the line through the two points.
  EXPECT_NEAR(p2.second.dot(Vector3(1.0, 0.0, 0.0)), 0.0, 1.0e-12);

  // Coincident points have no direction; still a finite unit normal.
  Array<Vector3> same;
  same.push_back(Vector3(1.0, 1.0, 1.0));
  same.push_back(Vector3(1.0, 1.0, 1.0));
  EXPECT_NEAR(Molecule::bestFitPlane(same).second.norm(), 1.0, 1.0e-12);

  // Molecule overloads on empty and one-atom molecules.
  Molecule empty;
  EXPECT_NEAR(empty.bestFitPlane().second.norm(), 1.0, 1.0e-12);
}
