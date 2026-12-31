/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/array.h>
#include <avogadro/core/conformerquantity.h>
#include <avogadro/core/constraint.h>
#include <avogadro/core/elements.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/unitcell.h>
#include <avogadro/core/vector.h>

#include <algorithm>
#include <cmath>
#include <limits>

using Avogadro::Index;
using Avogadro::Matrix3;
using Avogadro::MaxIndex;
using Avogadro::Vector3;
using Avogadro::Core::Array;
using Avogadro::Core::atomFluctuations;
using Avogadro::Core::conformerAtoms;
using Avogadro::Core::ConformerAtomScope;
using Avogadro::Core::ConformerQuantity;
using Avogadro::Core::Constraint;
using Avogadro::Core::Elements;
using Avogadro::Core::Molecule;
using Avogadro::Core::setConformerSelectionOnly;
using Avogadro::Core::UnitCell;
using Type = ConformerQuantity::Type;

namespace {

// Three atoms so that a distance, an angle and a temperature all have
// something to measure, spread over @p sets geometries a fixed step apart.
Molecule trajectory(size_t sets)
{
  Molecule molecule;
  molecule.addAtom(8);
  molecule.addAtom(1);
  molecule.addAtom(1);

  for (size_t i = 0; i < sets; ++i) {
    Array<Vector3> coords;
    coords.push_back(Vector3(0.0, 0.0, 0.0));
    // The O-H distance grows by 0.1 Angstrom per set, so a coordinate column
    // has something that actually changes.
    coords.push_back(Vector3(1.0 + 0.1 * i, 0.0, 0.0));
    coords.push_back(Vector3(0.0, 1.0, 0.0));
    molecule.setCoordinate3d(coords, i);
  }

  return molecule;
}

bool offers(const std::vector<ConformerQuantity>& quantities, Type type)
{
  return std::any_of(quantities.begin(), quantities.end(),
                     [type](const ConformerQuantity& quantity) {
                       return quantity.type() == type;
                     });
}

// A pointer rather than a reference: EXPECT_NE does not stop the test, so a
// missing quantity would have gone on to dereference end(). Callers assert on
// the pointer, which does stop it.
const ConformerQuantity* find(const std::vector<ConformerQuantity>& quantities,
                              Type type)
{
  auto it = std::find_if(quantities.begin(), quantities.end(),
                         [type](const ConformerQuantity& quantity) {
                           return quantity.type() == type;
                         });
  return it == quantities.end() ? nullptr : &*it;
}

// Atoms of the given elements at the given positions, as coordinate set 0.
Molecule structure(const std::vector<unsigned char>& elements,
                   const std::vector<Vector3>& positions)
{
  Molecule molecule;
  Array<Vector3> coords;
  for (size_t i = 0; i < elements.size(); ++i) {
    molecule.addAtom(elements[i]);
    coords.push_back(positions[i]);
  }
  molecule.setAtomPositions3d(coords);
  molecule.setCoordinate3d(coords, 0);
  return molecule;
}

// A cubic cell 10 Angstrom on a side.
void addCell(Molecule& molecule)
{
  molecule.setUnitCell(new UnitCell(Matrix3(Matrix3::Identity() * 10.0)));
}

std::vector<double> gyration(const Molecule& molecule)
{
  return Avogadro::Core::evaluateConformerQuantity(
    molecule, ConformerQuantity(Type::RadiusOfGyration));
}

bool offersGyration(const Molecule& molecule)
{
  return offers(Avogadro::Core::conformerQuantities(molecule),
                Type::RadiusOfGyration);
}

// A two-carbon solute (atoms 0-1), a water (2-4) and a sodium ion (5).
Molecule solvated()
{
  Molecule molecule =
    structure({ 6, 6, 8, 1, 1, 11 },
              { Vector3(1.0, 1.0, 1.0), Vector3(2.5, 1.0, 1.0),
                Vector3(5.0, 5.0, 5.0), Vector3(5.96, 5.0, 5.0),
                Vector3(4.76, 5.93, 5.0), Vector3(8.0, 8.0, 8.0) });
  molecule.addBond(0, 1, 1);
  molecule.addBond(2, 3, 1);
  molecule.addBond(2, 4, 1);
  return molecule;
}

// A rigid motion of @p positions that differs from frame to frame.
Array<Vector3> tumbled(const std::vector<Vector3>& positions, int frame)
{
  const Eigen::AngleAxisd rotation(
    0.9 * frame, Vector3(std::sin(1.0 * frame), 1.0, 0.3 * frame).normalized());
  const Vector3 shift(3.0 * frame, -1.5 * frame, std::cos(2.0 * frame));
  Array<Vector3> moved;
  for (const auto& position : positions)
    moved.push_back(rotation * position + shift);
  return moved;
}

const std::vector<Vector3> bent = { Vector3(0, 0, 0), Vector3(1.5, 0, 0),
                                    Vector3(2.0, 1.4, 0),
                                    Vector3(3.4, 1.5, 0.9) };

std::vector<double> fluctuations(const Molecule& molecule)
{
  return atomFluctuations(molecule, conformerAtoms(molecule));
}

Array<Vector3> array(const std::vector<Vector3>& positions)
{
  Array<Vector3> result;
  for (const auto& position : positions)
    result.push_back(position);
  return result;
}

void selectAtoms(Molecule& molecule, const std::vector<Index>& atoms)
{
  setConformerSelectionOnly(molecule, true);
  for (Index atom : atoms)
    molecule.setAtomSelected(atom, true);
}

std::vector<double> rmsd(const Molecule& molecule)
{
  return Avogadro::Core::evaluateConformerQuantity(
    molecule, ConformerQuantity(Type::Rmsd));
}

void expectStill(const Molecule& molecule)
{
  const auto values = rmsd(molecule);
  ASSERT_EQ(values.size(), molecule.coordinate3dCount());
  for (double value : values)
    EXPECT_NEAR(value, 0.0, 1e-6);
}

} // namespace

TEST(ConformerQuantityTest, onlyShapeMeasuresDependOnTheCountedAtoms)
{
  EXPECT_TRUE(ConformerQuantity(Type::Rmsd).usesConformerAtoms());
  EXPECT_TRUE(ConformerQuantity(Type::RadiusOfGyration).usesConformerAtoms());
  EXPECT_FALSE(ConformerQuantity(Type::Energy).usesConformerAtoms());
  EXPECT_FALSE(ConformerQuantity(Type::Frame).usesConformerAtoms());
}

TEST(ConformerQuantityTest, rmsdDoesNotReflect)
{
  const std::vector<Vector3> chiral = { Vector3(0, 0, 0), Vector3(1, 0, 0),
                                        Vector3(0, 2, 0), Vector3(0, 0, 3) };
  Molecule molecule = structure({ 6, 6, 6, 6 }, chiral);
  std::vector<Vector3> mirrored = chiral;
  for (auto& position : mirrored)
    position.x() = -position.x();
  molecule.setCoordinate3d(array(mirrored), 1);

  EXPECT_GT(rmsd(molecule)[1], 0.3);
}

// Short sets are compared over what both have, and nothing in common is 0.
TEST(ConformerQuantityTest, rmsdOfShortSets)
{
  Molecule molecule = structure({ 6, 6, 8, 1 }, bent);
  molecule.setCoordinate3d(
    array({ bent[0] + Vector3(3, 0, 0), bent[1] + Vector3(3, 0, 0) }), 1);
  molecule.setCoordinate3d(Array<Vector3>(), 2);
  expectStill(molecule);

  // The selected atom is missing from the short set.
  selectAtoms(molecule, { 3 });
  expectStill(molecule);
}

TEST(ConformerQuantityTest, rmsdFollowsTheSelection)
{
  Molecule molecule = structure({ 6, 6, 8, 1 }, bent);
  std::vector<Vector3> moved = bent;
  moved[3] += Vector3(0, 0, 1.0);
  molecule.setCoordinate3d(array(moved), 1);
  EXPECT_GT(rmsd(molecule)[1], 0.1);

  selectAtoms(molecule, { 0, 1, 2 });
  expectStill(molecule);
}

TEST(ConformerQuantityTest, rigidTumblingDoesNotFluctuate)
{
  Molecule molecule = structure({ 6, 6, 8, 1 }, bent);
  for (int i = 1; i < 8; ++i)
    molecule.setCoordinate3d(tumbled(bent, i), i);

  const auto values = fluctuations(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(4));
  for (double value : values)
    EXPECT_NEAR(value, 0.0, 1e-6);
  expectStill(molecule);
}

TEST(ConformerQuantityTest, oneOscillatingAtomInARigidFrame)
{
  // A large rigid lattice, and one atom in the middle moving by +/- 0.2.
  std::vector<Vector3> positions;
  for (int x = -2; x <= 2; ++x)
    for (int y = -2; y <= 2; ++y)
      for (int z = -2; z <= 2; ++z)
        positions.emplace_back(2.0 * x, 2.0 * y, 2.0 * z);
  const Index moving = positions.size();
  positions.emplace_back(1.0, 1.0, 1.0);

  Molecule molecule =
    structure(std::vector<unsigned char>(positions.size(), 6), positions);
  for (int i = 0; i < 4; ++i) {
    std::vector<Vector3> moved = positions;
    moved[moving].x() += (i % 2 == 0) ? 0.2 : -0.2;
    molecule.setCoordinate3d(tumbled(moved, i), i);
  }

  const auto values = fluctuations(molecule);
  ASSERT_EQ(values.size(), positions.size());
  EXPECT_NEAR(values[moving], 0.2, 0.01);
  EXPECT_LT(values[0], 0.01);
}

TEST(ConformerQuantityTest, uncountedAtomsHaveNoFluctuation)
{
  Molecule molecule = structure({ 6, 6, 8, 1 }, bent);
  molecule.setCoordinate3d(tumbled(bent, 1), 1);
  selectAtoms(molecule, { 1, 2 });

  const auto values = fluctuations(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(4));
  EXPECT_TRUE(std::isnan(values[0]));
  EXPECT_NEAR(values[1], 0.0, 1e-6);
  EXPECT_NEAR(values[2], 0.0, 1e-6);
  EXPECT_TRUE(std::isnan(values[3]));
}

TEST(ConformerQuantityTest, soluteSplitAcrossTheCellDoesNotFluctuate)
{
  Molecule molecule = solvated();
  addCell(molecule);
  molecule.addBond(0, 1, 1);
  // The solute straddles the boundary in the second set only.
  Array<Vector3> frame = molecule.coordinate3d(0);
  molecule.setCoordinate3d(frame, 0);
  frame[0] = Vector3(9.6, 1.0, 1.0);
  frame[1] = Vector3(1.1, 1.0, 1.0);
  molecule.setCoordinate3d(frame, 1);

  const auto values = fluctuations(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(6));
  EXPECT_NEAR(values[0], 0.0, 1e-6);
  EXPECT_NEAR(values[1], 0.0, 1e-6);
  EXPECT_TRUE(std::isnan(values[2]));
  expectStill(molecule);
}

TEST(ConformerQuantityTest, crystalWrappingAndDriftDoNotFluctuate)
{
  const std::vector<Vector3> start = { Vector3(0.5, 0.5, 0.5),
                                       Vector3(5.0, 0.5, 2.0),
                                       Vector3(2.0, 6.0, 9.0) };
  Molecule molecule = structure({ 11, 17, 11 }, start);
  addCell(molecule);
  // A uniform drift that carries atoms across the boundary, further than half
  // the cell by the end.
  for (int i = 1; i < 6; ++i) {
    Array<Vector3> frame;
    for (const auto& position : start) {
      Vector3 moved = position + Vector3(1.7, -1.3, 2.1) * i;
      for (int k = 0; k < 3; ++k)
        moved[k] -= 10.0 * std::floor(moved[k] / 10.0);
      frame.push_back(moved);
    }
    molecule.setCoordinate3d(frame, i);
  }

  const auto values = fluctuations(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(3));
  for (double value : values)
    EXPECT_NEAR(value, 0.0, 1e-6);
  expectStill(molecule);
}

TEST(ConformerQuantityTest, crystalRotationIsNotFittedAway)
{
  const std::vector<Vector3> start = { Vector3(4.0, 5.0, 5.0),
                                       Vector3(6.0, 5.0, 5.0) };
  Molecule molecule = structure({ 11, 17 }, start);
  addCell(molecule);
  molecule.setCoordinate3d(
    array({ Vector3(5.0, 4.0, 5.0), Vector3(5.0, 6.0, 5.0) }), 1);

  EXPECT_NEAR(rmsd(molecule)[1], std::sqrt(2.0), 1e-10);

  // Each atom moved by sqrt(2), half of it to either side of its average.
  const auto values = fluctuations(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(2));
  for (double value : values)
    EXPECT_NEAR(value, std::sqrt(0.5), 1e-10);
}

TEST(ConformerQuantityTest, shortSetDoesNotDisturbACrystal)
{
  const std::vector<Vector3> start = { Vector3(1.0, 1.0, 1.0),
                                       Vector3(3.0, 1.0, 1.0),
                                       Vector3(1.0, 3.0, 1.0) };
  Molecule molecule = structure({ 11, 17, 11 }, start);
  addCell(molecule);

  // Everything drifts together, by more than half the cell in all. Only the
  // first atom is in the middle set, which must not be followed for it alone.
  const Vector3 drift(3.0, 0.0, 0.0);
  molecule.setCoordinate3d(array({ start[0] + drift }), 1);
  molecule.setCoordinate3d(
    array({ start[0] + 2.0 * drift, start[1] + 2.0 * drift,
            start[2] + 2.0 * drift }),
    2);

  const auto values = fluctuations(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(3));
  for (double value : values)
    EXPECT_NEAR(value, 0.0, 1e-6);
}

TEST(ConformerQuantityTest, fluctuationSkipsShortSets)
{
  Molecule molecule = structure({ 6, 6, 8, 1 }, bent);
  molecule.setCoordinate3d(array({ bent[0] }), 1);
  molecule.setCoordinate3d(Array<Vector3>(), 2);
  // Only one usable set so far.
  EXPECT_TRUE(fluctuations(molecule).empty());

  molecule.setCoordinate3d(tumbled(bent, 3), 3);
  const auto values = fluctuations(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(4));
  EXPECT_NEAR(values[3], 0.0, 1e-6);
}

TEST(ConformerQuantityTest, fluctuationOfSmallAndUnusableSystems)
{
  Molecule empty;
  EXPECT_TRUE(fluctuations(empty).empty());
  EXPECT_TRUE(fluctuations(structure({ 6, 6 }, { bent[0], bent[1] })).empty());

  Molecule single = structure({ 6 }, { bent[0] });
  single.setCoordinate3d(array({ bent[1] }), 1);
  ASSERT_EQ(fluctuations(single).size(), static_cast<size_t>(1));
  EXPECT_NEAR(fluctuations(single)[0], 0.0, 1e-10);

  // A stretching bond: each end moves 0.1 either side of its average.
  Molecule pair = structure({ 6, 6 }, { Vector3(0, 0, 0), Vector3(1.2, 0, 0) });
  pair.setCoordinate3d(array({ Vector3(0, 0, 0), Vector3(1.6, 0, 0) }), 1);
  for (double value : fluctuations(pair))
    EXPECT_NEAR(value, 0.1, 1e-10);
}

// The caller's list can be older than the molecule.
TEST(ConformerQuantityTest, staleAtomIndicesAreIgnored)
{
  Molecule molecule = structure({ 6, 6 }, { bent[0], bent[1] });
  molecule.setCoordinate3d(tumbled({ bent[0], bent[1] }, 1), 1);

  Avogadro::Core::ConformerAtoms atoms;
  atoms.scope = ConformerAtomScope::Selection;
  atoms.indices = { 0, 7, MaxIndex };
  const auto values = atomFluctuations(molecule, atoms);
  ASSERT_EQ(values.size(), static_cast<size_t>(2));
  EXPECT_NEAR(values[0], 0.0, 1e-10);
  EXPECT_TRUE(std::isnan(values[1]));

  atoms.indices = { 7 };
  EXPECT_TRUE(atomFluctuations(molecule, atoms).empty());
}

TEST(ConformerQuantityTest, gyrationOfEqualMasses)
{
  Molecule molecule =
    structure({ 6, 6 }, { Vector3(0, 0, 0), Vector3(3.0, 0, 0) });

  ASSERT_TRUE(offersGyration(molecule));
  const auto values = gyration(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(1));
  EXPECT_NEAR(values[0], 1.5, 1e-12);
}

TEST(ConformerQuantityTest, gyrationIsMassWeighted)
{
  Molecule molecule =
    structure({ 6, 1 }, { Vector3(0, 0, 0), Vector3(2.0, 0, 0) });

  // For two bodies, Rg = d sqrt(m1 m2) / (m1 + m2).
  const double carbon = Elements::mass(6);
  const double hydrogen = Elements::mass(1);
  EXPECT_NEAR(gyration(molecule)[0],
              2.0 * std::sqrt(carbon * hydrogen) / (carbon + hydrogen), 1e-12);

  molecule.setIsotope(1, 2);
  const double deuterium = Elements::isotopeMass(1, 2);
  EXPECT_NEAR(gyration(molecule)[0],
              2.0 * std::sqrt(carbon * deuterium) / (carbon + deuterium),
              1e-12);
}

TEST(ConformerQuantityTest, gyrationOfMasslessAtomsUsesEqualWeights)
{
  Molecule molecule =
    structure({ 0, 0 }, { Vector3(0, 0, 0), Vector3(2.0, 0, 0) });
  EXPECT_NEAR(gyration(molecule)[0], 1.0, 1e-12);
}

// One value per frame, unchanged by rigid motion, short frames included.
TEST(ConformerQuantityTest, gyrationPerFrame)
{
  const std::vector<Vector3> start = { Vector3(0, 0, 0), Vector3(1.5, 0, 0),
                                       Vector3(2.0, 1.4, 0.3) };
  Molecule molecule = structure({ 6, 8, 1 }, start);

  const Eigen::AngleAxisd rotation(1.1, Vector3(1, 2, 3).normalized());
  Array<Vector3> moved;
  for (const auto& position : start)
    moved.push_back(rotation * position + Vector3(4.0, -2.0, 7.0));
  molecule.setCoordinate3d(moved, 1);

  Array<Vector3> shorter;
  shorter.push_back(start[0]);
  molecule.setCoordinate3d(shorter, 2);
  molecule.setCoordinate3d(Array<Vector3>(), 3);

  const auto values = gyration(molecule);
  ASSERT_EQ(values.size(), static_cast<size_t>(4));
  EXPECT_GT(values[0], 0.0);
  EXPECT_NEAR(values[1], values[0], 1e-10);
  EXPECT_NEAR(values[2], 0.0, 1e-12);
  EXPECT_NEAR(values[3], 0.0, 1e-12);
  EXPECT_EQ(molecule.coordinate3d(), 0);
}

TEST(ConformerQuantityTest, gyrationMakesSplitMoleculeWhole)
{
  Molecule whole =
    structure({ 6, 6, 6 },
              { Vector3(9.0, 5, 5), Vector3(10.5, 5, 5), Vector3(12.0, 5, 5) });
  Molecule split =
    structure({ 6, 6, 6 },
              { Vector3(9.0, 5, 5), Vector3(0.5, 5, 5), Vector3(2.0, 5, 5) });
  for (Molecule* molecule : { &whole, &split }) {
    molecule->addBond(0, 1, 1);
    molecule->addBond(1, 2, 1);
  }
  const double expected = gyration(whole)[0];
  addCell(split);
  setConformerSelectionOnly(split, true);
  for (Index i = 0; i < 3; ++i)
    split.setAtomSelected(i, true);

  EXPECT_NEAR(gyration(split)[0], expected, 1e-10);
}

// The two ends are selected and the atoms joining them are not: following the
// bonds puts them 7.5 Angstrom apart, where the nearest image would say 2.5.
TEST(ConformerQuantityTest, gyrationFollowsUnselectedBridge)
{
  std::vector<unsigned char> elements(6, 6);
  std::vector<Vector3> positions;
  for (int i = 0; i < 6; ++i)
    positions.emplace_back(std::fmod(7.0 + 1.5 * i, 10.0), 5.0, 5.0);
  Molecule molecule = structure(elements, positions);
  for (Index i = 0; i + 1 < 6; ++i)
    molecule.addBond(i, i + 1, 1);
  addCell(molecule);
  setConformerSelectionOnly(molecule, true);
  molecule.setAtomSelected(0, true);
  molecule.setAtomSelected(5, true);

  EXPECT_NEAR(gyration(molecule)[0], 3.75, 1e-10);
}

TEST(ConformerQuantityTest, gyrationGathersSeparateFragments)
{
  Molecule molecule =
    structure({ 6, 6 }, { Vector3(0.5, 5, 5), Vector3(9.5, 5, 5) });
  addCell(molecule);
  setConformerSelectionOnly(molecule, true);
  molecule.setAtomSelected(0, true);
  molecule.setAtomSelected(1, true);

  EXPECT_NEAR(gyration(molecule)[0], 0.5, 1e-10);
}

TEST(ConformerQuantityTest, solventIsLeftOutOfAPeriodicSystem)
{
  Molecule molecule = solvated();

  // Without a cell the water is part of the system.
  auto counted = conformerAtoms(molecule);
  EXPECT_EQ(counted.scope, ConformerAtomScope::All);
  EXPECT_EQ(counted.indices.size(), static_cast<size_t>(6));
  EXPECT_TRUE(offersGyration(molecule));

  addCell(molecule);
  counted = conformerAtoms(molecule);
  EXPECT_EQ(counted.scope, ConformerAtomScope::Solute);
  EXPECT_EQ(counted.indices, (std::vector<Index>{ 0, 1 }));
  EXPECT_TRUE(offersGyration(molecule));
  EXPECT_NEAR(gyration(molecule)[0], 0.75, 1e-12);
}

TEST(ConformerQuantityTest, neatWaterInACellIsNotOffered)
{
  Molecule molecule =
    structure({ 8, 1, 1 }, { Vector3(0, 0, 0), Vector3(0.96, 0, 0),
                             Vector3(-0.24, 0.93, 0) });
  molecule.addBond(0, 1, 1);
  molecule.addBond(0, 2, 1);
  addCell(molecule);

  EXPECT_TRUE(molecule.isWaterOxygen(0));
  EXPECT_FALSE(molecule.isWaterOxygen(1));
  EXPECT_EQ(conformerAtoms(molecule).scope, ConformerAtomScope::All);
  EXPECT_FALSE(offersGyration(molecule));
}

TEST(ConformerQuantityTest, selectionOnlyFollowsTheSelection)
{
  Molecule molecule = solvated();
  addCell(molecule);

  EXPECT_FALSE(Avogadro::Core::conformerSelectionOnly(molecule));
  setConformerSelectionOnly(molecule, true);
  EXPECT_TRUE(Avogadro::Core::conformerSelectionOnly(molecule));

  // Nothing selected: the usual rules apply.
  EXPECT_EQ(conformerAtoms(molecule).scope, ConformerAtomScope::Solute);

  // Water the user picked is counted.
  molecule.setAtomSelected(2, true);
  molecule.setAtomSelected(3, true);
  const auto counted = conformerAtoms(molecule);
  EXPECT_EQ(counted.scope, ConformerAtomScope::Selection);
  EXPECT_EQ(counted.indices, (std::vector<Index>{ 2, 3 }));

  setConformerSelectionOnly(molecule, false);
  EXPECT_FALSE(Avogadro::Core::conformerSelectionOnly(molecule));
  EXPECT_EQ(conformerAtoms(molecule).scope, ConformerAtomScope::Solute);
}

TEST(ConformerQuantityTest, selectionInACrystalIsOffered)
{
  Molecule molecule =
    structure({ 11, 17, 11 },
              { Vector3(0, 0, 0), Vector3(2.8, 0, 0), Vector3(5.0, 0, 0) });
  addCell(molecule);
  EXPECT_FALSE(offersGyration(molecule));

  setConformerSelectionOnly(molecule, true);
  molecule.setAtomSelected(0, true);
  molecule.setAtomSelected(1, true);
  EXPECT_TRUE(offersGyration(molecule));
}

// A single geometry is not a trajectory: nothing that needs two coordinate
// sets to difference should be on offer for it.
TEST(ConformerQuantityTest, singleGeometryOffersNoDynamics)
{
  Molecule molecule = trajectory(1);

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  EXPECT_TRUE(offers(quantities, Type::Frame));
  EXPECT_TRUE(offers(quantities, Type::Rmsd));
  EXPECT_FALSE(offers(quantities, Type::Time));
  EXPECT_FALSE(offers(quantities, Type::MeanSpeed));
  EXPECT_FALSE(offers(quantities, Type::Temperature));
  EXPECT_FALSE(offers(quantities, Type::Energy));
}

TEST(ConformerQuantityTest, trajectoryOffersDynamics)
{
  Molecule molecule = trajectory(4);

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  EXPECT_TRUE(offers(quantities, Type::Time));
  EXPECT_TRUE(offers(quantities, Type::MeanSpeed));
  EXPECT_TRUE(offers(quantities, Type::Temperature));
  // Nothing supplied energies or gradients, so they are not on offer.
  EXPECT_FALSE(offers(quantities, Type::Energy));
  EXPECT_FALSE(offers(quantities, Type::Forces));

  molecule.setData("energies", std::vector<double>{ -1.0, -2.0, -1.5, -1.0 });
  EXPECT_TRUE(
    offers(Avogadro::Core::conformerQuantities(molecule), Type::Energy));
}

// Every series has to be one value per coordinate set, in order from the
// first: a plot marker and a table row both find a conformer by its position
// in the series, so a series that skipped one would point at the wrong
// geometry.
TEST(ConformerQuantityTest, everySeriesIsOneValuePerSet)
{
  Molecule molecule = trajectory(5);
  molecule.setData("energies",
                   std::vector<double>{ -1.0, -2.0, -1.5, -1.0, -1.2 });
  Avogadro::Core::ensureConformerVelocities(molecule);

  for (const auto& quantity : Avogadro::Core::conformerQuantities(molecule)) {
    const auto values =
      Avogadro::Core::evaluateConformerQuantity(molecule, quantity);
    EXPECT_EQ(values.size(), static_cast<size_t>(5))
      << "quantity " << quantity.identifier();
  }
}

TEST(ConformerQuantityTest, energiesAreRelativeToTheLowest)
{
  Molecule molecule = trajectory(3);
  molecule.setData("energies", std::vector<double>{ -75.5, -76.0, -75.75 });

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  const ConformerQuantity* energy = find(quantities, Type::Energy);
  ASSERT_NE(energy, nullptr);
  const auto values =
    Avogadro::Core::evaluateConformerQuantity(molecule, *energy);

  ASSERT_EQ(values.size(), static_cast<size_t>(3));
  EXPECT_NEAR(values[0], 0.5, 1e-9);
  EXPECT_NEAR(values[1], 0.0, 1e-9);
  EXPECT_NEAR(values[2], 0.25, 1e-9);
}

// The time axis and the velocities have to be differenced with the same
// interval, or a speed read off the plot would not match its own time axis.
TEST(ConformerQuantityTest, frameIntervalDrivesTimeAndSpeed)
{
  Molecule molecule = trajectory(3);

  // Nothing set and no timesteps stored, so one picosecond stands in.
  EXPECT_NEAR(Avogadro::Core::frameInterval(molecule), 1.0, 1e-12);

  Avogadro::Core::setFrameInterval(molecule, 0.5);
  EXPECT_NEAR(Avogadro::Core::frameInterval(molecule), 0.5, 1e-12);

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  const ConformerQuantity* time = find(quantities, Type::Time);
  ASSERT_NE(time, nullptr);
  const auto times = Avogadro::Core::evaluateConformerQuantity(molecule, *time);
  ASSERT_EQ(times.size(), static_cast<size_t>(3));
  EXPECT_NEAR(times[0], 0.0, 1e-12);
  EXPECT_NEAR(times[1], 0.5, 1e-12);
  EXPECT_NEAR(times[2], 1.0, 1e-12);

  // One atom moves 0.1 Angstrom per set and the other two do not, so the mean
  // speed over three atoms is (0.1 / 0.5) / 3.
  Avogadro::Core::ensureConformerVelocities(molecule);
  const ConformerQuantity* meanSpeed = find(quantities, Type::MeanSpeed);
  ASSERT_NE(meanSpeed, nullptr);
  const auto speeds =
    Avogadro::Core::evaluateConformerQuantity(molecule, *meanSpeed);
  ASSERT_EQ(speeds.size(), static_cast<size_t>(3));
  EXPECT_NEAR(speeds[1], 0.2 / 3.0, 1e-9);
}

// Halving the interval doubles the speeds, and the change has to be noticed
// without anyone saying so.
TEST(ConformerQuantityTest, changedIntervalRedoesTheVelocities)
{
  Molecule molecule = trajectory(3);
  Avogadro::Core::setFrameInterval(molecule, 1.0);
  ASSERT_TRUE(Avogadro::Core::ensureConformerVelocities(molecule));

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  const ConformerQuantity* speed = find(quantities, Type::MeanSpeed);
  ASSERT_NE(speed, nullptr);
  const double before =
    Avogadro::Core::evaluateConformerQuantity(molecule, *speed)[1];

  Avogadro::Core::setFrameInterval(molecule, 0.5);
  ASSERT_TRUE(Avogadro::Core::ensureConformerVelocities(molecule));
  const double after =
    Avogadro::Core::evaluateConformerQuantity(molecule, *speed)[1];

  EXPECT_NEAR(after, 2.0 * before, 1e-9);
}

// A stored timestep is believed over the 1 ps default -- DCD records a real
// interval, and the reader converts it to picoseconds.
TEST(ConformerQuantityTest, storedTimestepsSetTheInterval)
{
  Molecule molecule = trajectory(4);
  for (int i = 0; i < 4; ++i)
    molecule.setTimeStep(2.0 * i, i);

  EXPECT_NEAR(Avogadro::Core::frameInterval(molecule), 2.0, 1e-12);

  // An interval the user set wins over the file's: a LAMMPS dump stores step
  // numbers rather than times, and correcting that is the whole point.
  Avogadro::Core::setFrameInterval(molecule, 0.25);
  EXPECT_NEAR(Avogadro::Core::frameInterval(molecule), 0.25, 1e-12);
}

TEST(ConformerQuantityTest, scanCoordinatesBecomeQuantities)
{
  Molecule molecule = trajectory(3);
  molecule.addScanCoordinate(Constraint(0, 1));

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  ASSERT_TRUE(offers(quantities, Type::Coordinate));

  const ConformerQuantity* found = find(quantities, Type::Coordinate);
  ASSERT_NE(found, nullptr);
  const ConformerQuantity& coordinate = *found;
  EXPECT_EQ(coordinate.unit(), "Å");
  EXPECT_EQ(coordinate.identifier(),
            "coordinate:0:1:" + std::to_string(MaxIndex) + ":" +
              std::to_string(MaxIndex));

  // The O-H distance grows by 0.1 Angstrom per set, which is what a relaxed
  // scan plotted against this column should show.
  const auto values =
    Avogadro::Core::evaluateConformerQuantity(molecule, coordinate);
  ASSERT_EQ(values.size(), static_cast<size_t>(3));
  EXPECT_NEAR(values[0], 1.0, 1e-9);
  EXPECT_NEAR(values[1], 1.1, 1e-9);
  EXPECT_NEAR(values[2], 1.2, 1e-9);
}

// A constraint and a scan coordinate over the same atoms are the same thing to
// measure, and must not turn into two columns saying the same number.
TEST(ConformerQuantityTest, duplicateCoordinatesAreListedOnce)
{
  Molecule molecule = trajectory(3);
  Constraint held(0, 1);
  molecule.addConstraint(held);
  molecule.addScanCoordinate(Constraint(0, 1));

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  const auto coordinates =
    std::count_if(quantities.begin(), quantities.end(),
                  [](const ConformerQuantity& quantity) {
                    return quantity.type() == Type::Coordinate;
                  });
  EXPECT_EQ(coordinates, 1);
}

// Identifiers are how a plot remembers which axis the user chose across a
// rebuild of the list, so they have to be distinct and stable.
TEST(ConformerQuantityTest, identifiersAreUnique)
{
  Molecule molecule = trajectory(3);
  molecule.setData("energies", std::vector<double>{ -1.0, -2.0, -1.5 });
  molecule.addScanCoordinate(Constraint(0, 1));
  molecule.addScanCoordinate(Constraint(0, 1, 2));

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  std::vector<std::string> identifiers;
  for (const auto& quantity : quantities)
    identifiers.push_back(quantity.identifier());

  std::sort(identifiers.begin(), identifiers.end());
  EXPECT_EQ(std::adjacent_find(identifiers.begin(), identifiers.end()),
            identifiers.end());
  EXPECT_EQ(identifiers.size(), quantities.size());
}

// Frames are not always evenly spaced -- a trajectory written every n steps of
// a variable-timestep integrator is not -- and averaging them would put every
// point somewhere it never was.
TEST(ConformerQuantityTest, recordedTimesAreKeptAsRecorded)
{
  Molecule molecule = trajectory(4);
  const double recorded[] = { 0.0, 1.0, 4.0, 5.0 };
  for (int i = 0; i < 4; ++i)
    molecule.setTimeStep(recorded[i], i);

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  const ConformerQuantity* time = find(quantities, Type::Time);
  ASSERT_NE(time, nullptr);
  auto times = Avogadro::Core::evaluateConformerQuantity(molecule, *time);
  ASSERT_EQ(times.size(), static_cast<size_t>(4));
  for (int i = 0; i < 4; ++i)
    EXPECT_NEAR(times[i], recorded[i], 1e-12) << "frame " << i;

  // An interval the user set is about this trajectory and overrides the file:
  // a LAMMPS dump records step numbers, and correcting that is the point.
  Avogadro::Core::setFrameInterval(molecule, 2.0);
  times = Avogadro::Core::evaluateConformerQuantity(molecule, *time);
  ASSERT_EQ(times.size(), static_cast<size_t>(4));
  for (int i = 0; i < 4; ++i)
    EXPECT_NEAR(times[i], 2.0 * i, 1e-12) << "frame " << i;
}

// The speeds have to be differenced on the same time base the time axis uses,
// or a point read off the plot would not match its own x coordinate.
TEST(ConformerQuantityTest, unevenTimesDriveTheVelocities)
{
  Molecule molecule = trajectory(3);
  // 1 ps to the second frame, then 4 ps to the third.
  molecule.setTimeStep(0.0, 0);
  molecule.setTimeStep(1.0, 1);
  molecule.setTimeStep(5.0, 2);

  ASSERT_TRUE(Avogadro::Core::ensureConformerVelocities(molecule));

  const auto quantities = Avogadro::Core::conformerQuantities(molecule);
  const ConformerQuantity* meanSpeed = find(quantities, Type::MeanSpeed);
  ASSERT_NE(meanSpeed, nullptr);
  const auto speeds =
    Avogadro::Core::evaluateConformerQuantity(molecule, *meanSpeed);
  ASSERT_EQ(speeds.size(), static_cast<size_t>(3));

  // One atom of three moves 0.1 Angstrom per frame, so the mean speed is
  // (0.1 / dt) / 3 with that frame's own dt -- four times slower over the
  // longer gap, not the same as over the shorter one.
  EXPECT_NEAR(speeds[1], 0.1 / 1.0 / 3.0, 1e-9);
  EXPECT_NEAR(speeds[2], 0.1 / 4.0 / 3.0, 1e-9);
}

// Velocities this worked out itself must not be mistaken for a reader's after
// the trajectory changes length: patching up the derived numbers from where
// the atoms used to be would report speeds for a geometry that is gone.
TEST(ConformerQuantityTest, staleOwnVelocitiesAreRedoneNotPatchedUp)
{
  Molecule molecule = trajectory(3);
  Avogadro::Core::setFrameInterval(molecule, 1.0);
  ASSERT_TRUE(Avogadro::Core::ensureConformerVelocities(molecule));
  ASSERT_EQ(molecule.data("velocities").toList().size(),
            static_cast<size_t>(3));

  // A fourth geometry arrives, twice as far from the third as the others are
  // from each other.
  Array<Vector3> coords;
  coords.push_back(Vector3(0.0, 0.0, 0.0));
  coords.push_back(Vector3(1.4, 0.0, 0.0));
  coords.push_back(Vector3(0.0, 1.0, 0.0));
  molecule.setCoordinate3d(coords, 3);

  ASSERT_TRUE(Avogadro::Core::ensureConformerVelocities(molecule));

  const auto speeds = molecule.data("velocities").toList();
  ASSERT_EQ(speeds.size(), static_cast<size_t>(4));
  // Differenced afresh: the new frame moved 0.2 Angstrom, the earlier ones
  // 0.1, over one atom of three.
  EXPECT_NEAR(speeds[1], 0.1 / 3.0, 1e-9);
  EXPECT_NEAR(speeds[3], 0.2 / 3.0, 1e-9);
}
