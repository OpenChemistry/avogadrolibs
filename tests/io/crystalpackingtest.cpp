/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

// Crystal packing of COD structures, compared with exports from Mercury.

#include "iotests.h"

#include <gtest/gtest.h>

#include <avogadro/core/crystaltools.h>
#include <avogadro/core/elements.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/spacegroups.h>
#include <avogadro/core/unitcell.h>
#include <avogadro/io/cifformat.h>
#include <avogadro/io/xyzformat.h>

#include <fstream>
#include <string>
#include <vector>

using Avogadro::Index;
using Avogadro::Vector3;
using Avogadro::Core::CrystalTools;
using Avogadro::Core::Elements;
using Avogadro::Core::Molecule;
using Avogadro::Core::SpaceGroups;

namespace {

using PackingMode = CrystalTools::PackingMode;

bool exists(const std::string& path)
{
  return std::ifstream(path).good();
}

std::string cifPath(const std::string& id)
{
  return std::string(AVOGADRO_DATA) + "/data/cif/" + id + ".cif";
}

// Read a structure and fill its unit cell from its space group.
void readFilledCell(const std::string& id, Molecule& molecule)
{
  Avogadro::Io::CifFormat format;
  ASSERT_TRUE(format.readFile(cifPath(id), molecule)) << format.error();
  ASSERT_TRUE(molecule.unitCell() != nullptr);
  ASSERT_NE(molecule.hallNumber(), 0);
  SpaceGroups::fillUnitCell(molecule, molecule.hallNumber(), 0.25, true, false);
}

// The same elements at the same places, in any order.
void expectSameAtoms(const Molecule& actual, const Molecule& expected)
{
  ASSERT_EQ(actual.atomCount(), expected.atomCount());
  std::vector<bool> used(expected.atomCount(), false);
  Index unmatched = 0;
  for (Index i = 0; i < actual.atomCount(); ++i) {
    bool found = false;
    for (Index j = 0; j < expected.atomCount() && !found; ++j) {
      if (!used[j] && actual.atomicNumber(i) == expected.atomicNumber(j) &&
          (actual.atomPosition3d(i) - expected.atomPosition3d(j)).norm() <
            0.001) {
        used[j] = found = true;
      }
    }
    unmatched += found ? 0 : 1;
  }
  EXPECT_EQ(unmatched, 0u);
}

// Compare packing @a id with the Mercury export <id>-<range>-<name>.xyz.
void compareWithMercury(const std::string& id, const std::string& range,
                        const std::string& name, PackingMode mode)
{
  const std::string base = std::string(AVOGADRO_DATA) + "/data/packing/" + id;
  std::string path = base + "-" + range + "-" + name + ".xyz";
  // an early export without the range in its name
  if (!exists(path) && range == "01")
    path = base + "-" + name + ".xyz";
  if (!exists(path) || !exists(cifPath(id)))
    GTEST_SKIP() << "no reference data for " << id << " " << range << " "
                 << name;

  Molecule expected;
  Avogadro::Io::XyzFormat format;
  ASSERT_TRUE(format.readFile(path, expected)) << format.error();

  Molecule molecule;
  readFilledCell(id, molecule);
  const double low = range == "01" ? 0.0 : -0.5;
  const double high = range == "01" ? 1.0 : 1.5;
  const auto result = CrystalTools::packCrystal(
    molecule, Vector3::Constant(low), Vector3::Constant(high), mode);
  ASSERT_TRUE(result.success);
  expectSameAtoms(molecule, expected);
}

void expectNothingFits(const std::string& id)
{
  if (!exists(cifPath(id)))
    GTEST_SKIP() << "no structure " << id;
  for (const auto& range : { std::make_pair(0.0, 1.0), { -0.5, 1.5 } }) {
    Molecule molecule;
    readFilledCell(id, molecule);
    const Index atoms = molecule.atomCount();
    const auto result = CrystalTools::packCrystal(
      molecule, Vector3::Constant(range.first), Vector3::Constant(range.second),
      PackingMode::MoleculesAllAtoms);
    EXPECT_TRUE(result.nothingFits) << range.first;
    EXPECT_FALSE(result.success);
    EXPECT_EQ(molecule.atomCount(), atoms);
  }
}

// Over 0 to 1, whole molecules with centroids in a half-open range make up
// exactly one cell. Mercury closes the range, so its exports differ by design.
void expectOneCell(const std::string& id)
{
  if (!exists(cifPath(id)))
    GTEST_SKIP() << "no structure " << id;
  Molecule molecule;
  readFilledCell(id, molecule);
  const Index atoms = molecule.atomCount();
  const auto matrix = molecule.unitCell()->cellMatrix();
  const auto result = CrystalTools::packCrystal(
    molecule, Vector3::Zero(), Vector3::Ones(), PackingMode::MoleculesCentroid);
  ASSERT_TRUE(result.success);
  EXPECT_FALSE(result.hadPeriodicComponent);
  EXPECT_EQ(molecule.atomCount(), atoms);
  EXPECT_TRUE(molecule.unitCell()->cellMatrix().isApprox(matrix));
  EXPECT_GT(molecule.bondCount(), 0u);
  for (Index i = 0; i < molecule.bondCount(); ++i) {
    const auto bond = molecule.bondPair(i);
    const double cutoff =
      Elements::radiusCovalent(molecule.atomicNumber(bond.first)) +
      Elements::radiusCovalent(molecule.atomicNumber(bond.second)) + 0.45;
    EXPECT_LT((molecule.atomPosition3d(bond.first) -
               molecule.atomPosition3d(bond.second))
                .norm(),
              cutoff);
  }
}

} // namespace

TEST(CrystalPackingTest, oneCellByCentroid)
{
  for (const char* id : { "1100686", "2235790", "2001236", "2009004", "1544292",
                          "2219533", "9008595", "issue2437" }) {
    SCOPED_TRACE(id);
    expectOneCell(id);
  }
}

TEST(CrystalPackingTest, nothingFits2009004)
{
  expectNothingFits("2009004");
}

TEST(CrystalPackingTest, nothingFits2235790)
{
  expectNothingFits("2235790");
}

#define MERCURY_TEST(test, id, range, name, mode)                              \
  TEST(CrystalPackingTest, test)                                               \
  {                                                                            \
    compareWithMercury(id, range, name, PackingMode::mode);                    \
  }

MERCURY_TEST(m2009004Any, "2009004", "01", "any", MoleculesAnyAtom)
MERCURY_TEST(m2009004WideCentroid, "2009004", "05-15", "centroids",
             MoleculesCentroid)
MERCURY_TEST(m2219533All, "2219533", "01", "all", MoleculesAllAtoms)
MERCURY_TEST(m2219533Any, "2219533", "01", "any", MoleculesAnyAtom)
MERCURY_TEST(m2219533WideAll, "2219533", "05-15", "all", MoleculesAllAtoms)
MERCURY_TEST(m2219533WideCentroid, "2219533", "05-15", "centroids",
             MoleculesCentroid)
MERCURY_TEST(m2235790WideCentroid, "2235790", "05-15", "centroids",
             MoleculesCentroid)
MERCURY_TEST(m9008595WideAll, "9008595", "05-15", "all", MoleculesAllAtoms)
MERCURY_TEST(m9008595WideAny, "9008595", "05-15", "any", MoleculesAnyAtom)
MERCURY_TEST(m9008595WideCentroid, "9008595", "05-15", "centroids",
             MoleculesCentroid)
MERCURY_TEST(m9008595WideAtoms, "9008595", "05-15", "only", Atoms)
