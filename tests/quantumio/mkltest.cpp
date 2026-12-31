/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "quantumiotests.h"

#include <gtest/gtest.h>

#include <avogadro/core/gaussianset.h>
#include <avogadro/core/gaussiansettools.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/vector.h>

#include <avogadro/io/compression.h>

#include <avogadro/quantumio/mkl.h>
#include <avogadro/quantumio/molden.h>

#include <algorithm>
#include <cmath>
#include <string>
#include <vector>

using Avogadro::Vector3;
using Avogadro::Core::BasisSet;
using Avogadro::Core::GaussianSet;
using Avogadro::Core::GaussianSetTools;
using Avogadro::Core::Molecule;
using Avogadro::QuantumIO::MklFile;
using Avogadro::QuantumIO::MoldenFile;

namespace {

const std::string H2O_MKL =
  AVOGADRO_DATA "/data/qtaim/h2o-hf-631gd/orca-hf-6-31gd-5d/h2o.mkl";

bool gzipMissing()
{
  return !Avogadro::Io::compressionSupported(Avogadro::Io::Compression::Gzip);
}

// A minimal valid file: H2 with a one-function s basis on each atom.
std::string minimalMkl()
{
  return "$MKL\n"
         "$CHAR_MULT\n 0 1\n$END\n"
         "$COORD\n 1 0.0 0.0 0.0\n 1 0.0 0.0 0.74\n$END\n"
         "$BASIS\n"
         " 1 S 1.0\n 1.0 1.0\n"
         "$$\n"
         " 1 S 1.0\n 1.0 1.0\n"
         "$END\n"
         "$COEFF_ALPHA\n"
         " a1g a1g\n"
         " -0.5 0.3\n"
         " 0.7 0.7\n"
         " 0.7 -0.7\n"
         "$END\n"
         "$OCC_ALPHA\n 2.0 0.0\n$END\n";
}

bool readsMkl(const std::string& text)
{
  MklFile format;
  Molecule molecule;
  return format.readString(text, molecule);
}

// Points around the molecule: offsets from each atom and off the bonds.
std::vector<Vector3> samplePoints(const Molecule& molecule)
{
  const Vector3 offsets[] = { Vector3(0.3, 0.1, -0.2), Vector3(0.7, -0.5, 0.4),
                              Vector3(-1.1, 0.8, 0.2), Vector3(0.05, 0.0, 0.0),
                              Vector3(1.6, 1.2, -0.9) };
  std::vector<Vector3> points;
  for (size_t i = 0; i < molecule.atomCount(); ++i)
    for (const Vector3& offset : offsets)
      points.push_back(molecule.atomPosition3d(i) + offset);
  return points;
}

// Read the .mkl.gz and .molden.gz of one calculation and compare their
// densities and some orbitals. The MKL file prints 7 decimals, the Molden
// file 12, so they agree to about 1e-7.
void compareWithMolden(const std::string& stem,
                       const std::vector<int>& orbitals)
{
  if (gzipMissing())
    GTEST_SKIP() << "this build has no gzip support (USE_LIBARCHIVE=OFF)";

  const std::string base = std::string(AVOGADRO_DATA) + "/data/mkl/" + stem;
  Molecule mkl;
  MklFile mklFormat;
  ASSERT_TRUE(mklFormat.readFile(base + ".mkl.gz", mkl)) << mklFormat.error();
  Molecule molden;
  MoldenFile moldenFormat;
  ASSERT_TRUE(moldenFormat.readFile(base + ".molden.gz", molden))
    << moldenFormat.error();

  ASSERT_EQ(mkl.atomCount(), molden.atomCount());
  for (size_t i = 0; i < mkl.atomCount(); ++i) {
    EXPECT_EQ(mkl.atomicNumber(i), molden.atomicNumber(i));
    EXPECT_LT((mkl.atomPosition3d(i) - molden.atomPosition3d(i)).norm(), 1e-5);
  }

  auto* mklBasis = dynamic_cast<GaussianSet*>(mkl.basisSet());
  auto* moldenBasis = dynamic_cast<GaussianSet*>(molden.basisSet());
  ASSERT_NE(mklBasis, nullptr);
  ASSERT_NE(moldenBasis, nullptr);
  ASSERT_EQ(mklBasis->scfType(), moldenBasis->scfType());
  ASSERT_EQ(mklBasis->molecularOrbitalCount(BasisSet::Alpha),
            moldenBasis->molecularOrbitalCount(BasisSet::Alpha));
  EXPECT_EQ(mklBasis->electronCount(BasisSet::Alpha),
            moldenBasis->electronCount(BasisSet::Alpha));
  EXPECT_EQ(mklBasis->electronCount(BasisSet::Beta),
            moldenBasis->electronCount(BasisSet::Beta));
  ASSERT_TRUE(mklBasis->generateDensityMatrix());
  ASSERT_TRUE(moldenBasis->generateDensityMatrix());

  GaussianSetTools mklTools(&mkl);
  GaussianSetTools moldenTools(&molden);
  const double relative = 2e-5;
  const double floor = 1e-8;
  double worst = 0.0;
  for (const Vector3& point : samplePoints(mkl)) {
    const double expected = moldenTools.calculateElectronDensity(point);
    const double got = mklTools.calculateElectronDensity(point);
    EXPECT_GT(expected, 0.0);
    EXPECT_NEAR(got, expected, relative * std::abs(expected) + floor);
    worst = std::max(worst, std::abs(got - expected) / std::abs(expected));
    for (int orbital : orbitals) {
      const double moExpected =
        moldenTools.calculateMolecularOrbital(point, orbital);
      const double moGot = mklTools.calculateMolecularOrbital(point, orbital);
      // 7 decimals in the MKL coefficients: a sign error would be orders of
      // magnitude larger
      EXPECT_NEAR(moGot, moExpected, relative * std::abs(moExpected) + 2e-6)
        << "orbital " << orbital;
    }
  }
  std::cout << stem << ": worst relative density difference " << worst << "\n";
}

} // namespace

TEST(MklTest, h2oBasics)
{
  MklFile format;
  Molecule molecule;
  ASSERT_TRUE(format.readFile(H2O_MKL, molecule)) << format.error();
  EXPECT_EQ(format.error(), std::string());

  ASSERT_EQ(molecule.atomCount(), 3);
  EXPECT_EQ(molecule.atomicNumber(0), 8);
  EXPECT_EQ(molecule.atomicNumber(1), 1);
  EXPECT_EQ(molecule.atomicNumber(2), 1);
  // Coordinates are in Angstrom
  EXPECT_NEAR(molecule.atomPosition3d(0).x(), 0.999020, 1e-12);
  EXPECT_NEAR(molecule.atomPosition3d(0).y(), -0.061510, 1e-12);
  EXPECT_NEAR(molecule.atomPosition3d(0).z(), 0.074810, 1e-12);
  EXPECT_NEAR(molecule.atomPosition3d(1).x(), 1.961080, 1e-12);
  EXPECT_NEAR(molecule.atomPosition3d(2).z(), -0.399810, 1e-12);
  EXPECT_EQ(molecule.bondCount(), 2);

  EXPECT_EQ(molecule.data("totalCharge").toInt(), 0);
  EXPECT_EQ(molecule.data("totalSpinMultiplicity").toInt(), 1);

  const auto charges = molecule.partialCharges("Mulliken");
  ASSERT_EQ(charges.rows(), 3);
  EXPECT_NEAR(charges(0, 0), -0.898141, 1e-12);
  EXPECT_NEAR(charges(1, 0), 0.449071, 1e-12);
  EXPECT_NEAR(charges(2, 0), 0.449070, 1e-12);

  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->scfType(), Avogadro::Core::Rhf);
  EXPECT_EQ(basis->electronCount(), 10u);
  EXPECT_EQ(basis->molecularOrbitalCount(), 18u);
  EXPECT_EQ(basis->moMatrix().rows(), 18);
  EXPECT_EQ(basis->moMatrix().cols(), 18);
  ASSERT_EQ(basis->moEnergy().size(), 18u);
  EXPECT_NEAR(basis->moEnergy()[0], -20.5554908 * Avogadro::HARTREE_TO_EV_D,
              1e-6);
  // ORCA writes a1g for every orbital when there is no symmetry
  EXPECT_TRUE(basis->symmetryLabels().empty());
  // Without occupancies (RHF), lumo() falls back to the electron count and
  // counts from one: five occupied orbitals give a LUMO of 6.
  EXPECT_EQ(basis->homo(), 5u);
  EXPECT_EQ(basis->lumo(), 6u);
}

TEST(MklTest, ch2Uhf)
{
  if (gzipMissing())
    GTEST_SKIP() << "this build has no gzip support (USE_LIBARCHIVE=OFF)";

  MklFile format;
  Molecule molecule;
  ASSERT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/mkl/ch2-uhf-ccpvtz.mkl.gz", molecule))
    << format.error();
  EXPECT_EQ(molecule.atomCount(), 3);
  EXPECT_EQ(molecule.data("totalSpinMultiplicity").toInt(), 3);

  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->scfType(), Avogadro::Core::Uhf);
  // Eight electrons: five alpha, three beta
  EXPECT_EQ(basis->electronCount(BasisSet::Alpha), 5u);
  EXPECT_EQ(basis->electronCount(BasisSet::Beta), 3u);
  EXPECT_GT(basis->molecularOrbitalCount(BasisSet::Alpha), 0u);
  EXPECT_EQ(basis->molecularOrbitalCount(BasisSet::Alpha),
            basis->molecularOrbitalCount(BasisSet::Beta));
  EXPECT_EQ(basis->moEnergy(BasisSet::Alpha).size(),
            basis->moEnergy(BasisSet::Beta).size());
}

TEST(MklTest, ch2FrontierOrbitals)
{
  if (gzipMissing())
    GTEST_SKIP() << "this build has no gzip support (USE_LIBARCHIVE=OFF)";

  for (const char* extension : { ".mkl.gz", ".molden.gz" }) {
    const std::string path =
      std::string(AVOGADRO_DATA) + "/data/mkl/ch2-uhf-ccpvtz" + extension;
    Molecule molecule;
    bool ok = false;
    if (std::string(extension) == ".mkl.gz") {
      MklFile format;
      ok = format.readFile(path, molecule);
    } else {
      MoldenFile format;
      ok = format.readFile(path, molecule);
    }
    ASSERT_TRUE(ok) << extension;
    auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
    ASSERT_NE(basis, nullptr);
    // five alpha and three beta electrons, with orbitals numbered from one
    EXPECT_EQ(basis->homo(BasisSet::Alpha), 5u) << extension;
    EXPECT_EQ(basis->lumo(BasisSet::Alpha), 6u) << extension;
    EXPECT_EQ(basis->homo(BasisSet::Beta), 3u) << extension;
    EXPECT_EQ(basis->lumo(BasisSet::Beta), 4u) << extension;
  }
}

TEST(MklTest, n2MatchesMolden)
{
  // The HOMO (index 6, the sigma g) and a high orbital with g character
  compareWithMolden("n2-b3lyp-ccpvqz", { 0, 6, 40, 100 });
}

TEST(MklTest, ch2UhfMatchesMolden)
{
  compareWithMolden("ch2-uhf-ccpvtz", { 0, 3, 4, 30 });
}

TEST(MklTest, effectiveCorePotential)
{
  if (gzipMissing())
    GTEST_SKIP() << "this build has no gzip support (USE_LIBARCHIVE=OFF)";

  MklFile format;
  Molecule molecule;
  ASSERT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/mkl/hi-rhf-def2tzvp.mkl.gz", molecule))
    << format.error();
  ASSERT_EQ(molecule.atomCount(), 2);
  EXPECT_EQ(molecule.atomicNumber(0), 53);

  // The 28 core electrons of iodine are not in the file
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->electronCount(), 26u);
  EXPECT_EQ(basis->homo(), 13u);
  EXPECT_EQ(basis->lumo(), 14u);
}

TEST(MklTest, effectiveCorePotentialMatchesMolden)
{
  compareWithMolden("hi-rhf-def2tzvp", { 0, 12, 13, 30 });
}

TEST(MklTest, minimalFile)
{
  MklFile format;
  Molecule molecule;
  ASSERT_TRUE(format.readString(minimalMkl(), molecule)) << format.error();
  EXPECT_EQ(molecule.atomCount(), 2);
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->electronCount(), 2u);
  EXPECT_EQ(basis->molecularOrbitalCount(), 2u);
}

TEST(MklTest, atomsOnly)
{
  MklFile format;
  Molecule molecule;
  EXPECT_TRUE(format.readString(
    "$MKL\n$COORD\n 8 0.0 0.0 0.0\n 1 0.0 0.0 0.96\n$END\n", molecule));
  EXPECT_EQ(molecule.atomCount(), 2);
  EXPECT_EQ(molecule.basisSet(), nullptr);
}

TEST(MklTest, malformedInput)
{
  EXPECT_FALSE(readsMkl(""));
  EXPECT_FALSE(readsMkl("\n\n"));

  // missing header
  std::string text = minimalMkl();
  EXPECT_FALSE(readsMkl(text.substr(5)));

  // block count differs from the number of atoms
  text = minimalMkl();
  text.replace(text.find("$$\n"), 3, "$$\n 1 S 1.0\n 1.0 1.0\n$$\n");
  EXPECT_FALSE(readsMkl(text));
  text = minimalMkl();
  text.replace(text.find("$$\n"), 3, "");
  EXPECT_FALSE(readsMkl(text));

  // truncated coefficient block
  text = minimalMkl();
  text.replace(text.find(" 0.7 -0.7\n"), 10, "");
  EXPECT_FALSE(readsMkl(text));
  text = minimalMkl();
  text.replace(text.find(" 0.7 -0.7\n"), 10, " 0.7\n");
  EXPECT_FALSE(readsMkl(text));
  text = minimalMkl();
  text.replace(text.find(" -0.5 0.3\n"), 10, " -0.5\n");
  EXPECT_FALSE(readsMkl(text));

  // a shell with an inconsistent function count
  text = minimalMkl();
  text.replace(text.find(" 1 S 1.0"), 8, " 4 D 1.0");
  EXPECT_FALSE(readsMkl(text));

  // non-numeric coordinate
  text = minimalMkl();
  text.replace(text.find("0.74"), 4, "abc");
  EXPECT_FALSE(readsMkl(text));

  // occupations that do not match the orbitals
  text = minimalMkl();
  text.replace(text.find(" 2.0 0.0\n"), 9, " 2.0\n");
  EXPECT_FALSE(readsMkl(text));

  // more orbitals than basis functions
  text = minimalMkl();
  text.replace(text.find(" a1g a1g\n"), 9, " a1g a1g a1g\n");
  EXPECT_FALSE(readsMkl(text));

  // unterminated section and no atoms
  EXPECT_FALSE(readsMkl("$MKL\n$COORD\n 1 0.0 0.0 0.0\n"));
  EXPECT_FALSE(readsMkl("$MKL\n$CHAR_MULT\n 0 1\n$END\n"));
}

TEST(MklTest, mixedSphericalAndCartesian)
{
  std::string text = minimalMkl();
  text.replace(text.find(" 1 S 1.0\n 1.0 1.0\n$$"), 8,
               " 5 D 1.0\n 1.0 1.0\n 6 D 1.0");
  EXPECT_FALSE(readsMkl(text));
}
