/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "quantumiotests.h"

#include <gtest/gtest.h>

#include <avogadro/core/avogadrocore.h>
#include <avogadro/core/cube.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/core/gaussiansettools.h>
#include <avogadro/core/molecule.h>

#include <avogadro/quantumio/gamessus.h>

#include <cmath>
#include <string>

using Avogadro::Core::GaussianSet;
using Avogadro::Core::GaussianSetTools;
using Avogadro::Core::Molecule;
using Avogadro::QuantumIO::GAMESSUSOutput;

namespace {

const std::string kCoordinates =
  " ATOM      ATOMIC                      COORDINATES (BOHR)\n"
  "           CHARGE         X                   Y                   Z\n"
  " C           6.0     0.0000000000        0.0000000000        0.0000000000\n"
  "\n";

const std::string kBasisHeader =
  "     ATOMIC BASIS SET\n"
  "     ----------------\n"
  "  SHELL TYPE  PRIMITIVE        EXPONENT          CONTRACTION "
  "COEFFICIENT(S)\n"
  "\n";

const std::string kBasisEnd =
  "\n TOTAL NUMBER OF BASIS SET SHELLS             =    1\n";

// The block header for two MOs, followed by the given coefficient rows.
std::string eigenvectors(const std::string& rows)
{
  return "          ------------\n"
         "          EIGENVECTORS\n"
         "          ------------\n"
         "\n"
         "                      1          2\n"
         "                   -2.3155    -0.7371\n"
         "                     A          A\n" +
         rows + " ...... END OF RHF CALCULATION ......\n";
}

// Fails, and through the parser's own error rather than an exception caught
// by FileFormat's guard (which fuzz builds compile out).
::testing::AssertionResult readFailsCleanly(const std::string& input)
{
  GAMESSUSOutput format;
  Molecule molecule;
  if (format.readString(input, molecule))
    return ::testing::AssertionFailure() << "read succeeded";
  if (format.error().find("appears to be malformed") != std::string::npos)
    return ::testing::AssertionFailure()
           << "read threw an exception: " << format.error();
  return ::testing::AssertionSuccess();
}

} // namespace

// Real output files still read, with every shell and MO.
TEST(GAMESSUSTest, readDataFiles)
{
  {
    GAMESSUSOutput format;
    Molecule molecule;
    ASSERT_TRUE(
      format.readFile(AVOGADRO_DATA "/data/gamess/d-only.gamess", molecule));
    EXPECT_EQ(molecule.atomCount(), 5);
    auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
    ASSERT_NE(basis, nullptr);
    EXPECT_EQ(basis->symmetry().size(), 21);
  }
  {
    GAMESSUSOutput format;
    Molecule molecule;
    ASSERT_TRUE(
      format.readFile(AVOGADRO_DATA "/data/gamess/f-only.gamess", molecule));
    EXPECT_EQ(molecule.atomCount(), 5);
    auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
    ASSERT_NE(basis, nullptr);
    EXPECT_EQ(basis->symmetry().size(), 21);
  }
}

// An L (SP) shell has a P coefficient in a sixth column. A row without it
// left fewer P coefficients than primitives, and loading the basis read
// past the end of them.
TEST(GAMESSUSTest, spShellMissingPCoefficientFails)
{
  const std::string complete =
    "      1   L       1             2.9412494   -0.099967229187    "
    "0.155916274999\n"
    "      1   L       2             0.6834831    0.399512826089    "
    "0.607683718598\n";
  const std::string missing =
    "      1   L       1             2.9412494   -0.099967229187    "
    "0.155916274999\n"
    "      1   L       2             0.6834831    0.399512826089\n";

  EXPECT_TRUE(readFailsCleanly(kCoordinates + kBasisHeader + " C\n\n" +
                               missing + kBasisEnd));

  // Sanity check: with both columns the shell loads as S plus P.
  GAMESSUSOutput format;
  Molecule molecule;
  ASSERT_TRUE(format.readString(
    kCoordinates + kBasisHeader + " C\n\n" + complete + kBasisEnd, molecule));
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  ASSERT_EQ(basis->symmetry().size(), 2);
  EXPECT_EQ(basis->symmetry()[0], GaussianSet::S);
  EXPECT_EQ(basis->symmetry()[1], GaussianSet::P);
  EXPECT_EQ(basis->atomIndices()[0], 0);
  EXPECT_EQ(basis->atomIndices()[1], 0);
}

// Basis shells must belong to an atom that was read.
TEST(GAMESSUSTest, shellAtomOutOfRangeFails)
{
  const std::string shell =
    "      1   S       1             2.9412494    1.000000000000\n";

  // A shell before any atom label.
  EXPECT_TRUE(
    readFailsCleanly(kCoordinates + kBasisHeader + shell + "\n" + kBasisEnd));
  // A shell on a second atom when the coordinates gave only one.
  EXPECT_TRUE(readFailsCleanly(kCoordinates + kBasisHeader + " C\n\n" + shell +
                               "\n H\n\n" + shell + kBasisEnd));
  // A basis set with no coordinates at all.
  EXPECT_TRUE(readFailsCleanly(kBasisHeader + " C\n\n" + shell + kBasisEnd));
}

// F functions are reordered in place, ten coefficients per MO. Eigenvectors
// cut short of that were read past their end.
TEST(GAMESSUSTest, truncatedEigenvectorsWithFShellFails)
{
  const std::string fShell =
    "      1   F       1             0.8000000    1.000000000000\n";
  EXPECT_TRUE(readFailsCleanly(
    kCoordinates + kBasisHeader + " C\n\n" + fShell + kBasisEnd +
    eigenvectors("    1  C  1 XXX  -0.000072   0.000000\n"
                 "    2  C  1 YYY   0.000036   0.000000\n")));
}

// A coefficient row wider than the block's first row has more columns than
// there are MOs in the block.
TEST(GAMESSUSTest, eigenvectorRowWiderThanBlockFails)
{
  const std::string sShell =
    "      1   S       1             2.9412494    1.000000000000\n";
  EXPECT_TRUE(readFailsCleanly(
    kCoordinates + kBasisHeader + " C\n\n" + sShell + kBasisEnd +
    eigenvectors("    1  C  1 S    -0.000072   0.000000\n"
                 "    2  C  1 S     0.000036   0.000000   0.1   0.2\n")));
}

// An S and a P shell give four basis functions, so each MO needs four
// coefficients.
TEST(GAMESSUSTest, eigenvectorsMatchBasisFunctionCount)
{
  const std::string spShells =
    "      1   S       1             2.9412494    1.000000000000\n"
    "\n"
    "      2   P       2             0.6834831    1.000000000000\n";
  const std::string basis =
    kCoordinates + kBasisHeader + " C\n\n" + spShells + kBasisEnd;

  // Complete: both MOs load.
  {
    GAMESSUSOutput format;
    Molecule molecule;
    ASSERT_TRUE(format.readString(
      basis + eigenvectors("    1  C  1 S    -0.000072   0.100000\n"
                           "    2  C  1 X     0.000036   0.200000\n"
                           "    3  C  1 Y     0.000036   0.300000\n"
                           "    4  C  1 Z     0.000036   0.400000\n"),
      molecule));
    auto* gaussian = dynamic_cast<GaussianSet*>(molecule.basisSet());
    ASSERT_NE(gaussian, nullptr);
    EXPECT_EQ(gaussian->molecularOrbitalCount(), 2u);
  }

  // The final (only) block stops one row short.
  EXPECT_TRUE(readFailsCleanly(
    basis + eigenvectors("    1  C  1 S    -0.000072   0.100000\n"
                         "    2  C  1 X     0.000036   0.200000\n"
                         "    3  C  1 Y     0.000036   0.300000\n")));

  // A row narrower than the block's first row.
  EXPECT_TRUE(readFailsCleanly(
    basis + "          ------------\n"
            "          EIGENVECTORS\n"
            "          ------------\n"
            "\n"
            "                      1          2          3\n"
            "                   -2.3155    -0.7371     0.1000\n"
            "                     A          A          A\n"
            "    1  C  1 S    -0.000072   0.100000   0.1\n"
            "    2  C  1 X     0.000036   0.200000\n"
            "    3  C  1 Y     0.000036   0.300000   0.3\n"
            "    4  C  1 Z     0.000036   0.400000   0.4\n"
            " ...... END OF RHF CALCULATION ......\n"));
}

// Later coordinate blocks update the atoms read from the first. A block with
// more atoms than that ran off the end of the molecule (fuzz_gamess).
TEST(GAMESSUSTest, laterAtomBlockWithMoreAtomsIsRefused)
{
  const std::string twoAtoms =
    " ATOM      ATOMIC                      COORDINATES (BOHR)\n"
    "           CHARGE         X                   Y                   Z\n"
    " C           6.0     0.0000000000     0.0000000000     0.5000000000\n"
    " H           1.0     1.1888606339     1.1888606339     1.1888606339\n"
    "\n";

  GAMESSUSOutput format;
  Molecule molecule;
  format.readString(kCoordinates + twoAtoms, molecule);
  ASSERT_EQ(molecule.atomCount(), 1u);
  EXPECT_EQ(molecule.atomicNumber(0), 6);
  // The matching first row still updated the existing atom.
  EXPECT_NEAR(molecule.atomPosition3d(0).z(),
              0.5 * Avogadro::BOHR_TO_ANGSTROM_D, 1e-12);
  EXPECT_NE(format.error().find("more atoms than the first"), std::string::npos)
    << format.error();
}

namespace {

// The integral of |psi|^2 over a grid, which does not depend on how the
// reader assigned the shells and coefficients to the atoms.
double orbitalNorm(Molecule& molecule, int mo, float spacing)
{
  Avogadro::Core::Cube cube;
  EXPECT_TRUE(cube.setLimits(molecule, spacing, 3.0f));
  GaussianSetTools tools(&molecule);
  EXPECT_TRUE(tools.calculateMolecularOrbital(cube, mo));
  double sum = 0.0;
  for (float value : *cube.data())
    sum += static_cast<double>(value) * value;
  const double voxel = static_cast<double>(cube.spacing().x()) *
                       static_cast<double>(cube.spacing().y()) *
                       static_cast<double>(cube.spacing().z()) *
                       std::pow(Avogadro::ANGSTROM_TO_BOHR, 3.0);
  return sum * voxel;
}

// GAMESS prints the basis set only for the symmetry-unique atoms. Every
// occupied MO that is not a 1s core orbital (too sharp for the grid) has to
// integrate to one.
void expectSymmetricBasisNormalized(const std::string& file, int cores,
                                    float spacing, double tolerance)
{
  GAMESSUSOutput format;
  Molecule molecule;
  ASSERT_TRUE(format.readFile(AVOGADRO_DATA "/data/gamess/" + file, molecule))
    << file << ": " << format.error();
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  ASSERT_EQ(basis->molecularOrbitalCount(),
            static_cast<unsigned int>(basis->moMatrix().rows()));
  const int occupied = static_cast<int>(basis->electronCount()) / 2;
  ASSERT_GT(occupied, cores);
  for (int mo = cores; mo < occupied; ++mo)
    EXPECT_NEAR(orbitalNorm(molecule, mo, spacing), 1.0, tolerance)
      << file << " MO " << mo + 1;
}

} // namespace

// 10 carbons and 10 hydrogens, from 10 unique atoms.
TEST(GAMESSUSTest, symmetryUniqueBasisDvb)
{
  expectSymmetricBasisNormalized("dvb_sp.gamess", 10, 0.25f, 0.03);
}

// P, O and three hydrogens, from three unique atoms. The 1s, 2s and 2p
// orbitals of phosphorus and the 1s of oxygen are the six core orbitals.
TEST(GAMESSUSTest, symmetryUniqueBasisPhosphorus)
{
  expectSymmetricBasisNormalized("exam26.gamess", 6, 0.25f, 0.03);
}

// An ECP run: the core potential note must not be taken for an electron
// count, and the unique phosphorus gives the basis of both.
TEST(GAMESSUSTest, symmetryUniqueBasisWithCorePotential)
{
  GAMESSUSOutput format;
  Molecule molecule;
  ASSERT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/gamess/exam18.gamess", molecule));
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->electronCount(), 10u);
  for (int mo = 0; mo < 5; ++mo)
    EXPECT_NEAR(orbitalNorm(molecule, mo, 0.2f), 1.0, 0.02) << "MO " << mo + 1;
}

// CIS and CI output mention eigenvectors in other lines; only the title of
// the block starts the orbitals.
TEST(GAMESSUSTest, otherEigenvectorLinesAreIgnored)
{
  for (const char* file : { "exam34.gamess", "exam36.gamess" }) {
    GAMESSUSOutput format;
    Molecule molecule;
    EXPECT_TRUE(format.readFile(
      std::string(AVOGADRO_DATA "/data/gamess/") + file, molecule))
      << file << ": " << format.error();
  }
}

// UHF prints the beta orbitals after the alpha ones, and GVB adds the GI
// orbitals; neither is a single set of MOs. ROHF is one set and still reads.
TEST(GAMESSUSTest, openShellAndGVBOrbitalsAreRefused)
{
  for (const char* file :
       { "dvb_un_sp.gamess", "exam02.gamess", "exam22.gamess", "exam04.gamess",
         "exam21.gamess" }) {
    GAMESSUSOutput format;
    Molecule molecule;
    EXPECT_FALSE(format.readFile(
      std::string(AVOGADRO_DATA "/data/gamess/") + file, molecule))
      << file;
    EXPECT_NE(format.error().find("Open-shell (UHF) or GVB"), std::string::npos)
      << file << ": " << format.error();
  }
  for (const char* file :
       { "dvb_sp.gamess", "exam26.gamess", "exam03.gamess", "exam42.gamess" }) {
    GAMESSUSOutput format;
    Molecule molecule;
    EXPECT_TRUE(format.readFile(
      std::string(AVOGADRO_DATA "/data/gamess/") + file, molecule))
      << file << ": " << format.error();
  }
}
