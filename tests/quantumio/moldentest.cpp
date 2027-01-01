/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "quantumiotests.h"

#include <gtest/gtest.h>

#include <avogadro/core/atom.h>
#include <avogadro/core/avogadrocore.h>
#include <avogadro/core/cube.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/core/gaussiansettools.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/vector.h>

#include <Eigen/Eigenvalues>

#include <avogadro/quantumio/molden.h>

#include <cctype>
#include <cmath>
#include <fstream>
#include <sstream>
#include <string>

using Avogadro::Vector3;
using Avogadro::Core::Array;
using Avogadro::Core::Atom;
using Avogadro::Core::BasisSet;
using Avogadro::Core::GaussianSet;
using Avogadro::Core::Molecule;
using Avogadro::Io::FileFormat;
using Avogadro::QuantumIO::MoldenFile;

// does the basic read work
TEST(MoldenTest, basicRead)
{
  MoldenFile format;
  Molecule molecule;
  EXPECT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/molden/H2O.molden", molecule));
  ASSERT_EQ(format.error(), std::string());

  ASSERT_EQ(molecule.atomCount(), 3);
}

TEST(MoldenTest, readSparseMolecularOrbitals)
{
  static const char sparseMolden[] = R"([Molden Format]
[GTO]
    1 0
 s   6 1.00
     130.7093200    0.1543289700
      23.8088610    0.5353281400
       6.4436083    0.4446345400
       5.0331513    0.0000000000
       1.1695961    0.0000000000
       0.3803890    0.0000000000
 s   6 1.00
     130.7093200    0.0000000000
      23.8088610    0.0000000000
       6.4436083    0.0000000000
       5.0331513   -0.0999672300
       1.1695961    0.3995128300
       0.3803890    0.7001154700
 p   3 1.00
       5.0331513    0.1559162700
       1.1695961    0.6076837200
       0.3803890    0.3919573900

    2 0
 s   3 1.00
       3.4252509    0.1543289700
       0.6239137    0.5353281400
       0.1688554    0.4446345400

    3 0
 s   3 1.00
       3.4252509    0.1543289700
       0.6239137    0.5353281400
       0.1688554    0.4446345400

[SCFCONV]
scf-first  1  THROUGH   6
      -74.9111871529
      -74.9591249593
      -74.9643486920
      -74.9644734769
      -74.9644735608
      -74.9644735733
[TITLE]
*** Dalton interface to Molden, wave function type : HF             3Apr24   13:
[Atoms] AU
O          1     8         0.0000000000         0.0000000000         0.226016913
H          2     1         0.0000000000         1.4396179285        -0.904063875
H          3     1         0.0000000000        -1.4396179285        -0.904063875
[5D7F]
[9G]
[MO]
Sym= A
Ene=  -20.2442
Spin= Alpha
Occup=  2.0000
    1       -0.994158
    2       -0.026315
    5        0.004261
    6        0.005841
    7        0.005841
Sym= A
Ene=   -1.2636
Spin= Alpha
Occup=  2.0000
    1        0.233172
    2       -0.837489
    5        0.126492
    6       -0.157787
    7       -0.157787
Sym= A
Ene=   -0.6107
Spin= Alpha
Occup=  2.0000
    4       -0.607190
    6       -0.446173
    7        0.446173
Sym= A
Ene=   -0.4535
Spin= Alpha
Occup=  2.0000
    1        0.103065
    2       -0.535442
    5       -0.771827
    6        0.283175
    7        0.283175
Sym= A
Ene=   -0.3911
Spin= Alpha
Occup=  2.0000
    3        1.000000
Sym= A
Ene=    0.5959
Spin= Alpha
Occup=  0.0000
    1        0.130439
    2       -0.863428
    5        0.745860
    6        0.788155
    7        0.788155
Sym= A
Ene=    0.7268
Spin= Alpha
Occup=  0.0000
    4       -0.981914
    6        0.829084
    7       -0.829084
[End of Molden output from Dalton]
)";

  MoldenFile format;
  Molecule molecule;
  EXPECT_TRUE(format.readString(sparseMolden, molecule));
  ASSERT_EQ(format.error(), std::string());

  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);

  const auto moMatrix = basis->moMatrix();
  EXPECT_EQ(moMatrix.rows(), 7);
  EXPECT_EQ(moMatrix.cols(), 7);

  EXPECT_NEAR(moMatrix(0, 0), -0.994158, 1e-6);
  EXPECT_NEAR(moMatrix(1, 0), -0.026315, 1e-6);
  EXPECT_DOUBLE_EQ(moMatrix(2, 0), 0.0);
  EXPECT_DOUBLE_EQ(moMatrix(3, 0), 0.0);
  EXPECT_NEAR(moMatrix(4, 0), 0.004261, 1e-6);
  EXPECT_NEAR(moMatrix(3, 2), -0.607190, 1e-6);
  EXPECT_DOUBLE_EQ(moMatrix(0, 2), 0.0);
  EXPECT_DOUBLE_EQ(moMatrix(4, 2), 0.0);
  EXPECT_NEAR(moMatrix(2, 4), 1.0, 1e-6);
}

// Localized orbital sets (IAO/IBO, NBO, Pipek-Mezey) represent a reduced
// subspace, and some codes pad the [MO] section out to the full basis
// dimension with all-zero, zero-energy "orbitals". These are not real
// orbitals and must be dropped so the orbital list shows only the
// meaningful entries.
TEST(MoldenTest, dropsZeroPaddingOrbitals)
{
  static const char paddedMolden[] = R"([Molden Format]
[GTO]
    1 0
 s   6 1.00
     130.7093200    0.1543289700
      23.8088610    0.5353281400
       6.4436083    0.4446345400
       5.0331513    0.0000000000
       1.1695961    0.0000000000
       0.3803890    0.0000000000
 s   6 1.00
     130.7093200    0.0000000000
      23.8088610    0.0000000000
       6.4436083    0.0000000000
       5.0331513   -0.0999672300
       1.1695961    0.3995128300
       0.3803890    0.7001154700
 p   3 1.00
       5.0331513    0.1559162700
       1.1695961    0.6076837200
       0.3803890    0.3919573900

    2 0
 s   3 1.00
       3.4252509    0.1543289700
       0.6239137    0.5353281400
       0.1688554    0.4446345400

    3 0
 s   3 1.00
       3.4252509    0.1543289700
       0.6239137    0.5353281400
       0.1688554    0.4446345400

[Atoms] AU
O          1     8         0.0000000000         0.0000000000         0.226016913
H          2     1         0.0000000000         1.4396179285        -0.904063875
H          3     1         0.0000000000        -1.4396179285        -0.904063875
[5D7F]
[9G]
[MO]
Sym= A
Ene=  -20.2442
Spin= Alpha
Occup=  2.0000
    1       -0.994158
    2       -0.026315
    5        0.004261
    6        0.005841
    7        0.005841
Sym= A
Ene=   -1.2636
Spin= Alpha
Occup=  2.0000
    1        0.233172
    2       -0.837489
    5        0.126492
    6       -0.157787
    7       -0.157787
Sym= A
Ene=    0.0000
Spin= Alpha
Occup=  0.0000
    1        0.0000000000
    2        0.0000000000
    3        0.0000000000
    4        0.0000000000
    5        0.0000000000
    6        0.0000000000
    7        0.0000000000
Sym= A
Ene=    0.0000
Spin= Alpha
Occup=  0.0000
    1        0.0000000000
    2        0.0000000000
    3        0.0000000000
    4        0.0000000000
    5        0.0000000000
    6        0.0000000000
    7        0.0000000000
[End of Molden output]
)";

  MoldenFile format;
  Molecule molecule;
  EXPECT_TRUE(format.readString(paddedMolden, molecule));
  ASSERT_EQ(format.error(), std::string());

  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);

  const auto moMatrix = basis->moMatrix();
  // 7 basis functions, but only 2 real orbitals (2 zero-padding dropped).
  EXPECT_EQ(moMatrix.rows(), 7);
  EXPECT_EQ(moMatrix.cols(), 2);
  EXPECT_EQ(basis->molecularOrbitalCount(), 2u);

  // Energies and symmetry labels must be dropped alongside the coefficients.
  EXPECT_EQ(basis->moEnergy().size(), 2u);
  EXPECT_EQ(basis->symmetryLabels().size(), 2u);

  // The two surviving orbitals are the meaningful ones.
  EXPECT_NEAR(moMatrix(0, 0), -0.994158, 1e-6);
  EXPECT_NEAR(moMatrix(0, 1), 0.233172, 1e-6);
}

// Test that supportedOperations includes Write
TEST(MoldenTest, supportedOperations)
{
  MoldenFile format;
  auto ops = format.supportedOperations();
  EXPECT_TRUE(ops & FileFormat::Read);
  EXPECT_TRUE(ops & FileFormat::Write);
  EXPECT_TRUE(ops & FileFormat::File);
  EXPECT_TRUE(ops & FileFormat::Stream);
  EXPECT_TRUE(ops & FileFormat::String);
}

// Test basic write functionality
TEST(MoldenTest, basicWrite)
{
  MoldenFile format;
  Molecule molecule;

  // Read a test file first
  EXPECT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/molden/H2O.molden", molecule));
  ASSERT_EQ(format.error(), std::string());

  // Write to string
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));
  ASSERT_EQ(format.error(), std::string());

  // Verify key sections are present
  EXPECT_NE(output.find("[Molden Format]"), std::string::npos);
  EXPECT_NE(output.find("[Atoms]"), std::string::npos);
  EXPECT_NE(output.find("[GTO]"), std::string::npos);
  EXPECT_NE(output.find("[MO]"), std::string::npos);
}

// Round-trip test for atoms
TEST(MoldenTest, roundTripAtoms)
{
  MoldenFile format;
  Molecule molecule;

  // Read original file
  EXPECT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/molden/H2O.molden", molecule));
  ASSERT_EQ(format.error(), std::string());

  // Store original values
  size_t originalAtomCount = molecule.atomCount();
  std::vector<unsigned char> originalAtomicNumbers;
  std::vector<Vector3> originalPositions;

  for (size_t i = 0; i < molecule.atomCount(); ++i) {
    originalAtomicNumbers.push_back(molecule.atomicNumber(i));
    originalPositions.push_back(molecule.atomPosition3d(i));
  }

  // Write to string
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));

  // Read back
  MoldenFile format2;
  Molecule molecule2;
  EXPECT_TRUE(format2.readString(output, molecule2));
  ASSERT_EQ(format2.error(), std::string());

  // Verify atoms
  EXPECT_EQ(molecule2.atomCount(), originalAtomCount);

  for (size_t i = 0; i < molecule2.atomCount(); ++i) {
    EXPECT_EQ(molecule2.atomicNumber(i), originalAtomicNumbers[i]);

    Vector3 pos = molecule2.atomPosition3d(i);
    // Positions should match within reasonable tolerance (unit conversion)
    EXPECT_NEAR(pos.x(), originalPositions[i].x(), 1e-5);
    EXPECT_NEAR(pos.y(), originalPositions[i].y(), 1e-5);
    EXPECT_NEAR(pos.z(), originalPositions[i].z(), 1e-5);
  }
}

// Round-trip test for basis set
TEST(MoldenTest, roundTripBasisSet)
{
  MoldenFile format;
  Molecule molecule;

  // Read original file
  EXPECT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/molden/H2O.molden", molecule));
  ASSERT_EQ(format.error(), std::string());

  const auto* originalBasis =
    dynamic_cast<const GaussianSet*>(molecule.basisSet());
  ASSERT_NE(originalBasis, nullptr);

  // Store original basis set info
  size_t originalShellCount = originalBasis->symmetry().size();
  size_t originalMOCount = originalBasis->molecularOrbitalCount();

  // Write to string
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));

  // Read back
  MoldenFile format2;
  Molecule molecule2;
  EXPECT_TRUE(format2.readString(output, molecule2));
  ASSERT_EQ(format2.error(), std::string());

  const auto* newBasis = dynamic_cast<const GaussianSet*>(molecule2.basisSet());
  ASSERT_NE(newBasis, nullptr);

  // Verify basis set structure
  EXPECT_EQ(newBasis->symmetry().size(), originalShellCount);
  EXPECT_EQ(newBasis->molecularOrbitalCount(), originalMOCount);
}

// Round-trip test for molecular orbitals
TEST(MoldenTest, roundTripMolecularOrbitals)
{
  MoldenFile format;
  Molecule molecule;

  // Read original file
  EXPECT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/molden/H2O.molden", molecule));
  ASSERT_EQ(format.error(), std::string());

  const auto* originalBasis =
    dynamic_cast<const GaussianSet*>(molecule.basisSet());
  ASSERT_NE(originalBasis, nullptr);

  // Store original MO data
  auto originalEnergies = originalBasis->moEnergy();
  auto originalSymLabels = originalBasis->symmetryLabels();

  // Write to string
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));

  // Read back
  MoldenFile format2;
  Molecule molecule2;
  EXPECT_TRUE(format2.readString(output, molecule2));
  ASSERT_EQ(format2.error(), std::string());

  const auto* newBasis = dynamic_cast<const GaussianSet*>(molecule2.basisSet());
  ASSERT_NE(newBasis, nullptr);

  // Verify MO energies (converted through eV and back to Hartree)
  auto newEnergies = newBasis->moEnergy();
  ASSERT_EQ(newEnergies.size(), originalEnergies.size());

  for (size_t i = 0; i < newEnergies.size(); ++i) {
    // Allow some tolerance due to unit conversions
    EXPECT_NEAR(newEnergies[i], originalEnergies[i], 1e-6);
  }

  // Verify symmetry labels
  auto newSymLabels = newBasis->symmetryLabels();
  ASSERT_EQ(newSymLabels.size(), originalSymLabels.size());
}

// Test writing a molecule with vibration data
TEST(MoldenTest, writeVibrations)
{
  MoldenFile format;
  Molecule molecule;

  // Create a simple molecule with vibration data
  molecule.addAtom(8); // Oxygen
  molecule.addAtom(1); // Hydrogen
  molecule.addAtom(1); // Hydrogen

  molecule.setAtomPosition3d(0, Vector3(0.0, 0.0, 0.117));
  molecule.setAtomPosition3d(1, Vector3(0.0, 0.757, -0.469));
  molecule.setAtomPosition3d(2, Vector3(0.0, -0.757, -0.469));

  // Add vibration frequencies
  Array<double> frequencies;
  frequencies.push_back(1595.0); // Bending
  frequencies.push_back(3657.0); // Symmetric stretch
  frequencies.push_back(3756.0); // Asymmetric stretch
  molecule.setVibrationFrequencies(frequencies);

  // Add IR intensities
  Array<double> irIntensities;
  irIntensities.push_back(53.0);
  irIntensities.push_back(5.0);
  irIntensities.push_back(45.0);
  molecule.setVibrationIRIntensities(irIntensities);

  // Add normal mode displacements
  Array<Array<Vector3>> lx;

  // Mode 1 - bending
  Array<Vector3> mode1;
  mode1.push_back(Vector3(0.0, 0.0, 0.07));
  mode1.push_back(Vector3(0.0, 0.43, -0.56));
  mode1.push_back(Vector3(0.0, -0.43, -0.56));
  lx.push_back(mode1);

  // Mode 2 - symmetric stretch
  Array<Vector3> mode2;
  mode2.push_back(Vector3(0.0, 0.0, -0.07));
  mode2.push_back(Vector3(0.0, 0.58, 0.40));
  mode2.push_back(Vector3(0.0, -0.58, 0.40));
  lx.push_back(mode2);

  // Mode 3 - asymmetric stretch
  Array<Vector3> mode3;
  mode3.push_back(Vector3(0.0, 0.07, 0.0));
  mode3.push_back(Vector3(0.0, -0.43, -0.56));
  mode3.push_back(Vector3(0.0, -0.43, 0.56));
  lx.push_back(mode3);

  molecule.setVibrationLx(lx);

  // Write to string
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));
  ASSERT_EQ(format.error(), std::string());

  // Verify vibration sections are present
  EXPECT_NE(output.find("[FREQ]"), std::string::npos);
  EXPECT_NE(output.find("[FR-COORD]"), std::string::npos);
  EXPECT_NE(output.find("[FR-NORM-COORD]"), std::string::npos);
  EXPECT_NE(output.find("[INT]"), std::string::npos);
  EXPECT_NE(output.find("vibration 1"), std::string::npos);
  EXPECT_NE(output.find("vibration 2"), std::string::npos);
  EXPECT_NE(output.find("vibration 3"), std::string::npos);

  // Read back and verify
  MoldenFile format2;
  Molecule molecule2;
  EXPECT_TRUE(format2.readString(output, molecule2));
  ASSERT_EQ(format2.error(), std::string());

  auto readFreq = molecule2.vibrationFrequencies();
  ASSERT_EQ(readFreq.size(), 3);
  EXPECT_NEAR(readFreq[0], 1595.0, 1.0);
  EXPECT_NEAR(readFreq[1], 3657.0, 1.0);
  EXPECT_NEAR(readFreq[2], 3756.0, 1.0);

  auto readIR = molecule2.vibrationIRIntensities();
  ASSERT_EQ(readIR.size(), 3);
  EXPECT_NEAR(readIR[0], 53.0, 0.1);
  EXPECT_NEAR(readIR[1], 5.0, 0.1);
  EXPECT_NEAR(readIR[2], 45.0, 0.1);
}

// Test writing multiple coordinate sets (geometries)
TEST(MoldenTest, writeGeometries)
{
  MoldenFile format;
  Molecule molecule;

  // Create a simple molecule
  molecule.addAtom(8); // Oxygen
  molecule.addAtom(1); // Hydrogen
  molecule.addAtom(1); // Hydrogen

  // Set initial coordinates
  molecule.setAtomPosition3d(0, Vector3(0.0, 0.0, 0.117));
  molecule.setAtomPosition3d(1, Vector3(0.0, 0.757, -0.469));
  molecule.setAtomPosition3d(2, Vector3(0.0, -0.757, -0.469));

  // Add multiple coordinate sets (simulating an optimization)
  Array<Vector3> coords1;
  coords1.push_back(Vector3(0.0, 0.0, 0.117));
  coords1.push_back(Vector3(0.0, 0.757, -0.469));
  coords1.push_back(Vector3(0.0, -0.757, -0.469));
  molecule.setCoordinate3d(coords1, 0);

  Array<Vector3> coords2;
  coords2.push_back(Vector3(0.0, 0.0, 0.120));
  coords2.push_back(Vector3(0.0, 0.760, -0.470));
  coords2.push_back(Vector3(0.0, -0.760, -0.470));
  molecule.setCoordinate3d(coords2, 1);

  Array<Vector3> coords3;
  coords3.push_back(Vector3(0.0, 0.0, 0.115));
  coords3.push_back(Vector3(0.0, 0.755, -0.468));
  coords3.push_back(Vector3(0.0, -0.755, -0.468));
  molecule.setCoordinate3d(coords3, 2);

  ASSERT_EQ(molecule.coordinate3dCount(), 3);

  // Write to string
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));
  ASSERT_EQ(format.error(), std::string());

  // Verify geometry section is present
  EXPECT_NE(output.find("[GEOMETRIES]"), std::string::npos);
  EXPECT_NE(output.find("Frame 1"), std::string::npos);
  EXPECT_NE(output.find("Frame 2"), std::string::npos);
  EXPECT_NE(output.find("Frame 3"), std::string::npos);
}

// Test file round-trip (read file, write file, read back)
TEST(MoldenTest, fileRoundTrip)
{
  MoldenFile format;
  Molecule molecule;

  // Read original file
  EXPECT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/molden/H2O.molden", molecule));
  ASSERT_EQ(format.error(), std::string());

  // Write to temp file
  EXPECT_TRUE(format.writeFile("h2o_roundtrip.molden", molecule));
  ASSERT_EQ(format.error(), std::string());

  // Read back
  MoldenFile format2;
  Molecule molecule2;
  EXPECT_TRUE(format2.readFile("h2o_roundtrip.molden", molecule2));
  ASSERT_EQ(format2.error(), std::string());

  // Verify basic properties match
  EXPECT_EQ(molecule2.atomCount(), molecule.atomCount());

  // Verify atoms
  for (size_t i = 0; i < molecule.atomCount(); ++i) {
    EXPECT_EQ(molecule2.atomicNumber(i), molecule.atomicNumber(i));
  }

  // Verify basis set exists
  EXPECT_NE(molecule2.basisSet(), nullptr);
}

// Test writing SF4 (larger molecule with d orbitals)
TEST(MoldenTest, roundTripSF4)
{
  MoldenFile format;
  Molecule molecule;

  // Read SF4 file (has d orbitals)
  EXPECT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/molden/SF4.molden", molecule));
  ASSERT_EQ(format.error(), std::string());

  ASSERT_EQ(molecule.atomCount(), 5);

  // Write to string
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));
  ASSERT_EQ(format.error(), std::string());

  // Read back
  MoldenFile format2;
  Molecule molecule2;
  EXPECT_TRUE(format2.readString(output, molecule2));
  ASSERT_EQ(format2.error(), std::string());

  EXPECT_EQ(molecule2.atomCount(), 5);

  // Verify sulfur atom
  EXPECT_EQ(molecule2.atomicNumber(0), 16); // S

  // Verify fluorine atoms
  for (size_t i = 1; i < 5; ++i) {
    EXPECT_EQ(molecule2.atomicNumber(i), 9); // F
  }
}

// Test that empty molecule can be written
TEST(MoldenTest, writeEmptyMolecule)
{
  MoldenFile format;
  Molecule molecule;

  // Write empty molecule (just atoms section with nothing in it)
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));
  ASSERT_EQ(format.error(), std::string());

  // Should at least have the header
  EXPECT_NE(output.find("[Molden Format]"), std::string::npos);
  EXPECT_NE(output.find("[Atoms]"), std::string::npos);
}

// Test writing molecule without basis set
TEST(MoldenTest, writeNoBasisSet)
{
  MoldenFile format;
  Molecule molecule;

  // Create a simple molecule without basis set
  molecule.addAtom(6); // Carbon
  molecule.addAtom(1); // Hydrogen
  molecule.addAtom(1);
  molecule.addAtom(1);
  molecule.addAtom(1);

  molecule.setAtomPosition3d(0, Vector3(0.0, 0.0, 0.0));
  molecule.setAtomPosition3d(1, Vector3(1.09, 0.0, 0.0));
  molecule.setAtomPosition3d(2, Vector3(-0.36, 1.03, 0.0));
  molecule.setAtomPosition3d(3, Vector3(-0.36, -0.51, 0.89));
  molecule.setAtomPosition3d(4, Vector3(-0.36, -0.51, -0.89));

  // Write to string
  std::string output;
  EXPECT_TRUE(format.writeString(output, molecule));
  ASSERT_EQ(format.error(), std::string());

  // Should have atoms but no GTO or MO sections
  EXPECT_NE(output.find("[Molden Format]"), std::string::npos);
  EXPECT_NE(output.find("[Atoms]"), std::string::npos);
  EXPECT_NE(output.find("C "), std::string::npos);
  EXPECT_NE(output.find("H "), std::string::npos);

  // Should NOT have GTO or MO sections (no basis set)
  EXPECT_EQ(output.find("[GTO]"), std::string::npos);
  EXPECT_EQ(output.find("[MO]"), std::string::npos);
}

// Regression test: malformed GTO section should fail gracefully.
TEST(MoldenTest, invalidGtoDoesNotCrash)
{
  MoldenFile format;
  Molecule molecule;

  const std::string input = "[Molden Format]\n"
                            "[Atoms]\n"
                            "O 1 8 0.0 0.0 0.0\n"
                            "[GTO]\n"
                            " 1 0\n"
                            " s 1 1.0\n"
                            "\n";

  EXPECT_FALSE(format.readString(input, molecule));
  EXPECT_NE(format.error(), std::string());
}

namespace {

using Normalization = GaussianSet::PrimitiveNormalization;

// Reads a Molden file and returns how its coefficients were interpreted.
// A missing file is a test failure, not a skip.
Normalization normalizationOf(const std::string& path)
{
  MoldenFile format;
  Molecule molecule;
  EXPECT_TRUE(format.readFile(path, molecule)) << path << format.error();
  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());
  EXPECT_NE(basis, nullptr) << path;
  return basis != nullptr ? basis->primitiveNormalization()
                          : Normalization::Normalize;
}

} // namespace

// xtb and ORCA include the radial normalization in the coefficients, the
// other programs do not. Found from the self-overlap of the s and p shells.
TEST(MoldenTest, detectsPrimitiveNormalizationConvention)
{
  const std::string qtaim = AVOGADRO_DATA "/data/qtaim/h2o-hf-631gd/";
  // xtb (Cartesian d)
  EXPECT_EQ(normalizationOf(AVOGADRO_DATA "/data/molden/H2O.molden"),
            Normalization::RadialIncluded);
  EXPECT_EQ(normalizationOf(AVOGADRO_DATA "/data/molden/SF4.molden"),
            Normalization::RadialIncluded);
  EXPECT_EQ(normalizationOf(qtaim + "xtb-gfn2/h2o.molden"),
            Normalization::RadialIncluded);
  // ORCA (orca_2mkl)
  EXPECT_EQ(normalizationOf(AVOGADRO_DATA "/data/molden/no2.molden"),
            Normalization::RadialIncluded);
  EXPECT_EQ(normalizationOf(qtaim + "orca-hf-6-31gd-5d/h2o.molden"),
            Normalization::RadialIncluded);
  // Psi4 and PySCF, with Cartesian and spherical d
  for (const char* folder : { "psi4-hf-6-31gd-6d", "psi4-hf-6-31gd-5d",
                              "pyscf-hf-6-31gd-6d", "pyscf-hf-6-31gd-5d" })
    EXPECT_EQ(normalizationOf(qtaim + folder + "/h2o.molden"),
              Normalization::Normalize)
      << folder;
}

// STO-3G coefficients are those of normalized primitives (Gaussian style).
TEST(MoldenTest, standardCoefficientsStayNormalized)
{
  static const char sto3g[] = R"([Molden Format]
[Atoms] Angs
H     1     1   0.0   0.0   0.0
[GTO]
    1 0
 s   3 1.00
       3.42525091    0.15432897
       0.62391373    0.53532814
       0.16885540    0.44463454

[MO]
 Sym= a
 Ene= -0.5
 Spin= Alpha
 Occup= 1.0
    1   1.0
)";
  MoldenFile format;
  Molecule molecule;
  ASSERT_TRUE(format.readString(sto3g, molecule)) << format.error();
  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->primitiveNormalization(), Normalization::Normalize);
  EXPECT_EQ(format.error(), std::string());
}

namespace {

// An s shell of two primitives and an f shell of one, on one atom. The
// s coefficients include N_axis, as xtb and ORCA write them; the f shell
// coefficient is arbitrary. With withSP, a one-primitive sp shell (also
// including N_axis) sits between them. One MO whose coefficients are 1..n.
std::string radialIncludedMolden(const std::string& title, bool withSP = false)
{
  const double a1 = 1.0, a2 = 0.3;
  const auto axis = [](double a) { return std::pow(2.0 * a / M_PI, 0.75); };
  // contraction of normalized primitives with unit self-overlap
  double d1 = 0.6, d2 = 0.5;
  const double overlap =
    d1 * d1 + d2 * d2 +
    2.0 * d1 * d2 * std::pow(2.0 * std::sqrt(a1 * a2) / (a1 + a2), 1.5);
  d1 /= std::sqrt(overlap);
  d2 /= std::sqrt(overlap);
  std::ostringstream out;
  out.precision(15);
  out << "[Molden Format]\n[Title]\n"
      << title << "\n[Atoms] AU\n"
      << "H     1     1   0.0   0.0   0.0\n[7F]\n[GTO]\n    1 0\n"
      << " s   2 1.00\n  " << a1 << " " << d1 * axis(a1) << "\n  " << a2 << " "
      << d2 * axis(a2) << "\n";
  if (withSP) {
    const double a = 0.5;
    out << " sp   1 1.00\n  " << a << " " << axis(a) << " "
        << axis(a) * std::sqrt(4.0 * a) << "\n";
  }
  out << " f   1 1.00\n  " << 0.8 << " " << 0.25
      << "\n\n[MO]\n Sym= a\n Ene= -0.5\n Spin= Alpha\n Occup= 2.0\n";
  for (int i = 1; i <= (withSP ? 12 : 8); ++i)
    out << "    " << i << "   " << i << ".0\n";
  return out.str();
}

} // namespace

// ORCA's f coefficients are scaled by 1/sqrt(15) and its m = +3 and -3
// functions (positions 5 and 6 of the seven, after the s function) negated.
TEST(MoldenTest, orcaSphericalFConversion)
{
  MoldenFile orca;
  Molecule orcaMolecule;
  ASSERT_TRUE(orca.readString(
    radialIncludedMolden("Molden file created by orca_2mkl for BaseName=x"),
    orcaMolecule))
    << orca.error();
  const auto* orcaBasis =
    dynamic_cast<const GaussianSet*>(orcaMolecule.basisSet());
  ASSERT_NE(orcaBasis, nullptr);
  EXPECT_EQ(orcaBasis->primitiveNormalization(), Normalization::RadialIncluded);
  ASSERT_EQ(orcaBasis->gtoC().size(), 3u);
  EXPECT_NEAR(orcaBasis->gtoC()[2], 0.25 / std::sqrt(15.0), 1e-15);
  const auto orcaMos = orcaBasis->moMatrix();
  ASSERT_EQ(orcaMos.rows(), 8);
  // MO coefficients 1..8: s, then f m = 0, +1, -1, +2, -2, +3, -3
  const double flipped[8] = { 1, 2, 3, 4, 5, 6, -7, -8 };
  for (int i = 0; i < 8; ++i)
    EXPECT_EQ(orcaMos(i, 0), flipped[i]) << i;

  // Without the ORCA title it is the xtb convention: nothing is changed.
  MoldenFile xtb;
  Molecule xtbMolecule;
  ASSERT_TRUE(xtb.readString(radialIncludedMolden(""), xtbMolecule))
    << xtb.error();
  const auto* xtbBasis =
    dynamic_cast<const GaussianSet*>(xtbMolecule.basisSet());
  ASSERT_NE(xtbBasis, nullptr);
  EXPECT_EQ(xtbBasis->primitiveNormalization(), Normalization::RadialIncluded);
  EXPECT_EQ(xtbBasis->gtoC()[2], 0.25);
  const auto xtbMos = xtbBasis->moMatrix();
  for (int i = 0; i < 8; ++i)
    EXPECT_EQ(xtbMos(i, 0), i + 1.0) << i;
}

// The ORCA f conversion with a one-primitive sp shell before the f shell:
// it shifts the f functions by the four sp functions.
TEST(MoldenTest, orcaSphericalFConversionAfterSP)
{
  MoldenFile orca;
  Molecule molecule;
  ASSERT_TRUE(
    orca.readString(radialIncludedMolden(
                      "Molden file created by orca_2mkl for BaseName=x", true),
                    molecule))
    << orca.error();
  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->primitiveNormalization(), Normalization::RadialIncluded);
  // primitives in order: s (2), sp's s, sp's p, f
  ASSERT_EQ(basis->gtoC().size(), 5u);
  EXPECT_NEAR(basis->gtoC()[4], 0.25 / std::sqrt(15.0), 1e-15);
  const auto mos = basis->moMatrix();
  ASSERT_EQ(mos.rows(), 12);
  // s (1), sp (4), then f m = 0, +1, -1, +2, -2, +3, -3
  const double expected[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, -11, -12 };
  for (int i = 0; i < 12; ++i)
    EXPECT_EQ(mos(i, 0), expected[i]) << i;
}

namespace {

// A one-atom Molden file with the given [GTO] shells (the text after the
// "1 0" line) and nBasis spherical basis functions, in one MO.
std::string moldenWithShells(const std::string& shells, int nBasis)
{
  std::ostringstream out;
  out << "[Molden Format]\n[Atoms] AU\nH     1     1   0.0   0.0   0.0\n"
      << "[5D]\n[GTO]\n    1 0\n"
      << shells << "\n[MO]\n Sym= a\n Ene= -0.5\n Spin= Alpha\n"
      << " Occup= 2.0\n";
  for (int i = 1; i <= nBasis; ++i)
    out << "    " << i << "   " << i << ".0\n";
  return out.str();
}

Normalization normalizationOfString(const std::string& text)
{
  MoldenFile format;
  Molecule molecule;
  EXPECT_TRUE(format.readString(text, molecule)) << format.error();
  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());
  EXPECT_NE(basis, nullptr);
  return basis != nullptr ? basis->primitiveNormalization()
                          : Normalization::Normalize;
}

// A contracted s shell whose coefficients include N_axis (as in
// radialIncludedMolden()), so that only the radial convention fits.
std::string radialContractedS()
{
  const double a1 = 1.0, a2 = 0.3;
  const auto axis = [](double a) { return std::pow(2.0 * a / M_PI, 0.75); };
  double d1 = 0.6, d2 = 0.5;
  const double overlap =
    d1 * d1 + d2 * d2 +
    2.0 * d1 * d2 * std::pow(2.0 * std::sqrt(a1 * a2) / (a1 + a2), 1.5);
  d1 /= std::sqrt(overlap);
  d2 /= std::sqrt(overlap);
  std::ostringstream out;
  out.precision(15);
  out << " s   2 1.00\n  " << a1 << " " << d1 * axis(a1) << "\n  " << a2 << " "
      << d2 * axis(a2) << "\n";
  return out.str();
}

} // namespace

// With only one-primitive s and p shells, the single coefficient still shows
// the convention: N_axis(a, l) when radial normalization is included, 1 when
// the primitive is normalized.
TEST(MoldenTest, singlePrimitiveShellsDetectConvention)
{
  const double a = 0.9;
  const double axis = std::pow(2.0 * a / M_PI, 0.75);
  for (bool radial : { true, false }) {
    std::ostringstream shells;
    shells.precision(15);
    const double s = radial ? axis : 1.0;
    const double p = radial ? axis * std::sqrt(4.0 * a) : 1.0;
    shells << " s   1 1.00\n  " << a << " " << s << "\n p   1 1.00\n  " << a
           << " " << p << "\n d   1 1.00\n  0.8 0.25\n";
    EXPECT_EQ(normalizationOfString(moldenWithShells(shells.str(), 9)),
              radial ? Normalization::RadialIncluded : Normalization::Normalize)
      << (radial ? "radial" : "standard");
  }
}

// Exponent pi/2 has N_axis = 1 for s, so both conventions give a self-overlap
// of 1: the shell says nothing and must not veto the next one.
TEST(MoldenTest, ambiguousShellIsSkipped)
{
  std::ostringstream shells;
  shells.precision(15);
  shells << " s   2 1.00\n  " << M_PI / 2.0 << " 0.5\n  " << M_PI / 2.0
         << " 0.5\n"
         << radialContractedS();
  EXPECT_EQ(normalizationOfString(moldenWithShells(shells.str(), 2)),
            Normalization::RadialIncluded);
}

// A shell with more primitives than any real contraction is skipped (it
// neither confirms nor vetoes), here a standard-convention one before a
// radial-included one.
TEST(MoldenTest, oversizedShellIsSkipped)
{
  std::ostringstream shells;
  shells.precision(15);
  shells << " s   101 1.00\n";
  double a = 0.1;
  for (int k = 0; k < 101; ++k, a *= 1.1)
    shells << "  " << a << " 0.1\n";
  shells << radialContractedS();
  EXPECT_EQ(normalizationOfString(moldenWithShells(shells.str(), 2)),
            Normalization::RadialIncluded);
}

// Tabs separate columns just as spaces do, in atom, shell, primitive and
// orbital lines alike.
TEST(MoldenTest, tabSeparatedColumns)
{
  static const char tabbed[] = "[Molden Format]\n"
                               "[Atoms] Angs\n"
                               "H\t1\t1\t0.0\t0.0\t0.0\n"
                               "H\t2\t1\t0.0\t0.0\t0.74\n"
                               "[GTO]\n"
                               "1\t0\n"
                               " s\t1\t1.00\n"
                               "\t3.42525091\t0.15432897\n"
                               "\n"
                               "2\t0\n"
                               " s\t1\t1.00\n"
                               "\t3.42525091\t0.15432897\n"
                               "\n"
                               "[MO]\n"
                               "Sym=\tA\n"
                               "Ene=\t-0.5\n"
                               "Spin=\tAlpha\n"
                               "Occup=\t2.0\n"
                               "1\t0.5\n"
                               "2\t0.25\n";
  MoldenFile format;
  Molecule molecule;
  ASSERT_TRUE(format.readString(tabbed, molecule)) << format.error();
  ASSERT_EQ(molecule.atomCount(), 2);
  EXPECT_EQ(molecule.atom(1).atomicNumber(), 1);
  EXPECT_NEAR(molecule.atom(1).position3d().z(), 0.74, 1e-9);

  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  const auto moMatrix = basis->moMatrix();
  ASSERT_EQ(moMatrix.rows(), 2);
  ASSERT_EQ(moMatrix.cols(), 1);
  EXPECT_NEAR(moMatrix(0, 0), 0.5, 1e-9);
  EXPECT_NEAR(moMatrix(1, 0), 0.25, 1e-9);
  ASSERT_EQ(basis->moEnergy().size(), 1u);
  EXPECT_NEAR(basis->moEnergy()[0], -0.5 * 27.211386, 1e-4);
}

namespace {

std::string readTextFile(const std::string& path)
{
  std::ifstream file(path);
  std::stringstream buffer;
  buffer << file.rdbuf();
  return buffer.str();
}

// Fortran writes double precision exponents as 1.5D-03 rather than 1.5E-03.
std::string withFortranExponents(const std::string& text)
{
  std::string result = text;
  for (size_t i = 1; i + 1 < result.size(); ++i) {
    if (result[i] == 'E' &&
        std::isdigit(static_cast<unsigned char>(result[i - 1])) &&
        (result[i + 1] == '+' || result[i + 1] == '-'))
      result[i] = 'D';
  }
  return result;
}

} // namespace

// The characters 5D (or 7F, 9G) in the data are not a [5D] section header:
// an exponent like 1.5D-03 was taken for one, and the line was dropped.
TEST(MoldenTest, fortranExponentsAreNotSphericalDirectives)
{
  const std::string original =
    readTextFile(AVOGADRO_DATA "/data/molden/H2O.molden");
  ASSERT_FALSE(original.empty());
  const std::string converted = withFortranExponents(original);
  // The file must actually contain the trap, in the atom list.
  ASSERT_NE(converted.find("5D-0"), std::string::npos);
  ASSERT_NE(converted, original);

  MoldenFile referenceFormat;
  Molecule reference;
  ASSERT_TRUE(referenceFormat.readString(original, reference));
  MoldenFile format;
  Molecule molecule;
  ASSERT_TRUE(format.readString(converted, molecule)) << format.error();

  ASSERT_EQ(molecule.atomCount(), reference.atomCount());
  for (Avogadro::Index i = 0; i < reference.atomCount(); ++i) {
    EXPECT_EQ(molecule.atom(i).atomicNumber(),
              reference.atom(i).atomicNumber());
    EXPECT_LT(
      (molecule.atom(i).position3d() - reference.atom(i).position3d()).norm(),
      1e-12);
  }

  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  auto* referenceBasis = dynamic_cast<GaussianSet*>(reference.basisSet());
  ASSERT_NE(basis, nullptr);
  ASSERT_NE(referenceBasis, nullptr);
  EXPECT_EQ(basis->symmetry(), referenceBasis->symmetry());
  EXPECT_EQ(basis->atomIndices(), referenceBasis->atomIndices());
  EXPECT_EQ(basis->gtoA(), referenceBasis->gtoA());
  EXPECT_EQ(basis->gtoC(), referenceBasis->gtoC());
  EXPECT_EQ(basis->electronCount(), referenceBasis->electronCount());
  ASSERT_EQ(basis->molecularOrbitalCount(),
            referenceBasis->molecularOrbitalCount());
  EXPECT_TRUE(basis->moMatrix().isApprox(referenceBasis->moMatrix(), 1e-14));
}

namespace {

// H2O.molden with the given text inserted before its [MO] section.
std::string h2oWithSectionBeforeMO(const std::string& section)
{
  std::string text = readTextFile(AVOGADRO_DATA "/data/molden/H2O.molden");
  const auto pos = text.find("[MO]");
  EXPECT_NE(pos, std::string::npos);
  text.insert(pos, section);
  return text;
}

} // namespace

// Reading [FR-NORM-COORD] or [INT] ends at the next section header, which
// was consumed unless the counts matched the number of frequencies.
TEST(MoldenTest, sectionAfterVibrationsIsKept)
{
  const unsigned int expectedMOs = [] {
    MoldenFile format;
    Molecule molecule;
    EXPECT_TRUE(
      format.readFile(AVOGADRO_DATA "/data/molden/H2O.molden", molecule));
    return dynamic_cast<GaussianSet*>(molecule.basisSet())
      ->molecularOrbitalCount();
  }();
  ASSERT_GT(expectedMOs, 0u);

  // Three frequencies but two modes.
  const std::string modes =
    "[FREQ]\n 1000.0\n 2000.0\n 3000.0\n"
    "[FR-NORM-COORD]\n"
    " vibration 1\n 0.0 0.0 0.1\n 0.0 0.0 0.2\n 0.0 0.0 0.3\n"
    " vibration 2\n 0.0 0.1 0.0\n 0.0 0.2 0.0\n 0.0 0.3 0.0\n";
  // Three frequencies but two intensities.
  const std::string intensities =
    "[FREQ]\n 1000.0\n 2000.0\n 3000.0\n[INT]\n 1.0\n 2.0\n";

  for (const std::string& section : { modes, intensities }) {
    MoldenFile format;
    Molecule molecule;
    ASSERT_TRUE(format.readString(h2oWithSectionBeforeMO(section), molecule))
      << format.error();
    auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
    ASSERT_NE(basis, nullptr);
    EXPECT_EQ(basis->molecularOrbitalCount(), expectedMOs) << section;
  }
}

// An orbital with a header and no coefficients was parsed again from its
// second line, counting its occupation once per header line.
TEST(MoldenTest, orbitalWithoutCoefficientsCountsOccupationOnce)
{
  const std::string original =
    readTextFile(AVOGADRO_DATA "/data/molden/H2O.molden");
  const auto gto = original.find("[GTO]");
  const auto mo = original.find("[MO]");
  ASSERT_NE(gto, std::string::npos);
  ASSERT_NE(mo, std::string::npos);
  ASSERT_LT(gto, mo);

  const auto electronCount = [](const std::string& text) {
    MoldenFile format;
    Molecule molecule;
    EXPECT_TRUE(format.readString(text, molecule)) << format.error();
    auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
    EXPECT_NE(basis, nullptr);
    return basis != nullptr ? basis->electronCount() : 0u;
  };
  const unsigned int electrons = electronCount(original);
  ASSERT_GT(electrons, 0u);

  const std::string emptyOrbital =
    "\nSym= 9a\nEne= 1.0\nSpin= Alpha\nOccup= 2.0\n";

  // With the basis known, it is dropped like an all-zero padding orbital.
  EXPECT_EQ(electronCount(original + emptyOrbital + "[FREQ]\n 1000.0\n"),
            electrons);

  // With [MO] before [GTO], occupations are counted as they are read.
  const std::string orbitalsFirst = original.substr(0, gto) +
                                    original.substr(mo) + emptyOrbital +
                                    original.substr(gto, mo - gto);
  EXPECT_EQ(electronCount(orbitalsFirst), electrons + 2);
}

namespace {

// One atom with a d, an f and a g shell, after the given directive lines.
void readShellTypes(const std::string& directives, std::vector<int>& types)
{
  const std::string text = "[Molden Format]\n[Atoms] AU\nH 1 1 0.0 0.0 0.0\n" +
                           directives +
                           "[GTO]\n    1 0\n"
                           " d   1 1.00\n   1.0   1.0\n"
                           " f   1 1.00\n   1.0   1.0\n"
                           " g   1 1.00\n   1.0   1.0\n\n";
  MoldenFile format;
  Molecule molecule;
  EXPECT_TRUE(format.readString(text, molecule)) << format.error();
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  types = basis->symmetry();
}

} // namespace

// The Molden format: "[5D] ... 'spherical' D and F functions (5 D and 7 F)",
// [5D7F] is the same, [5D10F] is spherical D with Cartesian F, [7F] is
// spherical F and [9G] is spherical G.
TEST(MoldenTest, sphericalFunctionDirectives)
{
  using O = GaussianSet;
  struct Form
  {
    const char* header;
    int d, f, g;
  };
  const Form forms[] = {
    { "", O::D, O::F, O::G },
    { "[5D]\n", O::D5, O::F7, O::G },
    { "[5d]\n", O::D5, O::F7, O::G },
    { "[5D7F]\n", O::D5, O::F7, O::G },
    { "[5D10F]\n", O::D5, O::F, O::G },
    { "[7F]\n", O::D, O::F7, O::G },
    { "[9G]\n", O::D, O::F, O::G9 },
    { "[5D]\n[7F]\n[9G]\n", O::D5, O::F7, O::G9 },
    { "[5D10F]\n[9G]\n", O::D5, O::F, O::G9 },
  };
  for (const Form& form : forms) {
    std::vector<int> types;
    readShellTypes(form.header, types);
    ASSERT_EQ(types.size(), static_cast<size_t>(3)) << form.header;
    EXPECT_EQ(types[0], form.d) << form.header;
    EXPECT_EQ(types[1], form.f) << form.header;
    EXPECT_EQ(types[2], form.g) << form.header;
  }
}

// ORCA H2O HF/cc-pVTZ writes [5D], [7F] and [9G]. With only [5D] the f
// functions are still spherical, so the orbitals stay normalized.
TEST(MoldenTest, bareFiveDMakesFSpherical)
{
  std::string text = readTextFile(
    AVOGADRO_DATA "/data/qtaim/h2o-hf-ccpvtz/orca-hf-cc-pvtz/h2o.molden");
  ASSERT_FALSE(text.empty());
  const auto pos = text.find("[7F]");
  ASSERT_NE(pos, std::string::npos);
  text.erase(pos, 5);

  MoldenFile format;
  Molecule molecule;
  ASSERT_TRUE(format.readString(text, molecule)) << format.error();
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  bool sawF7 = false;
  for (int type : basis->symmetry()) {
    EXPECT_NE(type, GaussianSet::F);
    sawF7 = sawF7 || type == GaussianSet::F7;
  }
  EXPECT_TRUE(sawF7);

  // Occupied MOs integrate to one only with the right f functions.
  const unsigned int occupied = basis->electronCount() / 2;
  ASSERT_GT(occupied, 0u);
  Avogadro::Core::GaussianSetTools tools(&molecule);
  Avogadro::Core::Cube cube;
  ASSERT_TRUE(cube.setLimits(molecule, 0.2f, 4.0f));
  const double voxel = static_cast<double>(cube.spacing().x()) *
                       static_cast<double>(cube.spacing().y()) *
                       static_cast<double>(cube.spacing().z()) *
                       std::pow(Avogadro::ANGSTROM_TO_BOHR, 3.0);
  for (unsigned int mo = 0; mo < occupied; ++mo) {
    ASSERT_TRUE(tools.calculateMolecularOrbital(cube, static_cast<int>(mo)));
    double sum = 0.0;
    for (float value : *cube.data())
      sum += static_cast<double>(value) * value;
    // the 1s core orbital is too sharp for this grid
    if (mo > 0)
      EXPECT_NEAR(sum * voxel, 1.0, 0.02) << "MO " << mo + 1;
  }
}

// Occupations outside zero to two are clamped, so that a damaged file cannot
// overflow the electron count (found by the fuzzer).
TEST(MoldenTest, occupationsOutOfRange)
{
  std::string input = "[Molden Format]\n"
                      "[Atoms] Angs\n"
                      "H 1 1 0.0 0.0 0.0\n"
                      "H 2 1 0.0 0.0 0.74\n"
                      "[GTO]\n"
                      "1 0\n"
                      " s 1 1.00\n"
                      " 3.42525091 0.15432897\n"
                      "\n"
                      "2 0\n"
                      " s 1 1.00\n"
                      " 3.42525091 0.15432897\n"
                      "\n"
                      "[MO]\n";
  // two, two, two, none, none and one electrons
  for (const char* occupation :
       { "2000000000", "2000000000", "1e300", "-2000000000", "nan", "1.0" }) {
    input += std::string("Ene= -0.5\nSpin= Alpha\nOccup= ") + occupation +
             "\n1 0.5\n2 0.25\n";
  }

  MoldenFile format;
  Molecule molecule;
  ASSERT_TRUE(format.readString(input, molecule)) << format.error();
  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->molecularOrbitalCount(), 6u);
  EXPECT_EQ(basis->electronCount(), 7u);
}

// Number of eigenvalues above a threshold of a symmetric positive
// semidefinite matrix (the rank, here).
static int positiveRank(const Avogadro::MatrixX& matrix)
{
  Eigen::SelfAdjointEigenSolver<Avogadro::MatrixX> solver(matrix);
  int rank = 0;
  for (Eigen::Index i = 0; i < solver.eigenvalues().size(); ++i)
    if (solver.eigenvalues()(i) > 1.0e-6)
      ++rank;
  return rank;
}

// Open-shell electron counts. no2.molden (NO2 doublet from ORCA) lists 42 alpha
// orbitals ("Spin= Alpha") followed by 42 beta ones ("Spin=Beta"). Twelve of
// the alpha orbitals have "Occup= 1.000000" (the last at line 583) and eleven
// of the beta ones do (the last at line 2469): 12 + 11 = 23 electrons.
TEST(MoldenTest, unrestrictedElectronCounts)
{
  MoldenFile format;
  Molecule molecule;
  ASSERT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/molden/no2.molden", molecule))
    << format.error();

  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->scfType(), Avogadro::Core::Uhf);

  EXPECT_EQ(basis->electronCount(BasisSet::Alpha), 12u);
  EXPECT_EQ(basis->electronCount(BasisSet::Beta), 11u);
  EXPECT_EQ(basis->molecularOrbitalCount(BasisSet::Alpha), 42u);
  EXPECT_EQ(basis->molecularOrbitalCount(BasisSet::Beta), 42u);

  // MO numbers count from one
  EXPECT_EQ(basis->homo(BasisSet::Alpha), 12u);
  EXPECT_EQ(basis->lumo(BasisSet::Alpha), 13u);
  // the default type is the highest occupied orbital of either spin
  EXPECT_EQ(basis->homo(), 12u);
  EXPECT_EQ(basis->lumo(), 13u);
  EXPECT_EQ(basis->homo(BasisSet::Beta), 11u);
  EXPECT_EQ(basis->lumo(BasisSet::Beta), 12u);

  // The alpha and beta densities, (P + Ps) / 2 and (P - Ps) / 2, are built
  // from the occupied orbitals only, which are linearly independent, so their
  // ranks are the numbers of electrons of each spin.
  ASSERT_TRUE(basis->generateDensityMatrix());
  ASSERT_TRUE(basis->generateSpinDensityMatrix());
  const Avogadro::MatrixX& density = basis->densityMatrix();
  const Avogadro::MatrixX& spin = basis->spinDensityMatrix();
  ASSERT_EQ(density.rows(), basis->moMatrix(BasisSet::Alpha).rows());
  ASSERT_EQ(spin.rows(), density.rows());
  const Avogadro::MatrixX alphaDensity = 0.5 * (density + spin);
  const Avogadro::MatrixX betaDensity = 0.5 * (density - spin);
  EXPECT_EQ(positiveRank(alphaDensity), 12);
  EXPECT_EQ(positiveRank(betaDensity), 11);

  // NO2 has one unpaired electron: the spin density integrates to one.
  Avogadro::Core::Cube cube;
  ASSERT_TRUE(cube.setLimits(molecule, 0.2f, 4.0f)); // Angstrom
  const Avogadro::Core::GaussianSetTools tools(&molecule);
  ASSERT_TRUE(tools.calculateSpinDensity(cube));
  double sum = 0.0;
  for (float value : *cube.data())
    sum += value;
  const double voxel = // in bohr^3
    (cube.spacing() * Avogadro::ANGSTROM_TO_BOHR_D).prod();
  EXPECT_NEAR(sum * voxel, 1.0, 0.02);
}
