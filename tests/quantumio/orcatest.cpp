/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "quantumiotests.h"

#include <gtest/gtest.h>

#include <avogadro/core/atom.h>
#include <avogadro/core/conformerquantity.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/vector.h>

#include <avogadro/quantumio/orca.h>

#include <fstream>
#include <sstream>
#include <string>

using Avogadro::Vector3;
using Avogadro::Core::Atom;
using Avogadro::Core::GaussianSet;
using Avogadro::Core::Molecule;
using Avogadro::Io::FileFormat;
using Avogadro::QuantumIO::ORCAOutput;

// does the basic read work
TEST(OrcaTest, basicRead)
{
  ORCAOutput qcs;
  Molecule molecule;
  EXPECT_TRUE(
    qcs.readFile(AVOGADRO_DATA "/data/orca/formaldehyde.out", molecule));
  ASSERT_EQ(qcs.error(), std::string());

  ASSERT_EQ(molecule.atomCount(), 4);
}

// Regression test: each normal mode holds exactly one displacement per atom.
// The mode arrays were once allocated with resize() *and* push_back(), which
// left every mode with 2N entries whose trailing half was uninitialized.
TEST(OrcaTest, normalModesHaveOneDisplacementPerAtom)
{
  ORCAOutput qcs;
  Molecule molecule;
  ASSERT_TRUE(qcs.readFile(AVOGADRO_DATA "/data/orca/raman.out", molecule));
  ASSERT_EQ(qcs.error(), std::string());

  // Formaldehyde: 4 atoms, so 3N = 12 modes.
  ASSERT_EQ(molecule.atomCount(), 4);
  ASSERT_EQ(molecule.vibrationFrequencies().size(), 12);

  for (size_t mode = 0; mode < molecule.vibrationFrequencies().size(); ++mode)
    EXPECT_EQ(molecule.vibrationLx(mode).size(), molecule.atomCount())
      << "mode " << mode;

  // The C=O stretch is the highest-frequency mode in which the oxygen moves
  // appreciably, and the only one where carbon moves more than hydrogen.
  // Atom order in this file is C, O, H, H.
  auto co = molecule.vibrationLx(9);
  ASSERT_EQ(co.size(), 4);
  EXPECT_NEAR(molecule.vibrationFrequencies()[9], 1866.0, 1.0);
  EXPECT_GT(co[1].norm(), 0.1);          // oxygen genuinely moves
  EXPECT_GT(co[0].norm(), co[2].norm()); // carbon more than hydrogen

  // A C-H stretch leaves the oxygen essentially still.
  auto ch = molecule.vibrationLx(10);
  ASSERT_EQ(ch.size(), 4);
  EXPECT_LT(ch[1].norm(), 0.01);
  EXPECT_GT(ch[2].norm(), 0.5);
}

// Regression test: a file with a trajectory and a Hessian keeps both. The
// vibrations are stored against the conformer they were calculated at, and
// the molecule opens on the final geometry.
TEST(OrcaTest, trajectoryAndVibrationsCoexist)
{
  ORCAOutput qcs;
  Molecule molecule;
  ASSERT_TRUE(qcs.readFile(AVOGADRO_DATA "/data/orca/raman.out", molecule));

  ASSERT_GT(molecule.coordinate3dCount(), 1u);
  EXPECT_EQ(molecule.coordinate3d(),
            static_cast<int>(molecule.coordinate3dCount()) - 1);
  EXPECT_TRUE(molecule.hasVibrations());
  EXPECT_EQ(molecule.vibrationConformerCount(), 1u);
}

// A transition state search recomputes the Hessian every few optimization
// cycles, so one file carries several complete sets of modes, each belonging
// to the geometry it was computed at. Before per-conformer storage these ran
// together into a single list of 3N x (number of Hessians) bogus modes.
TEST(OrcaTest, transitionStateKeepsEveryHessianWithItsGeometry)
{
  ORCAOutput qcs;
  Molecule molecule;
  ASSERT_TRUE(qcs.readFile(AVOGADRO_DATA "/data/orca/caffeine.out", molecule));
  ASSERT_EQ(qcs.error(), std::string());

  ASSERT_EQ(molecule.atomCount(), 24);
  ASSERT_EQ(molecule.coordinate3dCount(), 46u);

  // The Hessian is recomputed every five cycles starting at the first, and
  // once more at the converged geometry (the last conformer).
  const size_t expected[] = { 0, 5, 10, 15, 20, 25, 30, 35, 40, 45 };
  const size_t expectedCount = sizeof(expected) / sizeof(expected[0]);
  EXPECT_EQ(molecule.vibrationConformerCount(), expectedCount);
  ASSERT_EQ(molecule.vibrationConformers().size(), expectedCount);
  for (size_t i = 0; i < expectedCount; ++i)
    EXPECT_EQ(molecule.vibrationConformers()[i], expected[i]) << "entry " << i;

  // Every set is one complete Hessian for this molecule: 3N modes, each with
  // one displacement per atom, and a matching IR intensity.
  for (size_t conformer : molecule.vibrationConformers()) {
    EXPECT_EQ(molecule.vibrationFrequencies(conformer).size(), 72u)
      << "conformer " << conformer;
    EXPECT_EQ(molecule.vibrationIRIntensities(conformer).size(), 72u)
      << "conformer " << conformer;
    for (int mode = 0; mode < 72; ++mode)
      ASSERT_EQ(molecule.vibrationLx(mode, conformer).size(), 24u)
        << "conformer " << conformer << " mode " << mode;
  }

  // The sets are distinct geometries, so they carry distinct modes. The
  // search starts well away from the saddle point and ends on a first-order
  // transition state: exactly one imaginary frequency.
  auto imaginaryCount = [&](size_t conformer) {
    auto frequencies = molecule.vibrationFrequencies(conformer);
    int count = 0;
    for (size_t i = 0; i < frequencies.size(); ++i)
      if (frequencies[i] < -1.0)
        ++count;
    return count;
  };
  EXPECT_EQ(imaginaryCount(0), 2);
  EXPECT_EQ(imaginaryCount(40), 1);
  EXPECT_NEAR(molecule.vibrationFrequencies(0)[6], -132.3, 0.5);
  EXPECT_NEAR(molecule.vibrationFrequencies(40)[6], -68.9, 0.5);
}

// The molecule opens on the converged geometry, and for a completed run that
// geometry carries its own Hessian - the modes a user wants to see first.
TEST(OrcaTest, convergedGeometryCarriesItsOwnHessian)
{
  ORCAOutput qcs;
  Molecule molecule;
  ASSERT_TRUE(qcs.readFile(AVOGADRO_DATA "/data/orca/caffeine.out", molecule));

  const size_t finalConformer = molecule.coordinate3dCount() - 1;
  EXPECT_EQ(molecule.coordinate3d(), static_cast<int>(finalConformer));
  ASSERT_TRUE(molecule.hasVibrations());
  EXPECT_EQ(molecule.vibrationFrequencies().size(), 72u);

  // A converged transition state has exactly one imaginary frequency.
  auto frequencies = molecule.vibrationFrequencies();
  int imaginary = 0;
  for (size_t i = 0; i < frequencies.size(); ++i)
    if (frequencies[i] < -1.0)
      ++imaginary;
  EXPECT_EQ(imaginary, 1);
  EXPECT_NEAR(frequencies[6], -31.0, 0.5);
}

// A job that dies part way through a Hessian leaves a set with frequencies
// but no normal modes. That partial set must be dropped rather than handed to
// the molecule, and must not disturb the sets that did complete.
TEST(OrcaTest, truncatedHessianIsDroppedNotStored)
{
  std::ifstream file(AVOGADRO_DATA "/data/orca/caffeine.out");
  ASSERT_TRUE(file.is_open());
  std::stringstream buffer;
  buffer << file.rdbuf();
  std::string contents = buffer.str();

  // Cut shortly after the last frequency block starts, so its frequencies are
  // partly present but its NORMAL MODES block never arrives.
  const std::string header = "VIBRATIONAL FREQUENCIES";
  const size_t lastBlock = contents.rfind(header);
  ASSERT_NE(lastBlock, std::string::npos);
  contents.resize(lastBlock + 2000);

  ORCAOutput qcs;
  Molecule molecule;
  ASSERT_TRUE(qcs.readString(contents, molecule));

  // The nine complete Hessians survive; the truncated tenth is gone.
  EXPECT_EQ(molecule.vibrationConformerCount(), 9u);
  EXPECT_FALSE(molecule.hasVibrations(45));
  EXPECT_TRUE(molecule.hasVibrations(40));
  EXPECT_EQ(molecule.vibrationFrequencies(40).size(), 72u);
}

// Regression test: NMR block without atoms should not crash.
TEST(OrcaTest, nmrWithoutAtomsDoesNotCrash)
{
  ORCAOutput qcs;
  Molecule molecule;

  const std::string input = "CHEMICAL SHIELDING SUMMARY (ppm)\n"
                            "header1\n"
                            "header2\n"
                            "header3\n"
                            "header4\n"
                            "1 H 0.772198 0.0\n"
                            "\n";

  EXPECT_FALSE(qcs.readString(input, molecule));
  EXPECT_NE(qcs.error(), std::string());
}

// Regression test: charges block without atoms should not crash.
TEST(OrcaTest, chargesWithoutAtomsDoesNotCrash)
{
  ORCAOutput qcs;
  Molecule molecule;

  const std::string input = "LOEWDIN ATOMIC CHARGES\n"
                            "------------\n"
                            "0 C :   -0.228326\n"
                            "\n";

  EXPECT_FALSE(qcs.readString(input, molecule));
  EXPECT_NE(qcs.error(), std::string());
}

// Regression test: malformed bond order line should not crash.
TEST(OrcaTest, bondOrdersMalformedLineDoesNotCrash)
{
  ORCAOutput qcs;
  Molecule molecule;

  const std::string input = "Mayer bond orders larger than 0.100000\n"
                            "B(  3-T available\n"
                            "\n";

  EXPECT_FALSE(qcs.readString(input, molecule));
  EXPECT_NE(qcs.error(), std::string());
}

// ORCA prints FINAL SINGLE POINT ENERGY in Hartree and this reader stores it
// as printed, so nothing downstream has to ask the user what the numbers are.
TEST(OrcaTest, energiesAreRecordedAsHartree)
{
  ORCAOutput reader;
  Molecule molecule;
  ASSERT_TRUE(
    reader.readFile(AVOGADRO_DATA "/data/orca/formaldehyde.out", molecule))
    << reader.error();

  ASSERT_TRUE(molecule.hasData("totalEnergy"));
  EXPECT_EQ(Avogadro::Core::energyUnit(molecule), "Hartree");
}

// Two geometry blocks with different atom counts. The first is pushed into
// m_coordSets before the second is parsed, so the stored conformer is shorter
// than the molecule the file finally describes. Building the conformer array
// walked molecule.atomCount() over that shorter set and read off the end of
// it -- a heap-buffer-overflow found by the Windows fuzz job, quantumio/orca.
//
// A frame with no position for every atom is not a usable conformer, so the
// reader now skips it. Its index is still consumed, because conformer numbers
// are m_coordSets indices and m_vibrationConformer depends on that.
TEST(OrcaTest, shortCoordinateSetIsSkipped)
{
  const std::string output = "CARTESIAN COORDINATES (A.U.)\n"
                             "----------------------------\n"
                             "  NO LB ZA FRAG MASS X Y Z\n"
                             "   0 O 8.0000 0 15.999 0.0 0.0 0.0\n"
                             "   1 H 1.0000 0 1.008 0.0 0.0 1.8\n"
                             "\n"
                             "CARTESIAN COORDINATES (A.U.)\n"
                             "----------------------------\n"
                             "  NO LB ZA FRAG MASS X Y Z\n"
                             "   0 O 8.0000 0 15.999 0.0 0.0 0.0\n"
                             "   1 H 1.0000 0 1.008 0.0 0.0 1.8\n"
                             "   2 H 1.0000 0 1.008 1.8 0.0 0.0\n"
                             "\n";

  ORCAOutput orca;
  Molecule molecule;
  EXPECT_TRUE(orca.readString(output, molecule));

  // The final geometry is the three-atom one.
  EXPECT_EQ(molecule.atomCount(), static_cast<Avogadro::Index>(3));

  // The invariant that matters: no conformer is a partial geometry. A frame
  // that was skipped is left empty -- its index is still consumed -- and an
  // empty frame is distinguishable from real data. What must never exist is
  // a frame with some but not all of the atoms, because everything that
  // walks a conformer indexes it by atomCount().
  for (int i = 0; i < static_cast<int>(molecule.coordinate3dCount()); ++i) {
    ASSERT_TRUE(molecule.setCoordinate3d(i));
    const size_t stored = molecule.atomPositions3d().size();
    EXPECT_TRUE(stored == 0 || stored == molecule.atomCount())
      << "conformer " << i << " has " << stored << " of "
      << molecule.atomCount() << " atoms";
  }
}

namespace {

const std::string kOrcaTwoHydrogens =
  "CARTESIAN COORDINATES (A.U.)\n"
  "----------------------------\n"
  "  NO LB      ZA    FRAG     MASS         X           Y           Z\n"
  "   0 H     1.0000    0     1.008    0.000000    0.000000    0.000000\n"
  "   1 H     1.0000    0     1.008    1.400000    0.000000    0.000000\n"
  "\n";

// The basis set section, with @p shells as the hydrogen basis.
std::string orcaBasis(const std::string& shells)
{
  return "BASIS SET INFORMATION\n"
         "---------------------\n"
         "There are 1 groups of distinct atoms\n"
         "\n"
         " Group   1 Type H   : 1s contracted to 1s pattern {1}\n"
         "\n"
         "Atom   0H    basis set group =>   1\n"
         "Atom   1H    basis set group =>   1\n"
         "\n"
         "-------------------------\n"
         "BASIS SET IN INPUT FORMAT\n"
         "-------------------------\n"
         "\n"
         " # Basis set for element : H \n"
         " NewGTO H \n" +
         shells +
         "  end;\n"
         "\n"
         "\n"
         "\n";
}

const std::string kOrcaSPShells = " S 1 \n"
                                  "   1       1.2000000000      1.0000000000\n"
                                  " P 1 \n"
                                  "   1       0.8000000000      1.0000000000\n";

// Reads, and without an exception caught by FileFormat's guard (which fuzz
// builds compile out).
::testing::AssertionResult readsCleanly(const std::string& input,
                                        Molecule& molecule, ORCAOutput& format)
{
  bool ok = format.readString(input, molecule);
  if (format.error().find("appears to be malformed") != std::string::npos)
    return ::testing::AssertionFailure()
           << "read threw an exception: " << format.error();
  if (!ok)
    return ::testing::AssertionFailure() << "read failed: " << format.error();
  return ::testing::AssertionSuccess();
}

} // namespace

// Sanity check for the inline basis set used below: S and P on each atom.
TEST(OrcaTest, inlineBasisSet)
{
  ORCAOutput format;
  Molecule molecule;
  ASSERT_TRUE(readsCleanly(kOrcaTwoHydrogens + orcaBasis(kOrcaSPShells),
                           molecule, format));
  ASSERT_EQ(molecule.atomCount(), 2);
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  ASSERT_EQ(basis->symmetry().size(), 4);
  EXPECT_EQ(basis->symmetry()[0], GaussianSet::S);
  EXPECT_EQ(basis->symmetry()[1], GaussianSet::P);
  EXPECT_EQ(basis->atomIndices()[0], 0);
  EXPECT_EQ(basis->atomIndices()[2], 1);
  ASSERT_EQ(basis->gtoA().size(), 4);
  EXPECT_DOUBLE_EQ(basis->gtoA()[0], 1.2);
  EXPECT_DOUBLE_EQ(basis->gtoA()[1], 0.8);
}

// The alpha and beta counts come from the total and the multiplicity, which may
// be anything in a damaged file (UBSan reports a signed overflow otherwise).
TEST(OrcaTest, openShellElectronCounts)
{
  struct Case
  {
    std::string electrons;
    std::string multiplicity;
    unsigned int alpha;
    unsigned int beta;
  };
  const Case cases[] = {
    { "2", "3", 2, 0 },
    { "23", "2", 12, 11 },
    { "23", "3", 12, 11 },          // wrong parity
    { "23", "2147483647", 12, 11 }, // more unpaired electrons than electrons
    { "23", "-2147483648", 12, 11 },
    { "2147483647", "2147483647", 1073741824, 1073741823 },
    { "-5", "2", 0, 0 },
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.electrons + " electrons, multiplicity " + c.multiplicity);
    const std::string text =
      kOrcaTwoHydrogens + orcaBasis(kOrcaSPShells) +
      " Multiplicity           Mult            ....    " + c.multiplicity +
      "\n Number of Electrons    NEL             ....    " + c.electrons +
      "\n\nORBITAL ENERGIES\n----------------\n"
      "                 SPIN UP ORBITALS\n"
      "  NO   OCC          E(Eh)            E(eV)\n"
      "   0   1.0000      -0.500000       -13.6057\n\n";
    ORCAOutput format;
    Molecule molecule;
    ASSERT_TRUE(readsCleanly(text, molecule, format));
    const auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
    ASSERT_NE(basis, nullptr);
    EXPECT_EQ(basis->electronCount(GaussianSet::Alpha), c.alpha);
    EXPECT_EQ(basis->electronCount(GaussianSet::Beta), c.beta);
  }
}

// Regression test: ORCA never prints SP shells, so the reader never stores
// their P coefficients, and an "SP" shell read past the end of them. The
// basis set is now skipped; the geometry still reads.
TEST(OrcaTest, spShellSkipsBasisSet)
{
  ORCAOutput format;
  Molecule molecule;
  ASSERT_TRUE(readsCleanly(
    kOrcaTwoHydrogens +
      orcaBasis(" SP 1 \n   1       0.8000000000      1.0000000000\n"),
    molecule, format));
  EXPECT_EQ(molecule.atomCount(), 2);
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_TRUE(basis->symmetry().empty());
  EXPECT_NE(format.error().find("basis set"), std::string::npos);
}

// A basis set on more atoms than the final geometry has (here a truncated
// last geometry block) would put shells on atoms that do not exist.
TEST(OrcaTest, basisOnMissingAtomSkipsBasisSet)
{
  ORCAOutput format;
  Molecule molecule;
  ASSERT_TRUE(readsCleanly(
    kOrcaTwoHydrogens + orcaBasis(kOrcaSPShells) +
      "CARTESIAN COORDINATES (A.U.)\n"
      "----------------------------\n"
      "  NO LB      ZA    FRAG     MASS         X           Y           Z\n"
      "   0 H     1.0000    0     1.008    0.000000    0.000000    0.000000\n"
      "\n",
    molecule, format));
  EXPECT_EQ(molecule.atomCount(), 1);
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_TRUE(basis->symmetry().empty());
}

// Truncated basis set blocks read without throwing.
TEST(OrcaTest, truncatedBasisSet)
{
  const std::vector<std::string> shells = {
    // A shell cut off after its first primitive.
    " S 3 \n   1       1.2000000000      1.0000000000\n",
    // A primitive row with no coefficient.
    " S 1 \n   1       1.2000000000\n",
    // A shell header with no primitive count.
    " S\n",
  };
  for (const auto& shell : shells) {
    ORCAOutput format;
    Molecule molecule;
    EXPECT_TRUE(
      readsCleanly(kOrcaTwoHydrogens + orcaBasis(shell), molecule, format))
      << shell;
    EXPECT_EQ(molecule.atomCount(), 2);
  }
  // A basis set cut off by the end of the file.
  ORCAOutput format;
  Molecule molecule;
  std::string input = kOrcaTwoHydrogens + orcaBasis(kOrcaSPShells);
  input.resize(input.find(" P 1"));
  EXPECT_TRUE(readsCleanly(input, molecule, format));
}

// An MO block that ends on a pz row has no px/py rows to swap it with.
TEST(OrcaTest, truncatedMOBlock)
{
  const std::string header = "------------------\n"
                             "MOLECULAR ORBITALS\n"
                             "------------------\n"
                             "                      0         1\n"
                             "                 -0.50000   0.20000\n"
                             "                   2.00000   0.00000\n"
                             "                  --------  --------\n";
  for (const std::string rows : { "  0H   1s         0.900000  0.100000\n"
                                  "  0H   1pz        0.100000  0.900000\n",
                                  "  0H   1s         0.900000  0.100000\n"
                                  "  0H   1pz        0.100000  0.900000\n"
                                  "  0H   1px        0.200000  0.300000\n",
                                  "  0H   1pz        0.100000  0.900000\n" }) {
    ORCAOutput format;
    Molecule molecule;
    EXPECT_TRUE(readsCleanly(kOrcaTwoHydrogens + orcaBasis(kOrcaSPShells) +
                               header + rows + "\n",
                             molecule, format))
      << rows;
  }
}
