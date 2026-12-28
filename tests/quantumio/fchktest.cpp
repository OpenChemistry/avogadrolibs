/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "quantumiotests.h"

#include <gtest/gtest.h>

#include <avogadro/core/atom.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/vector.h>

#include <Eigen/Eigenvalues>

#include <avogadro/quantumio/gaussianfchk.h>

#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>

using Avogadro::Vector3;
using Avogadro::Core::Atom;
using Avogadro::Core::Molecule;
using Avogadro::Io::FileFormat;
using Avogadro::QuantumIO::GaussianFchk;

// does the basic read work
TEST(GaussianFchkTest, basicRead)
{
  GaussianFchk format;
  Molecule molecule;
  EXPECT_TRUE(
    format.readFile(AVOGADRO_DATA "/data/fchk/h2o-restricted.fchk", molecule));
  ASSERT_EQ(format.error(), std::string());

  ASSERT_EQ(molecule.atomCount(), 3);
}

// Regression test: oversized array header should fail gracefully.
TEST(GaussianFchkTest, oversizedArrayRejected)
{
  GaussianFchk format;
  Molecule molecule;

  std::ostringstream out;
  out << "Header line 1\n";
  out << "Header line 2\n";
  out << std::left << std::setw(42) << "Atomic numbers"
      << " I 20000000\n";

  EXPECT_FALSE(format.readString(out.str(), molecule));
  EXPECT_NE(format.error(), std::string());
}

// Regression test: the density matrix allocation is basis x basis, but until
// the size check ran in both directions only the declared element count was
// tied to the size of the file. "Number of basis functions = 5792" plus a
// one-element density block let a 376 byte file reserve a 268 MB matrix -- and
// a second one for the spin density, which is how the fuzz job ran out of
// memory on inputs that were nowhere near that large.
TEST(GaussianFchkTest, densityMatrixMustFillTheLowerTriangle)
{
  // 5792 * 5792 sits just inside the 32M element cap, so nothing above this
  // check would have stopped the allocation.
  const int basis = 5792;

  std::ostringstream out;
  out << "Tiny allocation bomb\n";
  out << "SP        RB3LYP                                            STO-3G\n";
  out << std::left << std::setw(42) << "Number of atoms"
      << " I          1\n";
  out << std::left << std::setw(42) << "Number of basis functions"
      << " I " << basis << "\n";
  out << std::left << std::setw(42) << "Total SCF Density"
      << " R   N=  1\n";
  out << "  1.00000000E-01\n";
  out << std::left << std::setw(42) << "Spin SCF Density"
      << " R   N=  1\n";
  out << "  1.00000000E-01\n";

  GaussianFchk format;
  Molecule molecule;
  EXPECT_FALSE(format.readString(out.str(), molecule));
  // The read has to fail on the size, not merely run out of data after having
  // already allocated the matrix -- that is the whole point of the check.
  EXPECT_NE(format.error().find("Invalid density matrix size"),
            std::string::npos)
    << format.error();
  EXPECT_NE(format.error().find("Invalid spin density matrix size"),
            std::string::npos)
    << format.error();

  // The same header declaring the full lower triangle is not rejected by the
  // size check -- every file Gaussian writes looks like this.
  const size_t lower = static_cast<size_t>(basis) * (basis + 1) / 2;
  std::ostringstream full;
  full << "Header line 1\n";
  full << "Header line 2\n";
  full << std::left << std::setw(42) << "Number of basis functions"
       << " I " << basis << "\n";
  full << std::left << std::setw(42) << "Total SCF Density"
       << " R   N=  " << lower << "\n";

  GaussianFchk accepting;
  Molecule other;
  accepting.readString(full.str(), other);
  EXPECT_EQ(accepting.error().find("Invalid density matrix size"),
            std::string::npos)
    << accepting.error();
}

// Regression test: the shell type is read unchecked from the file, and
// (type + 1) * (type + 2) overflowed an int for values like 64340206 (found
// by the UBSan fuzz job). Unsupported shell types are now rejected up front
// so the atomic-orbital offsets cannot be misaligned either.
TEST(GaussianFchkTest, unsupportedShellTypeRejected)
{
  auto build = [](int shellType) {
    std::ostringstream out;
    out << "Header line 1\n";
    out
      << "SP        RHF                                               STO-3G\n";
    out << std::left << std::setw(42) << "Number of atoms"
        << " I          1\n";
    out << std::left << std::setw(42) << "Atomic numbers"
        << " I   N=           1\n";
    out << "           1\n";
    out << std::left << std::setw(42) << "Current cartesian coordinates"
        << " R   N=           3\n";
    out << "  0.00000000E+00  0.00000000E+00  0.00000000E+00\n";
    out << std::left << std::setw(42) << "Shell types"
        << " I   N=           1\n";
    out << "  " << shellType << "\n";
    out << std::left << std::setw(42) << "Number of primitives per shell"
        << " I   N=           1\n";
    out << "           1\n";
    out << std::left << std::setw(42) << "Shell to atom map"
        << " I   N=           1\n";
    out << "           1\n";
    out << std::left << std::setw(42) << "Primitive exponents"
        << " R   N=           1\n";
    out << "  1.00000000E+00\n";
    out << std::left << std::setw(42) << "Contraction coefficients"
        << " R   N=           1\n";
    out << "  1.00000000E+00\n";
    return out.str();
  };

  // A supported type builds a basis with one shell...
  {
    GaussianFchk format;
    Molecule molecule;
    EXPECT_TRUE(format.readString(build(0), molecule));
    auto* basis =
      dynamic_cast<Avogadro::Core::GaussianSet*>(molecule.basisSet());
    ASSERT_NE(basis, nullptr);
    EXPECT_EQ(basis->atomIndices().size(), 1u);
  }

  // ...while unsupported ones must neither crash nor add any shells.
  for (int bad : { 64340206, 7, -7, 2147483647, -2147483647 - 1 }) {
    GaussianFchk format;
    Molecule molecule;
    format.readString(build(bad), molecule);
    auto* basis =
      dynamic_cast<Avogadro::Core::GaussianSet*>(molecule.basisSet());
    ASSERT_NE(basis, nullptr) << bad;
    EXPECT_TRUE(basis->atomIndices().empty()) << bad;
  }
}

// Whitespace-separated arrays (the dipole moment, the atomic numbers) accept
// tabs as well as spaces between the values.
TEST(GaussianFchkTest, tabSeparatedArrays)
{
  std::ostringstream out;
  out << "Header line 1\nHeader line 2\n";
  out << std::left << std::setw(42) << "Number of atoms"
      << " I 2\n";
  out << std::left << std::setw(42) << "Atomic numbers"
      << " I   N=           2\n"
      << "\t1\t 1\n";
  out << std::left << std::setw(42) << "Current cartesian coordinates"
      << " R   N=           6\n"
      << std::right << std::setw(16) << "0.0" << std::setw(16) << "0.0"
      << std::setw(16) << "0.0"
      << "\n"
      << std::setw(16) << "0.0" << std::setw(16) << "0.0" << std::setw(16)
      << "1.0"
      << "\n";
  out << std::left << std::setw(42) << "Dipole Moment"
      << " R   N=           3\n"
      << "\t1.0\t 2.0   3.0\n";

  GaussianFchk format;
  Molecule molecule;
  ASSERT_TRUE(format.readString(out.str(), molecule)) << format.error();
  ASSERT_EQ(molecule.atomCount(), 2);
  EXPECT_EQ(molecule.atom(1).atomicNumber(), 1);
  const Avogadro::Vector3 dipole = molecule.data("dipoleMoment").toVector3();
  EXPECT_NEAR(dipole.x(), 2.541746, 1e-9);
  EXPECT_NEAR(dipole.y(), 2 * 2.541746, 1e-9);
  EXPECT_NEAR(dipole.z(), 3 * 2.541746, 1e-9);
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

// Open-shell (UHF) electron counts. NO2 is a doublet: no2.fchk lines 8-11 give
// "Multiplicity 2", "Number of electrons 23", "Number of alpha electrons 12"
// and "Number of beta electrons 11". Both spin sets have 45 MOs (line 151 and
// 161: "Alpha/Beta Orbital Energies N= 45").
TEST(GaussianFchkTest, unrestrictedElectronCounts)
{
  GaussianFchk format;
  Molecule molecule;
  ASSERT_TRUE(format.readFile(AVOGADRO_DATA "/data/fchk/no2.fchk", molecule))
    << format.error();

  const auto* basis =
    dynamic_cast<const Avogadro::Core::GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  EXPECT_EQ(basis->scfType(), Avogadro::Core::Uhf);

  using Avogadro::Core::BasisSet;
  EXPECT_EQ(basis->electronCount(BasisSet::Alpha), 12u);
  EXPECT_EQ(basis->electronCount(BasisSet::Beta), 11u);
  EXPECT_EQ(basis->molecularOrbitalCount(BasisSet::Alpha), 45u);
  EXPECT_EQ(basis->molecularOrbitalCount(BasisSet::Beta), 45u);

  // MO numbers count from one
  EXPECT_EQ(basis->homo(BasisSet::Alpha), 12u);
  EXPECT_EQ(basis->lumo(BasisSet::Alpha), 13u);
  // the default type is the highest occupied orbital of either spin
  EXPECT_EQ(basis->homo(), 12u);
  EXPECT_EQ(basis->lumo(), 13u);
  EXPECT_EQ(basis->homo(BasisSet::Beta), 11u);
  EXPECT_EQ(basis->lumo(BasisSet::Beta), 12u);
}

// The density rebuilt from the MOs must match the density in the file, which
// is only so if every occupied alpha and beta orbital is used (and no more).
// h2o-unrestricted.fchk has 5 alpha and 5 beta electrons (lines 10-11) in
// only 7 MOs, so counting the total (10) as alpha electrons read past the
// matrix. no2.fchk has 12 alpha and 11 beta.
TEST(GaussianFchkTest, unrestrictedDensityFromMos)
{
  for (const char* name : { "h2o-unrestricted.fchk", "no2.fchk" }) {
    SCOPED_TRACE(name);
    GaussianFchk format;
    Molecule molecule;
    ASSERT_TRUE(format.readFile(std::string(AVOGADRO_DATA "/data/fchk/") + name,
                                molecule))
      << format.error();

    auto* basis =
      dynamic_cast<Avogadro::Core::GaussianSet*>(molecule.basisSet());
    ASSERT_NE(basis, nullptr);
    const Avogadro::MatrixX fileDensity = basis->densityMatrix();
    const Avogadro::MatrixX fileSpin = basis->spinDensityMatrix();
    ASSERT_GT(fileDensity.rows(), 0);

    ASSERT_TRUE(basis->generateDensityMatrix());
    const Avogadro::MatrixX& density = basis->densityMatrix();
    ASSERT_EQ(density.rows(), fileDensity.rows());
    EXPECT_LT((density - fileDensity).cwiseAbs().maxCoeff(), 1.0e-4);

    // (P + Ps) / 2 and (P - Ps) / 2 are the alpha and beta densities. Their
    // ranks are the numbers of occupied alpha and beta orbitals used.
    ASSERT_TRUE(basis->generateSpinDensityMatrix());
    const Avogadro::MatrixX& spin = basis->spinDensityMatrix();
    ASSERT_EQ(spin.rows(), density.rows());
    if (fileSpin.rows() > 0)
      EXPECT_LT((spin - fileSpin).cwiseAbs().maxCoeff(), 1.0e-4);
    const Avogadro::MatrixX alphaDensity = 0.5 * (density + spin);
    const Avogadro::MatrixX betaDensity = 0.5 * (density - spin);
    EXPECT_EQ(positiveRank(alphaDensity), static_cast<int>(basis->electronCount(
                                            Avogadro::Core::BasisSet::Alpha)));
    EXPECT_EQ(positiveRank(betaDensity), static_cast<int>(basis->electronCount(
                                           Avogadro::Core::BasisSet::Beta)));
  }
}

// Without alpha and beta counts in the file they come from the total and the
// multiplicity, which may be anything in a damaged file (UBSan reports a
// signed overflow otherwise).
TEST(GaussianFchkTest, spinCountsFromTheMultiplicity)
{
  std::ifstream in(AVOGADRO_DATA "/data/fchk/no2.fchk");
  std::stringstream buffer;
  buffer << in.rdbuf();
  const std::string original = buffer.str();

  struct Case
  {
    std::string electrons;
    std::string multiplicity;
    unsigned int alpha;
    unsigned int beta;
  };
  const Case cases[] = {
    { "23", "2", 12, 11 },
    { "23", "4", 13, 10 },
    { "23", "3", 12, 11 },          // wrong parity
    { "23", "2147483647", 12, 11 }, // more unpaired electrons than electrons
    { "23", "-2147483648", 12, 11 },
    { "2147483647", "2147483647", 1073741824, 1073741823 },
    { "2147483647", "2", 1073741824, 1073741823 },
  };
  for (const Case& c : cases) {
    SCOPED_TRACE(c.electrons + " electrons, multiplicity " + c.multiplicity);
    std::string text;
    std::istringstream lines(original);
    for (std::string line; std::getline(lines, line);) {
      if (line.rfind("Number of alpha electrons", 0) == 0 ||
          line.rfind("Number of beta electrons", 0) == 0)
        continue;
      if (line.rfind("Multiplicity", 0) == 0)
        line = line.substr(0, 49) + c.multiplicity;
      else if (line.rfind("Number of electrons", 0) == 0)
        line = line.substr(0, 49) + c.electrons;
      text += line + '\n';
    }

    GaussianFchk format;
    Molecule molecule;
    ASSERT_TRUE(format.readString(text, molecule)) << format.error();
    const auto* basis = molecule.basisSet();
    ASSERT_NE(basis, nullptr);
    EXPECT_EQ(basis->electronCount(Avogadro::Core::BasisSet::Alpha), c.alpha);
    EXPECT_EQ(basis->electronCount(Avogadro::Core::BasisSet::Beta), c.beta);
  }
}
