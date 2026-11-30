/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/angletools.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/residue.h>

#include <peptidebuilder.h>

#include <QtCore/QDir>
#include <QtCore/QString>
#include <QtCore/QStringList>

#include <cmath>
#include <string>
#include <vector>

using Avogadro::calculateDihedral;
using Avogadro::Index;
using Avogadro::MaxIndex;
using Avogadro::Vector3;
using Avogadro::Core::Molecule;
using namespace Avogadro::QtPlugins;

namespace {

const std::vector<std::string> standardResidues = {
  "ALA", "ARG", "ASN", "ASP", "CYS", "GLN", "GLU", "GLY",
  "HIS", "ILE", "LEU", "LYS", "MET", "PHE", "PRO", "SER",
  "THR", "TRP", "TYR", "VAL", "SEC", "PYL", "AIB"
};

class PeptideBuilderTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_directory = QDir::cleanPath(QStringLiteral(PEPTIDE_AMINO_DIR));
    if (!QDir(m_directory).exists())
      GTEST_SKIP() << "no fragments/amino directory at "
                   << m_directory.toStdString();
  }

  bool build(const QString& sequence, const PeptideOptions& options,
             Molecule& molecule) const
  {
    return buildPeptide(parseSequence(sequence), options, m_directory,
                        molecule);
  }

  static Index atomOf(const Molecule& mol, Index residue,
                      const std::string& name)
  {
    if (residue >= mol.residueCount())
      return MaxIndex;
    return mol.residue(residue).atomIndexByName(name);
  }

  static Vector3 pos(const Molecule& mol, Index residue,
                     const std::string& name)
  {
    const Index atom = atomOf(mol, residue, name);
    EXPECT_NE(atom, MaxIndex) << name << " in residue " << residue;
    return atom == MaxIndex ? Vector3::Zero() : mol.atomPosition3d(atom);
  }

  static std::vector<std::string> residueNames(const Molecule& mol)
  {
    std::vector<std::string> names;
    for (Index i = 0; i < mol.residueCount(); ++i)
      names.push_back(mol.residue(i).residueName());
    return names;
  }

  static size_t neighborCount(const Molecule& mol, Index atom)
  {
    size_t count = 0;
    for (const auto& pair : mol.bondPairs())
      if (pair.first == atom || pair.second == atom)
        ++count;
    return count;
  }

  static bool bonded(const Molecule& mol, Index a, Index b)
  {
    for (const auto& pair : mol.bondPairs())
      if ((pair.first == a && pair.second == b) ||
          (pair.first == b && pair.second == a))
        return true;
    return false;
  }

  static int totalCharge(const Molecule& mol)
  {
    int charge = 0;
    for (Index i = 0; i < mol.atomCount(); ++i)
      charge += mol.formalCharge(i);
    return charge;
  }

  // The smallest distance between any two atoms.
  static double minimumDistance(const Molecule& mol)
  {
    double best = 1.0e10;
    for (Index i = 0; i < mol.atomCount(); ++i)
      for (Index j = 0; j < i; ++j)
        best = std::min(best,
                        (mol.atomPosition3d(i) - mol.atomPosition3d(j)).norm());
    return best;
  }

  // Check the geometry that every built peptide must satisfy.
  static void expectSaneGeometry(const Molecule& mol)
  {
    EXPECT_GT(minimumDistance(mol), 0.9);
    for (const auto& pair : mol.bondPairs()) {
      const double length =
        (mol.atomPosition3d(pair.first) - mol.atomPosition3d(pair.second))
          .norm();
      EXPECT_GT(length, 0.9) << pair.first << "-" << pair.second;
      // carbon-selenium bonds (selenocysteine) are about 1.95 A
      const bool selenium = mol.atomicNumber(pair.first) == 34 ||
                            mol.atomicNumber(pair.second) == 34;
      EXPECT_LT(length, selenium ? 2.05 : 1.9)
        << pair.first << "-" << pair.second;
    }
  }

  QString m_directory;
};

} // namespace

TEST_F(PeptideBuilderTest, badTokens)
{
  PeptideOptions options;
  struct Case
  {
    const char* text;
    std::vector<std::string> residues;
  };
  const std::vector<Case> cases = {
    { "XYZ-ALA", { "ALA" } },
    { "-ALA-GLY", { "ALA", "GLY" } },
    { " ALA - GLY ", { "ALA", "GLY" } },
    { "ALA--GLY", { "ALA", "GLY" } },
    { "ala-gly", { "ALA", "GLY" } },
    { "../ALA-GLY", { "GLY" } },
  };
  for (const auto& test : cases) {
    SCOPED_TRACE(test.text);
    Molecule mol;
    ASSERT_TRUE(build(test.text, options, mol));
    EXPECT_EQ(residueNames(mol), test.residues);
    expectSaneGeometry(mol);
  }

  for (const char* text : { "", "-", "XYZ", "XYZ-QQQ", " - " }) {
    SCOPED_TRACE(text);
    Molecule mol;
    EXPECT_FALSE(build(text, options, mol));
    EXPECT_EQ(mol.atomCount(), 0u);
  }
}

TEST_F(PeptideBuilderTest, singleLetterCodes)
{
  PeptideOptions options;
  Molecule mol;
  ASSERT_TRUE(build("AGwK", options, mol));
  EXPECT_EQ(residueNames(mol),
            (std::vector<std::string>{ "ALA", "GLY", "TRP", "LYS" }));
}

TEST_F(PeptideBuilderTest, refusesNonEmptyMolecule)
{
  PeptideOptions options;
  Molecule mol;
  ASSERT_TRUE(build("ALA", options, mol));
  EXPECT_FALSE(build("ALA", options, mol));
}

TEST_F(PeptideBuilderTest, everyResidueHasSaneGeometry)
{
  // each residue in the middle, at the start and at the end of a chain, so
  // that every residue meets every terminus
  const std::vector<const char*> templates = { "GLY-%1-GLY", "%1-GLY-GLY",
                                               "GLY-GLY-%1" };
  for (const auto& code : standardResidues) {
    for (const char* sequenceTemplate : templates) {
      for (PeptideStereo stereo : { PeptideStereo::L, PeptideStereo::D }) {
        for (NTerminus nTerm : { NTerminus::Amine, NTerminus::Ammonium }) {
          for (CTerminus cTerm : { CTerminus::Acid, CTerminus::Carboxylate }) {
            const QString sequence =
              QString(sequenceTemplate).arg(code.c_str());
            SCOPED_TRACE(sequence.toStdString() +
                         (stereo == PeptideStereo::L ? " L" : " D") + " N" +
                         std::to_string(static_cast<int>(nTerm)) + " C" +
                         std::to_string(static_cast<int>(cTerm)));
            PeptideOptions options;
            options.stereo = stereo;
            options.nTerminus = nTerm;
            options.cTerminus = cTerm;
            // The pyrrolidine ring fixes phi near -65 degrees (+65 for D):
            // the default 180 puts proline's CD on top of the previous
            // carbonyl carbon.
            if (code == "PRO")
              options.phi = stereo == PeptideStereo::L ? -65.0 : 65.0;
            Molecule mol;
            ASSERT_TRUE(build(sequence, options, mol));
            ASSERT_EQ(mol.residueCount(), 3u);
            expectSaneGeometry(mol);

            for (Index i = 0; i < 2; ++i) {
              const Index c = atomOf(mol, i, "C");
              const Index n = atomOf(mol, i + 1, "N");
              ASSERT_NE(c, MaxIndex);
              ASSERT_NE(n, MaxIndex);
              EXPECT_TRUE(bonded(mol, c, n));
              EXPECT_NEAR(
                (mol.atomPosition3d(c) - mol.atomPosition3d(n)).norm(), 1.33,
                0.03);
            }
          }
        }
      }
    }
  }
}

TEST_F(PeptideBuilderTest, ammoniumTerminus)
{
  for (const auto& code : standardResidues) {
    for (PeptideStereo stereo : { PeptideStereo::L, PeptideStereo::D }) {
      SCOPED_TRACE(code + (stereo == PeptideStereo::L ? " L" : " D"));
      PeptideOptions options;
      options.stereo = stereo;
      options.nTerminus = NTerminus::Ammonium;
      if (code == "PRO")
        options.phi = stereo == PeptideStereo::L ? -65.0 : 65.0;
      Molecule mol;
      ASSERT_TRUE(build(QString("%1-GLY-GLY").arg(code.c_str()), options, mol));

      const Index n = atomOf(mol, 0, "N");
      ASSERT_NE(n, MaxIndex);
      EXPECT_EQ(mol.formalCharge(n), 1);

      // N, CA and three hydrogens, or for proline CD and two hydrogens
      std::vector<Index> hydrogens;
      size_t neighbors = 0;
      for (const auto& pair : mol.bondPairs()) {
        if (pair.first != n && pair.second != n)
          continue;
        ++neighbors;
        const Index other = pair.first == n ? pair.second : pair.first;
        if (mol.atomicNumber(other) == 1)
          hydrogens.push_back(other);
      }
      EXPECT_EQ(neighbors, 4u);
      EXPECT_EQ(hydrogens.size(), code == "PRO" ? 2u : 3u);
      for (size_t i = 0; i < hydrogens.size(); ++i)
        for (size_t j = 0; j < i; ++j)
          EXPECT_GT((mol.atomPosition3d(hydrogens[i]) -
                     mol.atomPosition3d(hydrogens[j]))
                      .norm(),
                    1.5);
    }
  }
}

TEST_F(PeptideBuilderTest, totalCharge)
{
  // residues with neutral side chains, from each terminus option
  for (const char* code : { "GLY", "ALA", "PRO", "SER", "LEU", "PHE" }) {
    for (NTerminus nTerm : { NTerminus::Amine, NTerminus::Ammonium }) {
      for (CTerminus cTerm : { CTerminus::Acid, CTerminus::Carboxylate }) {
        SCOPED_TRACE(code);
        PeptideOptions options;
        options.nTerminus = nTerm;
        options.cTerminus = cTerm;
        if (std::string(code) == "PRO")
          options.phi = -65.0;
        Molecule mol;
        ASSERT_TRUE(build(QString("%1-GLY-ALA").arg(code), options, mol));
        const int expected = (nTerm == NTerminus::Ammonium ? 1 : 0) +
                             (cTerm == CTerminus::Carboxylate ? -1 : 0);
        EXPECT_EQ(totalCharge(mol), expected);
      }
    }
  }
}

TEST_F(PeptideBuilderTest, backboneTorsionsMatchRequest)
{
  const std::vector<std::pair<double, double>> angles = { { 180.0, 180.0 },
                                                          { -60.0, -40.0 },
                                                          { -135.0, 135.0 } };
  for (const auto& [phi, psi] : angles) {
    SCOPED_TRACE(QString("phi %1 psi %2").arg(phi).arg(psi).toStdString());
    PeptideOptions options;
    options.phi = phi;
    options.psi = psi;
    Molecule mol;
    ASSERT_TRUE(build("ALA-ALA-ALA-ALA-ALA", options, mol));
    ASSERT_EQ(mol.residueCount(), 5u);

    // interior residues; the first and last lack a phi or psi
    for (Index i = 1; i < 4; ++i) {
      const double measuredPhi =
        calculateDihedral(pos(mol, i - 1, "C"), pos(mol, i, "N"),
                          pos(mol, i, "CA"), pos(mol, i, "C"));
      const double measuredPsi =
        calculateDihedral(pos(mol, i, "N"), pos(mol, i, "CA"), pos(mol, i, "C"),
                          pos(mol, i + 1, "N"));
      const double omega =
        calculateDihedral(pos(mol, i - 1, "CA"), pos(mol, i - 1, "C"),
                          pos(mol, i, "N"), pos(mol, i, "CA"));
      // compare on the circle: 180 and -180 are the same angle
      auto difference = [](double a, double b) {
        return std::abs(std::remainder(a - b, 360.0));
      };
      EXPECT_LT(difference(measuredPhi, phi), 1.0) << "phi of residue " << i;
      EXPECT_LT(difference(measuredPsi, psi), 1.0) << "psi of residue " << i;
      EXPECT_LT(difference(omega, 180.0), 1.0) << "omega of residue " << i;
    }
  }
}

TEST_F(PeptideBuilderTest, chirality)
{
  // The signed volume of N, C and CB about CA is positive for an L-amino acid
  // (L-alanine is S); this sign comes from the ideal coordinates of ALA in
  // the PDB Chemical Component Dictionary.
  for (const char* code : { "ALA", "SER", "PHE" }) {
    for (PeptideStereo stereo : { PeptideStereo::L, PeptideStereo::D }) {
      SCOPED_TRACE(std::string(code) +
                   (stereo == PeptideStereo::L ? " L" : " D"));
      PeptideOptions options;
      options.stereo = stereo;
      Molecule mol;
      ASSERT_TRUE(build(QString("GLY-%1-GLY").arg(code), options, mol));
      const Vector3 ca = pos(mol, 1, "CA");
      const double volume =
        (pos(mol, 1, "N") - ca)
          .dot((pos(mol, 1, "C") - ca).cross(pos(mol, 1, "CB") - ca));
      if (stereo == PeptideStereo::L)
        EXPECT_GT(volume, 0.5);
      else
        EXPECT_LT(volume, -0.5);
    }
  }
}
