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

#include <algorithm>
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
    for (Index i = 0; i < mol.residueCount(); ++i)
      EXPECT_GT(mol.residue(i).atomIndices().size(), 3u) << "residue " << i;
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
    // caps are only valid at their own end of the peptide
    { "NME-ALA", { "ALA" } },
    { "ALA-ACE", { "ALA" } },
    { "ACE-ACE-ALA", { "ACE", "ALA" } },
    { "ALA-NME-GLY", { "ALA", "GLY" } },
    { "ALA-NME-NME", { "ALA", "NME" } },
    { "NME-ALA-ACE", { "ALA" } },
    { "ACE-ALA-NME", { "ACE", "ALA", "NME" } },
    { "ace-ala-nme", { "ACE", "ALA", "NME" } },
  };
  for (const auto& test : cases) {
    SCOPED_TRACE(test.text);
    Molecule mol;
    ASSERT_TRUE(build(test.text, options, mol));
    EXPECT_EQ(residueNames(mol), test.residues);
    expectSaneGeometry(mol);
  }

  for (const char* text : { "", "-", "XYZ", "XYZ-QQQ", " - ", "ACE", "NME",
                            "ACE-NME", "NME-ACE", "ACE-XYZ" }) {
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
            Molecule mol;
            ASSERT_TRUE(build(sequence, options, mol));
            const Index caps = (nTerm == NTerminus::Acetyl ? 1 : 0) +
                               (cTerm == CTerminus::Methylamide ? 1 : 0);
            ASSERT_EQ(mol.residueCount(), 3u + caps);
            expectSaneGeometry(mol);

            for (Index i = 0; i + 1 < mol.residueCount(); ++i) {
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
      // the amide H is in the peptide plane, anti to the previous O
      const double amideH =
        calculateDihedral(pos(mol, i - 1, "O"), pos(mol, i - 1, "C"),
                          pos(mol, i, "N"), pos(mol, i, "H"));
      // compare on the circle: 180 and -180 are the same angle
      auto difference = [](double a, double b) {
        return std::abs(std::remainder(a - b, 360.0));
      };
      EXPECT_LT(difference(measuredPhi, phi), 1.0) << "phi of residue " << i;
      EXPECT_LT(difference(measuredPsi, psi), 1.0) << "psi of residue " << i;
      EXPECT_LT(difference(omega, 180.0), 1.0) << "omega of residue " << i;
      EXPECT_LT(difference(amideH, 180.0), 1.0) << "O-C-N-H of residue " << i;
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

TEST_F(PeptideBuilderTest, dIsTheMirrorImageOfL)
{
  // D residues with negated torsions must give exactly the mirror image of
  // the L peptide: every distance the same, every torsion negated. Any
  // fixed dihedral that does not mirror (termini, caps, amide H) breaks this.
  struct Case
  {
    const char* sequence;
    NTerminus nTerminus;
    CTerminus cTerminus;
  };
  const std::vector<Case> cases = {
    { "ALA-SER-LYS-PHE-GLY", NTerminus::Ammonium, CTerminus::Carboxylate },
    { "PRO-ALA-TRP", NTerminus::Ammonium, CTerminus::Acid },
    { "PRO-VAL", NTerminus::Amine, CTerminus::Acid },
    { "ALA-PRO-GLU", NTerminus::Acetyl, CTerminus::Methylamide },
  };
  for (const Case& test : cases) {
    SCOPED_TRACE(test.sequence);
    PeptideOptions l;
    l.phi = -60.0;
    l.psi = -40.0;
    l.nTerminus = test.nTerminus;
    l.cTerminus = test.cTerminus;
    PeptideOptions d = l;
    d.stereo = PeptideStereo::D;
    d.phi = -l.phi;
    d.psi = -l.psi;

    Molecule lMol, dMol;
    ASSERT_TRUE(build(test.sequence, l, lMol));
    ASSERT_TRUE(build(test.sequence, d, dMol));
    ASSERT_EQ(lMol.atomCount(), dMol.atomCount());

    const Index n = lMol.atomCount();
    double worstDistance = 0.0;
    for (Index i = 0; i < n; ++i)
      for (Index j = 0; j < i; ++j) {
        const double dl =
          (lMol.atomPosition3d(i) - lMol.atomPosition3d(j)).norm();
        const double dd =
          (dMol.atomPosition3d(i) - dMol.atomPosition3d(j)).norm();
        worstDistance = std::max(worstDistance, std::abs(dl - dd));
      }
    EXPECT_LT(worstDistance, 1.0e-4);

    // consecutive atoms give torsions of either sign; compare a sample
    double worstTorsion = 0.0;
    for (Index i = 3; i < n; ++i) {
      const double tl = calculateDihedral(
        lMol.atomPosition3d(i - 3), lMol.atomPosition3d(i - 2),
        lMol.atomPosition3d(i - 1), lMol.atomPosition3d(i));
      const double td = calculateDihedral(
        dMol.atomPosition3d(i - 3), dMol.atomPosition3d(i - 2),
        dMol.atomPosition3d(i - 1), dMol.atomPosition3d(i));
      worstTorsion =
        std::max(worstTorsion, std::abs(std::remainder(tl + td, 360.0)));
    }
    EXPECT_LT(worstTorsion, 1.0e-3);
  }
}

TEST_F(PeptideBuilderTest, capsBothWays)
{
  // typed in the sequence, or asked for in the options: the same peptide
  PeptideOptions typed;
  typed.phi = -60.0;
  typed.psi = -40.0;
  Molecule byName;
  ASSERT_TRUE(build("ACE-ALA-NME", typed, byName));

  PeptideOptions asked = typed;
  asked.nTerminus = NTerminus::Acetyl;
  asked.cTerminus = CTerminus::Methylamide;
  Molecule byOptions;
  ASSERT_TRUE(build("ALA", asked, byOptions));

  // typing the caps and also asking for them does not add a second one,
  // and a typed cap wins over the other terminus choices
  PeptideOptions both = asked;
  Molecule typedAndAsked;
  ASSERT_TRUE(build("ACE-ALA-NME", both, typedAndAsked));
  PeptideOptions overridden = typed;
  overridden.nTerminus = NTerminus::Ammonium;
  overridden.cTerminus = CTerminus::Carboxylate;
  Molecule typedOverTermini;
  ASSERT_TRUE(build("ACE-ALA-NME", overridden, typedOverTermini));

  for (const Molecule* mol :
       { &byName, &byOptions, &typedAndAsked, &typedOverTermini }) {
    EXPECT_EQ(residueNames(*mol),
              (std::vector<std::string>{ "ACE", "ALA", "NME" }));
    EXPECT_EQ(mol->atomCount(), byName.atomCount());
    for (Index i = 0; i < mol->atomCount() && i < byName.atomCount(); ++i)
      EXPECT_LT((mol->atomPosition3d(i) - byName.atomPosition3d(i)).norm(),
                1.0e-6);
  }
}

TEST_F(PeptideBuilderTest, acetylAndMethylamideCaps)
{
  for (PeptideStereo stereo : { PeptideStereo::L, PeptideStereo::D }) {
    SCOPED_TRACE(stereo == PeptideStereo::L ? "L" : "D");
    PeptideOptions options;
    options.stereo = stereo;
    options.phi = -60.0;
    options.psi = -40.0;
    Molecule mol;
    ASSERT_TRUE(build("ACE-ALA-NME", options, mol));
    ASSERT_EQ(mol.residueCount(), 3u);
    expectSaneGeometry(mol);

    const Index aceC = atomOf(mol, 0, "C");
    const Index aceMethyl = atomOf(mol, 0, "CH3");
    const Index alaN = atomOf(mol, 1, "N");
    const Index alaC = atomOf(mol, 1, "C");
    const Index nmeN = atomOf(mol, 2, "N");
    const Index nmeMethyl = atomOf(mol, 2, "C");
    for (Index atom : { aceC, aceMethyl, alaN, alaC, nmeN, nmeMethyl })
      ASSERT_NE(atom, MaxIndex);

    // the peptide bonds, and no atoms left over from the leaving groups
    EXPECT_TRUE(bonded(mol, aceC, alaN));
    EXPECT_TRUE(bonded(mol, alaC, nmeN));
    EXPECT_EQ(atomOf(mol, 0, "H"), MaxIndex);
    EXPECT_EQ(atomOf(mol, 2, "HN2"), MaxIndex);
    EXPECT_EQ(atomOf(mol, 1, "OXT"), MaxIndex);
    EXPECT_EQ(atomOf(mol, 1, "HXT"), MaxIndex);
    EXPECT_EQ(atomOf(mol, 1, "H2"), MaxIndex);
    EXPECT_EQ(neighborCount(mol, aceC), 3u); // O, CH3, N
    EXPECT_EQ(neighborCount(mol, aceMethyl), 4u);
    EXPECT_EQ(neighborCount(mol, nmeN), 3u); // C, CH3, H
    EXPECT_EQ(neighborCount(mol, nmeMethyl), 4u);
    EXPECT_EQ(neighborCount(mol, alaN), 3u);
    EXPECT_EQ(totalCharge(mol), 0);

    auto difference = [](double a, double b) {
      return std::abs(std::remainder(a - b, 360.0));
    };
    // trans amides: the methyl carbon and CA are anti, O and CA syn
    EXPECT_LT(difference(calculateDihedral(pos(mol, 0, "CH3"), pos(mol, 0, "C"),
                                           pos(mol, 1, "N"), pos(mol, 1, "CA")),
                         180.0),
              1.0);
    EXPECT_LT(difference(calculateDihedral(pos(mol, 0, "O"), pos(mol, 0, "C"),
                                           pos(mol, 1, "N"), pos(mol, 1, "CA")),
                         0.0),
              1.0);
    EXPECT_LT(difference(calculateDihedral(pos(mol, 1, "CA"), pos(mol, 1, "C"),
                                           pos(mol, 2, "N"), pos(mol, 2, "C")),
                         180.0),
              1.0);
    EXPECT_LT(
      difference(calculateDihedral(pos(mol, 1, "O"), pos(mol, 1, "C"),
                                   pos(mol, 2, "N"), pos(mol, 2, "HN1")),
                 180.0),
      1.0);
    // phi and psi of the residue between the caps are the requested ones
    EXPECT_LT(difference(calculateDihedral(pos(mol, 0, "C"), pos(mol, 1, "N"),
                                           pos(mol, 1, "CA"), pos(mol, 1, "C")),
                         -60.0),
              1.0);
    EXPECT_LT(difference(calculateDihedral(pos(mol, 1, "N"), pos(mol, 1, "CA"),
                                           pos(mol, 1, "C"), pos(mol, 2, "N")),
                         -40.0),
              1.0);
    // and the amide is planar at both caps
    EXPECT_LT(difference(calculateDihedral(pos(mol, 0, "O"), pos(mol, 0, "C"),
                                           pos(mol, 1, "N"), pos(mol, 1, "H")),
                         180.0),
              15.0);
  }
}

TEST_F(PeptideBuilderTest, prolinePhiIsFixedByTheRing)
{
  // whatever phi is asked for, proline gets -63 (+63 for D), which keeps CD
  // clear of the previous carbonyl carbon
  for (PeptideStereo stereo : { PeptideStereo::L, PeptideStereo::D }) {
    for (double phi : { 180.0, -120.0, -60.0, 60.0 }) {
      SCOPED_TRACE(QString("%1 phi %2")
                     .arg(stereo == PeptideStereo::L ? "L" : "D")
                     .arg(phi)
                     .toStdString());
      PeptideOptions options;
      options.stereo = stereo;
      options.phi = phi;
      Molecule mol;
      ASSERT_TRUE(build("GLY-PRO-GLY", options, mol));
      const double measured =
        calculateDihedral(pos(mol, 0, "C"), pos(mol, 1, "N"), pos(mol, 1, "CA"),
                          pos(mol, 1, "C"));
      EXPECT_NEAR(measured, stereo == PeptideStereo::L ? -63.0 : 63.0, 1.0);
      EXPECT_GT((pos(mol, 0, "C") - pos(mol, 1, "CD")).norm(), 2.3);
      // the other residues still get the requested phi
      const double glyPhi =
        calculateDihedral(pos(mol, 1, "C"), pos(mol, 2, "N"), pos(mol, 2, "CA"),
                          pos(mol, 2, "C"));
      EXPECT_LT(std::abs(std::remainder(glyPhi - phi, 360.0)), 1.0);
    }
  }
}

TEST_F(PeptideBuilderTest, capsAroundProline)
{
  PeptideOptions options;
  options.nTerminus = NTerminus::Acetyl;
  options.cTerminus = CTerminus::Methylamide;
  Molecule mol;
  ASSERT_TRUE(build("PRO-PRO", options, mol));
  ASSERT_EQ(mol.residueCount(), 4u);
  for (Index i : { Index(1), Index(2) }) {
    const Index n = atomOf(mol, i, "N");
    ASSERT_NE(n, MaxIndex);
    EXPECT_EQ(neighborCount(mol, n), 3u); // previous C, CA, CD
    EXPECT_EQ(atomOf(mol, i, "H"), MaxIndex);
    EXPECT_EQ(mol.formalCharge(n), 0);
  }
  EXPECT_EQ(totalCharge(mol), 0);
  expectSaneGeometry(mol);
}
