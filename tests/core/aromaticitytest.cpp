/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/aromaticity.h>
#include <avogadro/core/kekulize.h>
#include <avogadro/core/molecule.h>

#include <algorithm>
#include <cmath>
#include <numeric>
#include <string>
#include <vector>

using Avogadro::Index;
using Avogadro::Core::AromaticityPerceiver;
using Avogadro::Core::Molecule;
using Avogadro::Core::NotAromaticCandidate;

namespace {

/**
 * Build a single ring from a compact description: one entry per ring atom
 * giving its atomic number, formal charge, and the order of the bond to the
 * next atom round the ring.
 */
struct RingAtom
{
  unsigned char atomicNumber;
  signed char charge;
  unsigned char bondToNext;
};

Molecule ring(const std::vector<RingAtom>& atoms)
{
  Molecule mol;
  for (const RingAtom& atom : atoms) {
    Index index = mol.addAtom(atom.atomicNumber).index();
    mol.setFormalCharge(index, atom.charge);
  }
  for (Index i = 0; i < atoms.size(); ++i)
    mol.addBond(i, (i + 1) % atoms.size(), atoms[i].bondToNext);
  return mol;
}

/**
 * True when the first @a ringSize atoms all came out aromatic. Ring atoms are
 * always added first, so any hydrogens or substituents added afterwards -- and
 * which are not in the ring -- are correctly ignored.
 */
bool allAromatic(const Molecule& mol, Index ringSize)
{
  AromaticityPerceiver perceiver(&mol);
  const std::vector<bool>& atoms = perceiver.aromaticAtoms();
  if (atoms.size() < ringSize || ringSize == 0)
    return false;
  for (Index i = 0; i < ringSize; ++i) {
    if (!atoms[i])
      return false;
  }
  return true;
}

bool noneAromatic(const Molecule& mol)
{
  AromaticityPerceiver perceiver(&mol);
  for (bool aromatic : perceiver.aromaticAtoms()) {
    if (aromatic)
      return false;
  }
  return true;
}

constexpr unsigned char C = 6;
constexpr unsigned char N = 7;
constexpr unsigned char O = 8;
constexpr unsigned char S = 16;
constexpr unsigned char B = 5;
constexpr unsigned char H = 1;
constexpr unsigned char Cl = 17;
constexpr unsigned char Cr = 24;
constexpr unsigned char Fe = 26;
constexpr unsigned char Zn = 30;
constexpr unsigned char Zr = 40;
constexpr unsigned char Mo = 42;
constexpr unsigned char Mn = 25;
constexpr unsigned char Ru = 44;
constexpr unsigned char Au = 79;

/** Add an atom bonded to @a neighbor. */
Index addBonded(Molecule& mol, unsigned char atomicNumber, Index neighbor,
                unsigned char order = 1)
{
  const Index atom = mol.addAtom(atomicNumber).index();
  mol.addBond(neighbor, atom, order);
  return atom;
}

/**
 * Add a CH ring with every carbon bonded to @a metal, returning the first
 * carbon, which has no double bond when @a size is odd. A five-membered ring
 * is the cyclopentadienyl anion if @a charged, else drawn all neutral.
 */
Index addFaceOnRing(Molecule& mol, Index metal, int size, bool charged = true)
{
  const Index first = mol.atomCount();
  for (int i = 0; i < size; ++i)
    mol.addAtom(C);
  if (size == 5 && charged)
    mol.setFormalCharge(first, -1);
  for (int i = 0; i < size; ++i) {
    // Double bonds on the last ring positions, never on the charged carbon.
    const bool isDouble = (size - 1 - i) % 2 == 1;
    mol.addBond(first + i, first + (i + 1) % size, isDouble ? 2 : 1);
    addBonded(mol, H, first + i);
    mol.addBond(metal, first + i, 1);
  }
  return first;
}

/** Add @a count carbonyls, drawn M=C=O. */
void addCarbonyls(Molecule& mol, Index metal, int count)
{
  for (int i = 0; i < count; ++i)
    addBonded(mol, O, addBonded(mol, C, metal, 2), 2);
}

/** Exactly the C-C bonds are aromatic, and the metal (atom 0) is not. */
void expectFaceOnRings(const Molecule& mol, size_t ringSize,
                       size_t aromaticCount, size_t systemCount = 2)
{
  AromaticityPerceiver perceiver(&mol);
  size_t found = 0;
  for (Index bond = 0; bond < mol.bondCount(); ++bond) {
    const bool carbonCarbon =
      mol.atomicNumbers()[mol.bondPairs()[bond].first] == C &&
      mol.atomicNumbers()[mol.bondPairs()[bond].second] == C;
    EXPECT_EQ(perceiver.aromaticBonds()[bond], carbonCarbon) << bond;
    if (perceiver.aromaticBonds()[bond])
      ++found;
  }
  EXPECT_EQ(found, aromaticCount);
  EXPECT_FALSE(perceiver.aromaticAtoms()[0]);
  ASSERT_EQ(perceiver.ringSystems().size(), systemCount);
  for (const std::vector<Index>& system : perceiver.ringSystems())
    EXPECT_EQ(system.size(), ringSize);
}

size_t aromaticBondCount(const Molecule& mol)
{
  AromaticityPerceiver perceiver(&mol);
  size_t count = 0;
  for (bool aromatic : perceiver.aromaticBonds()) {
    if (aromatic)
      ++count;
  }
  return count;
}

/**
 * The porphine skeleton in Kekule form, two opposite nitrogens capped either
 * by hydrogens (free base) or, with all four, by zinc.
 */
Molecule porphine(bool metal)
{
  Molecule mol;
  // Each pyrrole unit is N, C(alpha), C(beta), C(beta), C(alpha); the four
  // meso carbons follow.
  for (int unit = 0; unit < 4; ++unit) {
    mol.addAtom(N);
    for (int i = 0; i < 4; ++i)
      mol.addAtom(C);
  }
  for (int i = 0; i < 4; ++i)
    mol.addAtom(C);
  for (Index unit = 0; unit < 4; ++unit) {
    const Index base = 5 * unit;
    for (Index i = 0; i < 5; ++i)
      mol.addBond(base + i, base + (i + 1) % 5, 1);
    mol.addBond(base + 4, 20 + unit, 1);
    mol.addBond(20 + unit, 5 * ((unit + 1) % 4) + 1, 1);
  }

  // Kekulize with hydrogens on the pyrrole nitrogens, then swap them out: a
  // bond to zinc takes the same share of the nitrogen's valence.
  std::vector<bool> flags(mol.bondCount(), true);
  if (!metal) {
    for (Index nitrogen : { 0, 10 }) {
      addBonded(mol, H, nitrogen);
      flags.push_back(false);
    }
    EXPECT_TRUE(Avogadro::Core::kekulize(mol, flags));
  } else {
    const Index zinc = mol.addAtom(Zn).index();
    Molecule freeBase = porphine(false);
    for (Index bond = 0; bond < 28; ++bond)
      mol.setBondOrder(bond, freeBase.bondOrders()[bond]);
    for (Index nitrogen : { 0, 5, 10, 15 })
      mol.addBond(zinc, nitrogen, 1);
  }
  return mol;
}

} // namespace

TEST(AromaticityTest, benzene)
{
  EXPECT_TRUE(allAromatic(ring({ { C, 0, 2 },
                                 { C, 0, 1 },
                                 { C, 0, 2 },
                                 { C, 0, 1 },
                                 { C, 0, 2 },
                                 { C, 0, 1 } }),
                          6));
}

TEST(AromaticityTest, sixMemberedHeterocycles)
{
  // Pyridine: the nitrogen carries a ring double bond and gives one electron.
  EXPECT_TRUE(allAromatic(ring({ { N, 0, 2 },
                                 { C, 0, 1 },
                                 { C, 0, 2 },
                                 { C, 0, 1 },
                                 { C, 0, 2 },
                                 { C, 0, 1 } }),
                          6));
}

TEST(AromaticityTest, fiveMemberedHeterocycles)
{
  // Pyrrole, furan and thiophene all work the same way: the heteroatom has no
  // ring double bond and donates its lone pair.
  for (unsigned char heteroatom : { N, O, S }) {
    Molecule mol = ring({ { heteroatom, 0, 1 },
                          { C, 0, 2 },
                          { C, 0, 1 },
                          { C, 0, 2 },
                          { C, 0, 1 } });
    // Pyrrole's nitrogen needs its hydrogen to reach three connections.
    if (heteroatom == N)
      mol.addBond(0, mol.addAtom(1).index(), 1);
    EXPECT_TRUE(allAromatic(mol, 5)) << "atomic number " << int(heteroatom);
  }
}

TEST(AromaticityTest, imidazole)
{
  Molecule mol = ring({ { N, 0, 1 }, // pyrrole-type, donates two
                        { C, 0, 2 }, //
                        { N, 0, 1 }, // pyridine-type, donates one
                        { C, 0, 2 }, //
                        { C, 0, 1 } });
  mol.addBond(0, mol.addAtom(1).index(), 1);
  EXPECT_TRUE(allAromatic(mol, 5));
}

TEST(AromaticityTest, chargedRings)
{
  // Cyclopentadienyl anion: the carbanion donates its pair, giving six.
  EXPECT_TRUE(allAromatic(
    ring({ { C, -1, 1 }, { C, 0, 2 }, { C, 0, 1 }, { C, 0, 2 }, { C, 0, 1 } }),
    5));

  // Tropylium: the carbocation donates nothing, leaving six from the rest.
  EXPECT_TRUE(allAromatic(ring({ { C, 1, 1 },
                                 { C, 0, 2 },
                                 { C, 0, 1 },
                                 { C, 0, 2 },
                                 { C, 0, 1 },
                                 { C, 0, 2 },
                                 { C, 0, 1 } }),
                          7));
}

TEST(AromaticityTest, antiaromaticAndSaturatedRingsAreNot)
{
  // Cyclobutadiene: four electrons is not 4n+2.
  EXPECT_TRUE(
    noneAromatic(ring({ { C, 0, 2 }, { C, 0, 1 }, { C, 0, 2 }, { C, 0, 1 } })));

  // Cyclohexane: no atom has a p orbital to lend.
  Molecule cyclohexane = ring({ { C, 0, 1 },
                                { C, 0, 1 },
                                { C, 0, 1 },
                                { C, 0, 1 },
                                { C, 0, 1 },
                                { C, 0, 1 } });
  for (Index i = 0; i < 6; ++i) {
    cyclohexane.addBond(i, cyclohexane.addAtom(1).index(), 1);
    cyclohexane.addBond(i, cyclohexane.addAtom(1).index(), 1);
  }
  EXPECT_TRUE(noneAromatic(cyclohexane));

  // Cyclooctatetraene: eight electrons.
  EXPECT_TRUE(noneAromatic(ring({ { C, 0, 2 },
                                  { C, 0, 1 },
                                  { C, 0, 2 },
                                  { C, 0, 1 },
                                  { C, 0, 2 },
                                  { C, 0, 1 },
                                  { C, 0, 2 },
                                  { C, 0, 1 } })));

  // Borazine. Boron is not treated as a candidate, so the answer does not
  // depend on how the B-N bonds were drawn.
  EXPECT_TRUE(noneAromatic(ring({ { B, 0, 1 },
                                  { N, 0, 1 },
                                  { B, 0, 1 },
                                  { N, 0, 1 },
                                  { B, 0, 1 },
                                  { N, 0, 1 } })));
}

TEST(AromaticityTest, exocyclicDoubleBond)
{
  // 2-pyridone: the carbonyl carbon donates nothing, and the amide nitrogen
  // donates its pair, which still totals six.
  Molecule mol = ring({ { N, 0, 1 },
                        { C, 0, 1 },
                        { C, 0, 2 },
                        { C, 0, 1 },
                        { C, 0, 2 },
                        { C, 0, 1 } });
  mol.addBond(0, mol.addAtom(1).index(), 1); // N-H
  mol.addBond(1, mol.addAtom(O).index(), 2); // C=O, leaving the ring

  AromaticityPerceiver perceiver(&mol);
  EXPECT_EQ(perceiver.piContributions()[1], 0) << "carbonyl carbon";
  EXPECT_EQ(perceiver.piContributions()[0], 2) << "amide nitrogen";
  EXPECT_TRUE(perceiver.aromaticAtoms()[0]);
  EXPECT_TRUE(perceiver.aromaticAtoms()[1]);
  EXPECT_FALSE(perceiver.aromaticAtoms()[7]) << "the oxygen is not in a ring";
}

TEST(AromaticityTest, fusedRings)
{
  // Naphthalene, built as two six-membered rings sharing a bond.
  Molecule mol;
  for (int i = 0; i < 10; ++i)
    mol.addAtom(C);
  const int bonds[11][3] = { { 0, 1, 2 }, { 1, 2, 1 }, { 2, 3, 2 }, { 3, 4, 1 },
                             { 4, 5, 2 }, { 5, 0, 1 }, { 4, 6, 1 }, { 6, 7, 2 },
                             { 7, 8, 1 }, { 8, 9, 2 }, { 9, 3, 1 } };
  for (const auto& bond : bonds)
    mol.addBond(bond[0], bond[1], static_cast<unsigned char>(bond[2]));

  EXPECT_TRUE(allAromatic(mol, 10));

  AromaticityPerceiver perceiver(&mol);
  ASSERT_EQ(perceiver.ringSystems().size(), 1u)
    << "the two rings are fused, so they form one system";
  EXPECT_EQ(perceiver.ringSystems()[0].size(), 10u);
}

TEST(AromaticityTest, azuleneNeedsTheWholeSystem)
{
  // Neither ring satisfies Huckel alone -- five and seven atoms -- but the
  // fused system has ten pi electrons.
  Molecule mol;
  for (int i = 0; i < 10; ++i)
    mol.addAtom(C);
  const int bonds[11][3] = { { 0, 1, 2 }, { 1, 2, 1 }, { 2, 3, 2 }, { 3, 4, 1 },
                             { 4, 0, 1 }, { 0, 5, 1 }, { 5, 6, 2 }, { 6, 7, 1 },
                             { 7, 8, 2 }, { 8, 9, 1 }, { 9, 4, 2 } };
  for (const auto& bond : bonds)
    mol.addBond(bond[0], bond[1], static_cast<unsigned char>(bond[2]));

  EXPECT_TRUE(allAromatic(mol, 10));
}

TEST(AromaticityTest, acyclicMoleculesHaveNoAromaticity)
{
  Molecule mol;
  Index a = mol.addAtom(C).index();
  Index b = mol.addAtom(C).index();
  mol.addBond(a, b, 2);

  AromaticityPerceiver perceiver(&mol);
  EXPECT_TRUE(noneAromatic(mol));
  EXPECT_EQ(perceiver.piContributions()[0], NotAromaticCandidate);
  EXPECT_TRUE(perceiver.ringSystems().empty());
}

TEST(AromaticityTest, emptyMolecule)
{
  Molecule mol;
  AromaticityPerceiver perceiver(&mol);
  EXPECT_TRUE(perceiver.aromaticAtoms().empty());
  EXPECT_TRUE(perceiver.ringSystems().empty());

  AromaticityPerceiver detached;
  EXPECT_TRUE(detached.aromaticAtoms().empty());
}

TEST(AromaticityTest, ringsBoundFaceOnToAMetal)
{
  Molecule ferrocene;
  Index iron = ferrocene.addAtom(Fe).index();
  ferrocene.setFormalCharge(iron, 2);
  addFaceOnRing(ferrocene, iron, 5);
  addFaceOnRing(ferrocene, iron, 5);
  expectFaceOnRings(ferrocene, 5, 10);

  Molecule zirconocene;
  Index zirconium = zirconocene.addAtom(Zr).index();
  zirconocene.setFormalCharge(zirconium, 2);
  addFaceOnRing(zirconocene, zirconium, 5);
  addFaceOnRing(zirconocene, zirconium, 5);
  addBonded(zirconocene, Cl, zirconium);
  addBonded(zirconocene, Cl, zirconium);
  expectFaceOnRings(zirconocene, 5, 10);

  Molecule dibenzene;
  Index chromium = dibenzene.addAtom(Cr).index();
  addFaceOnRing(dibenzene, chromium, 6);
  addFaceOnRing(dibenzene, chromium, 6);
  expectFaceOnRings(dibenzene, 6, 12);
}

TEST(AromaticityTest, chelatedBipyridine)
{
  Molecule mol;
  // Two pyridines, nitrogen first, joined at the neighboring carbons.
  for (int unit = 0; unit < 2; ++unit) {
    const Index first = mol.atomCount();
    mol.addAtom(N);
    for (int i = 0; i < 5; ++i)
      mol.addAtom(C);
    for (int i = 0; i < 6; ++i)
      mol.addBond(first + i, first + (i + 1) % 6, i % 2 == 0 ? 2 : 1);
  }
  const Index bridge = mol.bondCount();
  mol.addBond(1, 7, 1);
  const Index zinc = mol.addAtom(Zn).index();
  mol.addBond(zinc, 0, 1);
  mol.addBond(zinc, 6, 1);
  addBonded(mol, Cl, zinc);
  addBonded(mol, Cl, zinc);

  AromaticityPerceiver perceiver(&mol);
  EXPECT_EQ(aromaticBondCount(mol), 12u);
  EXPECT_FALSE(perceiver.aromaticBonds()[bridge]);
  EXPECT_EQ(perceiver.ringSystems().size(), 2u);
}

TEST(AromaticityTest, metalPorphine)
{
  const Molecule freeBase = porphine(false);
  const Molecule zinc = porphine(true);
  EXPECT_EQ(aromaticBondCount(freeBase), 28u);
  EXPECT_EQ(aromaticBondCount(zinc), 28u);

  AromaticityPerceiver perceiver(&zinc);
  for (Index bond = 0; bond < zinc.bondCount(); ++bond) {
    if (zinc.atomicNumbers()[zinc.bondPairs()[bond].first] == Zn ||
        zinc.atomicNumbers()[zinc.bondPairs()[bond].second] == Zn) {
      EXPECT_FALSE(perceiver.aromaticBonds()[bond]) << bond;
    }
  }
}

TEST(AromaticityTest, carbeneDoubleBondedToAMetal)
{
  // Imidazol-2-ylidene: N, C(=Ru), N, C=C.
  Molecule mol =
    ring({ { N, 0, 1 }, { C, 0, 1 }, { N, 0, 1 }, { C, 0, 2 }, { C, 0, 1 } });
  addBonded(mol, H, 0);
  addBonded(mol, H, 2);
  addBonded(mol, Ru, 1, 2);

  EXPECT_TRUE(allAromatic(mol, 5));
  EXPECT_EQ(aromaticBondCount(mol), 5u);
}

TEST(AromaticityTest, metalClustersHaveNoRings)
{
  // A 13 atom close packed cuboctahedron.
  const int sites[13][3] = { { 0, 0, 0 },  { 1, 1, 0 },   { 1, -1, 0 },
                             { -1, 1, 0 }, { -1, -1, 0 }, { 1, 0, 1 },
                             { 1, 0, -1 }, { -1, 0, 1 },  { -1, 0, -1 },
                             { 0, 1, 1 },  { 0, 1, -1 },  { 0, -1, 1 },
                             { 0, -1, -1 } };
  Molecule mol;
  for (int i = 0; i < 13; ++i)
    mol.addAtom(Au);
  for (Index i = 0; i < 13; ++i) {
    for (Index j = i + 1; j < 13; ++j) {
      int distance = 0;
      for (int k = 0; k < 3; ++k)
        distance += (sites[i][k] - sites[j][k]) * (sites[i][k] - sites[j][k]);
      if (distance == 2)
        mol.addBond(i, j, 1);
    }
  }
  ASSERT_EQ(mol.bondCount(), 36u);

  AromaticityPerceiver perceiver(&mol);
  EXPECT_TRUE(perceiver.ringSystems().empty());
  EXPECT_TRUE(noneAromatic(mol));
}

namespace {

/** Ferrocene with no charges, and coordinates for bond order perception. */
Molecule neutralFerrocene()
{
  Molecule mol;
  const Index iron = mol.addAtom(Fe).index();
  mol.setAtomPosition3d(iron, Avogadro::Vector3(0.0, 0.0, 0.0));
  for (double height : { -1.66, 1.66 }) {
    const Index first = addFaceOnRing(mol, iron, 5, false);
    for (Index atom = first; atom < mol.atomCount(); ++atom) {
      // Carbons come first, then their hydrogens in the same order.
      const bool carbon = atom < first + 5;
      const double angle = 2.0 * 3.14159265358979 * ((atom - first) % 5) / 5.0;
      const double radius = carbon ? 1.21 : 2.30;
      mol.setAtomPosition3d(atom, Avogadro::Vector3(radius * std::cos(angle),
                                                    radius * std::sin(angle),
                                                    height));
    }
  }
  return mol;
}

} // namespace

TEST(AromaticityTest, faceOnRingsDrawnWithoutCharges)
{
  Molecule ferrocene;
  Index iron = ferrocene.addAtom(Fe).index();
  const Index open = addFaceOnRing(ferrocene, iron, 5, false);
  addFaceOnRing(ferrocene, iron, 5, false);
  expectFaceOnRings(ferrocene, 5, 10);
  EXPECT_EQ(AromaticityPerceiver(&ferrocene).piContributions()[open], 2);

  Molecule manganese;
  Index mn = manganese.addAtom(Mn).index();
  addFaceOnRing(manganese, mn, 5, false);
  addCarbonyls(manganese, mn, 3);
  expectFaceOnRings(manganese, 5, 5, 1);

  Molecule tropylium;
  Index mo = tropylium.addAtom(Mo).index();
  const Index cation = addFaceOnRing(tropylium, mo, 7);
  addCarbonyls(tropylium, mo, 3);
  expectFaceOnRings(tropylium, 7, 7, 1);
  EXPECT_EQ(AromaticityPerceiver(&tropylium).piContributions()[cation], 0);

  Molecule benzene;
  Index metal = benzene.addAtom(Mo).index();
  addFaceOnRing(benzene, metal, 6);
  addCarbonyls(benzene, metal, 3);
  expectFaceOnRings(benzene, 6, 6, 1);
}

TEST(AromaticityTest, faceOnIndenylDrawnWithoutCharge)
{
  // C1, C2, C3, C3a, C4, C5, C6, C7, C7a
  const int bonds[10][2] = { { 0, 1 }, { 1, 2 }, { 2, 3 }, { 3, 4 }, { 4, 5 },
                             { 5, 6 }, { 6, 7 }, { 7, 8 }, { 8, 0 }, { 8, 3 } };
  // The double bonds, leaving C1, C2 or the fusion carbon C3a without one.
  const std::vector<std::vector<int>> forms = { { 1, 4, 6, 9 },
                                                { 8, 2, 4, 6 },
                                                { 8, 1, 4, 6 } };
  for (const std::vector<int>& doubles : forms) {
    Molecule mol;
    for (int i = 0; i < 9; ++i)
      mol.addAtom(C);
    for (const auto& bond : bonds)
      mol.addBond(bond[0], bond[1], 1);
    for (int bond : doubles)
      mol.setBondOrder(bond, 2);
    const Index iron = mol.addAtom(Fe).index();
    for (Index atom : { 0, 1, 2, 3, 8 })
      mol.addBond(iron, atom, 1);
    for (Index atom : { 0, 1, 2, 4, 5, 6, 7 })
      addBonded(mol, H, atom);

    EXPECT_TRUE(allAromatic(mol, 9));
    EXPECT_EQ(aromaticBondCount(mol), 10u);
  }
}

TEST(AromaticityTest, sharedOpenCarbonDoesNotDependOnNumbering)
{
  // The open carbon is in two rings that would complete it differently: with
  // two electrons for the all-carbon ring, none for the one with two N-H.
  const unsigned char elements[7] = { C, C, C, C, C, N, N };
  const int bonds[8][3] = {
    { 0, 1, 1 }, { 1, 2, 2 }, { 2, 3, 1 }, { 3, 4, 2 },
    { 4, 0, 1 }, { 1, 5, 1 }, { 5, 6, 1 }, { 6, 4, 1 }
  };
  std::vector<int> position(7);
  std::iota(position.begin(), position.end(), 0);
  do {
    Molecule mol;
    for (int i = 0; i < 7; ++i)
      mol.addAtom(C);
    for (int i = 0; i < 7; ++i)
      mol.setAtomicNumber(position[i], elements[i]);
    for (const auto& bond : bonds) {
      mol.addBond(position[bond[0]], position[bond[1]],
                  static_cast<unsigned char>(bond[2]));
    }
    const Index iron = mol.addAtom(Fe).index();
    for (Index i = 0; i < 7; ++i)
      mol.addBond(iron, i, 1);

    AromaticityPerceiver perceiver(&mol);
    ASSERT_EQ(perceiver.piContributions()[position[0]], NotAromaticCandidate);
    ASSERT_TRUE(noneAromatic(mol));
  } while (std::next_permutation(position.begin(), position.end()));
}

TEST(AromaticityTest, ferroceneFromPerceivedBondOrders)
{
  Molecule mol = neutralFerrocene();
  for (Index bond = 0; bond < mol.bondCount(); ++bond)
    mol.setBondOrder(bond, 1);
  mol.perceiveBondOrders();
  expectFaceOnRings(mol, 5, 10);
}

TEST(AromaticityTest, ringsNotBoundFaceOnNeedTheirCharge)
{
  const auto cyclopentadiene = []() {
    Molecule mol =
      ring({ { C, 0, 1 }, { C, 0, 2 }, { C, 0, 1 }, { C, 0, 2 }, { C, 0, 1 } });
    for (Index i = 0; i < 5; ++i)
      addBonded(mol, H, i);
    return mol;
  };

  // No metal at all.
  EXPECT_TRUE(noneAromatic(cyclopentadiene()));

  // eta1: only the sp3 carbon is bonded to the metal.
  Molecule sigma = cyclopentadiene();
  addBonded(sigma, Fe, 0);
  EXPECT_TRUE(noneAromatic(sigma));

  // A CH2 carbon is sp3 even when drawn bonded to the metal with the rest.
  Molecule diene = cyclopentadiene();
  addBonded(diene, H, 0);
  const Index iron = diene.addAtom(Fe).index();
  for (Index i = 0; i < 5; ++i)
    diene.addBond(iron, i, 1);
  EXPECT_TRUE(noneAromatic(diene));

  // eta5-cyclohexadienyl: the CH2 is not bonded to the metal.
  Molecule dienyl = ring({ { C, 0, 1 },
                           { C, 0, 2 },
                           { C, 0, 1 },
                           { C, 0, 1 },
                           { C, 0, 2 },
                           { C, 0, 1 } });
  const Index manganese = dienyl.addAtom(Mn).index();
  for (Index i = 1; i < 6; ++i)
    dienyl.addBond(manganese, i, 1);
  EXPECT_TRUE(noneAromatic(dienyl));

  // eta4-cyclobutadiene has four electrons.
  Molecule butadiene =
    ring({ { C, 0, 2 }, { C, 0, 1 }, { C, 0, 2 }, { C, 0, 1 } });
  const Index metal = butadiene.addAtom(Fe).index();
  for (Index i = 0; i < 4; ++i)
    butadiene.addBond(metal, i, 1);
  EXPECT_TRUE(noneAromatic(butadiene));
}
