/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "aromaticity.h"

#include "elements.h"
#include "graph.h"
#include "mdlvalence_p.h"
#include "molecule.h"
#include "ringperceiver.h"

#include <algorithm>
#include <utility>

namespace Avogadro::Core {

namespace {

/** What the atom's double bonds, if any, are doing. */
struct BondContext
{
  bool ringDouble = false; //!< Double bond to another atom in the same ring.
  bool exocyclicDouble = false; //!< Double bond leaving the ring.
  Index connections = 0;        //!< Neighbors, metals and implicit H included.
  unsigned int orderSum = 0;    //!< Sum of the orders of the explicit bonds.
};

/**
 * Pi electrons this atom contributes to a ring it belongs to.
 *
 * Hand-transcribed chemistry; each case names the structure it is there for.
 * Returns NotAromaticCandidate when the atom has no p orbital to lend, which
 * disqualifies every ring it is in.
 */
signed char contribution(unsigned char atomicNumber, signed char charge,
                         const BondContext& context)
{
  switch (atomicNumber) {
    case 6: // C
      if (charge == 0) {
        if (context.ringDouble)
          return 1; // benzene
        if (context.exocyclicDouble)
          return 0; // the carbonyl of 2-pyridone, or of tropone
        return NotAromaticCandidate; // saturated, as in cyclohexane
      }
      if (charge == -1)
        return context.ringDouble ? 1 : 2; // cyclopentadienyl anion
      if (charge == 1)
        return context.ringDouble ? 1 : 0; // tropylium
      return NotAromaticCandidate;

    case 7:  // N
    case 15: // P
      if (charge == 0) {
        if (context.ringDouble)
          return 1; // pyridine
        if (context.exocyclicDouble)
          return 0; // an N-oxide drawn with a double bond
        if (context.connections == 3)
          return 2; // pyrrole
        return NotAromaticCandidate;
      }
      if (charge == 1) {
        if (context.ringDouble)
          return 1; // pyridinium
        if (context.connections == 3)
          return 2;
        return NotAromaticCandidate; // quaternary, no lone pair left
      }
      if (charge == -1)
        return 2; // deprotonated pyrrole
      return NotAromaticCandidate;

    case 8: // O
      if (charge == 0)
        return context.connections == 2 ? 2 : NotAromaticCandidate; // furan
      if (charge == 1)
        return context.ringDouble ? 1 : 0; // pyrylium
      return NotAromaticCandidate;

    case 16: // S
    case 34: // Se
      if (charge == 0) {
        if (context.exocyclicDouble)
          return 0; // a sulfoxide or sulfone in the ring
        return context.connections == 2 ? 2 : NotAromaticCandidate; // thiophene
      }
      if (charge == 1)
        return context.ringDouble ? 1 : 2;
      return NotAromaticCandidate;

    default:
      // Everything else, boron included. Borazine comes out non-aromatic,
      // which is the answer the default model is meant to give and which also
      // keeps it from depending on how the input drew the B-N bonds.
      return NotAromaticCandidate;
  }
}

bool huckel(int piElectrons)
{
  // 4n+2 for n >= 0.
  return piElectrons >= 2 && ((piElectrons - 2) % 4) == 0;
}

/** The pi electrons a ring needs from an atom that has none as drawn. */
struct Completion
{
  Index atom = MaxIndex; //!< MaxIndex when the ring needs nothing.
  signed char piElectrons = NotAromaticCandidate;
};

/**
 * Complete a face-on ring drawn without its charge. As perceived from geometry,
 * cyclopentadienyl, cycloheptatrienyl and cyclopropenyl each keep one neutral
 * carbon with only single bonds. It gets the two electrons of the
 * cyclopentadienyl carbanion, or none, as the carbocation of the other two.
 */
Completion completeFaceOnRing(const Molecule& mol,
                              const std::vector<Index>& ring,
                              const std::vector<signed char>& piContributions)
{
  if (ring.size() % 2 == 0)
    return {};

  // There must be exactly one atom that cannot contribute as drawn.
  Index open = MaxIndex;
  int total = 0;
  for (Index atom : ring) {
    if (piContributions[atom] != NotAromaticCandidate)
      total += piContributions[atom];
    else if (open == MaxIndex)
      open = atom;
    else
      return {};
  }
  if (open == MaxIndex || mol.atomicNumbers()[open] != 6 ||
      mol.formalCharge(open) != 0)
    return {};

  bool faceOn = false;
  Index neighbors = 0; // Not counting metals.
  for (Index bond : mol.graph().edges(open)) {
    if (mol.bondOrders()[bond] > 1)
      return {};
    const std::pair<Index, Index>& ends = mol.bondPairs()[bond];
    const Index other = (ends.first == open) ? ends.second : ends.first;
    if (!Elements::isMetal(mol.atomicNumbers()[other])) {
      ++neighbors;
      continue;
    }
    faceOn = faceOn || std::all_of(ring.begin(), ring.end(), [&](Index atom) {
               return mol.graph().containsEdge(other, atom);
             });
  }
  // Four neighbors make it sp3, as in a bound cyclopentadiene.
  if (!faceOn || neighbors > 3)
    return {};

  if (huckel(total + 2))
    return { open, 2 };
  if (huckel(total))
    return { open, 0 };
  return {};
}

/**
 * Complete every face-on ring of a fused system. The rings are all judged as
 * drawn, before any of them is completed, and a carbon that two rings would
 * complete differently is left alone. Otherwise the answer would depend on the
 * order of the rings, and so on how the atoms are numbered.
 */
void completeFaceOnRings(const Molecule& mol,
                         const std::vector<std::vector<Index>>& rings,
                         std::vector<signed char>& piContributions)
{
  std::vector<Completion> completions;
  for (const std::vector<Index>& ring : rings) {
    const Completion completion =
      completeFaceOnRing(mol, ring, piContributions);
    if (completion.atom != MaxIndex)
      completions.push_back(completion);
  }

  for (const Completion& completion : completions) {
    const bool agreed = std::all_of(
      completions.begin(), completions.end(), [&](const Completion& other) {
        return other.atom != completion.atom ||
               other.piElectrons == completion.piElectrons;
      });
    if (agreed)
      piContributions[completion.atom] = completion.piElectrons;
  }
}

/**
 * Mark every bond that lies on a cycle, by finding the bridges: a bond is on a
 * cycle exactly when removing it would not disconnect its two ends.
 *
 * Bonds to a metal are never ring bonds, and are left out of the search.
 *
 * This is the iterative form of Tarjan's algorithm, in O(atoms + bonds). It
 * replaces asking RingPerceiver, which is far more expensive and answers a
 * harder question -- see the note on ring systems in perceive().
 */
std::vector<bool> findRingBonds(const Molecule& mol)
{
  const Index atomCount = mol.atomCount();
  const Core::Array<std::pair<Index, Index>>& pairs = mol.bondPairs();
  const Core::Array<unsigned char>& numbers = mol.atomicNumbers();
  std::vector<bool> ringBond(mol.bondCount(), false);

  std::vector<Index> discovery(atomCount, MaxIndex);
  std::vector<Index> low(atomCount, MaxIndex);
  Index timer = 0;

  // Depth first, with an explicit stack: molecules can be long enough that
  // recursing once per atom would overflow it.
  struct Frame
  {
    Index atom;
    Index parentBond;
    Index next; //!< Cursor into this atom's incident bonds.
  };
  std::vector<Frame> stack;
  std::vector<std::vector<size_t>> incident(atomCount);
  for (Index bond = 0; bond < mol.bondCount(); ++bond) {
    // A metal is never part of an aromatic ring here. Keeping its bonds would
    // let M-C-C triangles hide a face-on ligand ring, and chelate rings make
    // e.g. the bond joining bipyridine's rings look like a ring bond. It also
    // keeps metal clusters away from the slow RingPerceiver.
    if (Elements::isMetal(numbers[pairs[bond].first]) ||
        Elements::isMetal(numbers[pairs[bond].second]))
      continue;
    incident[pairs[bond].first].push_back(bond);
    incident[pairs[bond].second].push_back(bond);
  }

  for (Index root = 0; root < atomCount; ++root) {
    if (discovery[root] != MaxIndex)
      continue;
    discovery[root] = low[root] = timer++;
    stack.push_back(Frame{ root, MaxIndex, 0 });

    while (!stack.empty()) {
      Frame& frame = stack.back();
      if (frame.next >= incident[frame.atom].size()) {
        const Index atom = frame.atom;
        const Index parentBond = frame.parentBond;
        stack.pop_back();
        if (!stack.empty()) {
          const Index parent = stack.back().atom;
          low[parent] = std::min(low[parent], low[atom]);
          // A bridge is a tree bond whose subtree reaches no further back.
          if (low[atom] <= discovery[parent] && parentBond != MaxIndex)
            ringBond[parentBond] = true;
        }
        continue;
      }

      const Index bond = incident[frame.atom][frame.next++];
      if (bond == frame.parentBond)
        continue;
      const std::pair<Index, Index>& ends = pairs[bond];
      const Index other = (ends.first == frame.atom) ? ends.second : ends.first;
      if (other == frame.atom)
        continue;

      if (discovery[other] != MaxIndex) {
        // Back edge: it closes a cycle, so it and the tree path are ring bonds.
        low[frame.atom] = std::min(low[frame.atom], discovery[other]);
        ringBond[bond] = true;
      } else {
        discovery[other] = low[other] = timer++;
        stack.push_back(Frame{ other, bond, 0 });
      }
    }
  }

  return ringBond;
}

} // namespace

AromaticityPerceiver::AromaticityPerceiver(const Molecule* m, Model model)
  : m_molecule(m), m_model(model), m_perceived(false)
{
}

void AromaticityPerceiver::setMolecule(const Molecule* m)
{
  m_molecule = m;
  m_perceived = false;
  m_ringSystems.clear();
  m_piContributions.clear();
  m_aromaticAtoms.clear();
  m_aromaticBonds.clear();
}

const std::vector<std::vector<Index>>& AromaticityPerceiver::ringSystems() const
{
  perceive();
  return m_ringSystems;
}

const std::vector<signed char>& AromaticityPerceiver::piContributions() const
{
  perceive();
  return m_piContributions;
}

const std::vector<bool>& AromaticityPerceiver::aromaticAtoms() const
{
  perceive();
  return m_aromaticAtoms;
}

const std::vector<bool>& AromaticityPerceiver::aromaticBonds() const
{
  perceive();
  return m_aromaticBonds;
}

void AromaticityPerceiver::perceive() const
{
  if (m_perceived)
    return;
  m_perceived = true;

  if (m_molecule == nullptr)
    return;

  const Index atomCount = m_molecule->atomCount();
  const Index bondCount = m_molecule->bondCount();
  const Array<std::pair<Index, Index>>& pairs = m_molecule->bondPairs();
  const Array<unsigned char>& orders = m_molecule->bondOrders();
  const Array<unsigned char>& numbers = m_molecule->atomicNumbers();

  m_piContributions.assign(atomCount, NotAromaticCandidate);
  m_aromaticAtoms.assign(atomCount, false);
  m_aromaticBonds.assign(bondCount, false);
  if (atomCount == 0)
    return;

  // Which bonds lie on a cycle. This separates a double bond inside a ring
  // from one leaving it, and bounds all the work below to the ring systems.
  const std::vector<bool> ringBond = findRingBonds(*m_molecule);

  // Per-atom pi contribution.
  std::vector<BondContext> context(atomCount);
  for (Index bond = 0; bond < bondCount; ++bond) {
    const std::pair<Index, Index>& ends = pairs[bond];
    ++context[ends.first].connections;
    ++context[ends.second].connections;
    context[ends.first].orderSum += orders[bond];
    context[ends.second].orderSum += orders[bond];
    if (orders[bond] != 2)
      continue;
    if (ringBond[bond]) {
      context[ends.first].ringDouble = true;
      context[ends.second].ringDouble = true;
    } else {
      context[ends.first].exocyclicDouble = true;
      context[ends.second].exocyclicDouble = true;
    }
  }

  std::vector<bool> inRing(atomCount, false);
  for (Index bond = 0; bond < bondCount; ++bond) {
    if (ringBond[bond]) {
      inRing[pairs[bond].first] = true;
      inRing[pairs[bond].second] = true;
    }
  }

  for (Index atom = 0; atom < atomCount; ++atom) {
    if (!inRing[atom])
      continue;

    // Hydrogens are not always present as atoms -- a structure imported in two
    // dimensions, or from a file that omits them, carries them implicitly. The
    // contribution rules ask how many neighbors an atom has, so count those
    // too, or pyrrole read without its N-H would not be aromatic. An atom whose
    // hydrogens are already explicit is unaffected: its bonds account for the
    // whole valence, leaving nothing implied.
    const signed char charge = m_molecule->formalCharge(atom);
    const unsigned int valence =
      atomValence(numbers[atom], charge, context[atom].connections);
    if (valence > context[atom].orderSum)
      context[atom].connections += valence - context[atom].orderSum;

    m_piContributions[atom] =
      contribution(numbers[atom], charge, context[atom]);
  }

  // Fused ring systems: connected components of the ring bonds.
  std::vector<Index> system(atomCount, MaxIndex);
  Index systemCount = 0;
  for (Index seed = 0; seed < atomCount; ++seed) {
    if (!inRing[seed] || system[seed] != MaxIndex)
      continue;
    std::vector<Index> queue(1, seed);
    system[seed] = systemCount;
    m_ringSystems.emplace_back();
    while (!queue.empty()) {
      const Index atom = queue.back();
      queue.pop_back();
      m_ringSystems.back().push_back(atom);
      for (Index bond : m_molecule->graph().edges(atom)) {
        if (!ringBond[bond])
          continue;
        const std::pair<Index, Index>& ends = pairs[bond];
        const Index other = (ends.first == atom) ? ends.second : ends.first;
        if (system[other] == MaxIndex) {
          system[other] = systemCount;
          queue.push_back(other);
        }
      }
    }
    ++systemCount;
  }

  // A set of atoms is aromatic when every one can contribute and the total
  // satisfies Huckel. Individual rings are tested first, then whole fused
  // systems, which is what catches azulene.
  const auto test = [&](const std::vector<Index>& atoms) {
    int total = 0;
    for (Index atom : atoms) {
      if (m_piContributions[atom] == NotAromaticCandidate)
        return;
      total += m_piContributions[atom];
    }
    if (!huckel(total))
      return;
    for (Index atom : atoms)
      m_aromaticAtoms[atom] = true;
  };

  // The ring bonds of each system, so the loop below does not rescan them all.
  std::vector<std::vector<Index>> systemBonds(m_ringSystems.size());
  for (Index bond = 0; bond < bondCount; ++bond) {
    if (!ringBond[bond])
      continue;
    const Index id = system[pairs[bond].first];
    if (id != MaxIndex)
      systemBonds[id].push_back(bond);
  }

  // RingPerceiver's cost climbs steeply with the size of the graph it is
  // handed -- steeply enough to hang on a molecule with a dozen rings -- so
  // give it one ring system at a time. A ring never spans two systems, so the
  // answer is the same, and systems stay small even when molecules do not.
  const bool hasMetal =
    std::any_of(numbers.begin(), numbers.end(), Elements::isMetal);
  std::vector<Index> local(atomCount, MaxIndex);
  std::vector<std::vector<Index>> rings;
  for (Index id = 0; id < m_ringSystems.size(); ++id) {
    const std::vector<Index>& fused = m_ringSystems[id];

    Molecule subset;
    for (Index atom : fused) {
      local[atom] = subset.atomCount();
      subset.addAtom(numbers[atom]);
    }
    for (Index bond : systemBonds[id]) {
      const std::pair<Index, Index>& ends = pairs[bond];
      subset.addBond(local[ends.first], local[ends.second], orders[bond]);
    }

    RingPerceiver perceiver(&subset);
    rings.clear();
    for (const std::vector<size_t>& ring : perceiver.rings()) {
      rings.emplace_back();
      for (size_t atom : ring)
        rings.back().push_back(fused[atom]);
    }
    // Settle every contribution before testing any ring: rings share atoms.
    if (hasMetal)
      completeFaceOnRings(*m_molecule, rings, m_piContributions);
    for (const std::vector<Index>& ring : rings)
      test(ring);
    if (fused.size() > 1)
      test(fused);

    for (Index atom : fused)
      local[atom] = MaxIndex;
  }

  for (Index bond = 0; bond < bondCount; ++bond) {
    const std::pair<Index, Index>& ends = pairs[bond];
    m_aromaticBonds[bond] = ringBond[bond] && m_aromaticAtoms[ends.first] &&
                            m_aromaticAtoms[ends.second];
  }
}

} // namespace Avogadro::Core
