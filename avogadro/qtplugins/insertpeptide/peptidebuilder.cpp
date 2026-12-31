/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "peptidebuilder.h"

#include <avogadro/core/angletools.h>
#include <avogadro/core/array.h>
#include <avogadro/core/elements.h>
#include <avogadro/core/internalcoordinates.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/residue.h>

#include <QtCore/QDebug>
#include <QtCore/QFile>
#include <QtCore/QRegularExpression>
#include <QtCore/QTextStream>

#include <algorithm>
#include <cmath>
#include <map>
#include <string>
#include <vector>

namespace Avogadro::QtPlugins {

using Core::Array;
using Core::InternalCoordinate;
using Core::Molecule;

namespace {

const std::map<char, std::string> threeLetterCodes = {
  // map single letter codes to three letter codes
  // e.g. https://en.wikipedia.org/wiki/Amino_acid
  { 'A', "ALA" }, { 'R', "ARG" }, { 'N', "ASN" }, { 'D', "ASP" },
  { 'C', "CYS" }, { 'Q', "GLN" }, { 'E', "GLU" }, { 'G', "GLY" },
  { 'H', "HIS" }, { 'I', "ILE" }, { 'L', "LEU" }, { 'K', "LYS" },
  { 'M', "MET" }, { 'F', "PHE" }, { 'P', "PRO" }, { 'S', "SER" },
  { 'T', "THR" }, { 'W', "TRP" }, { 'Y', "TYR" }, { 'V', "VAL" },
  { 'O', "PYL" }, { 'U', "SEC" }
};

// Used to store the amino acids as they are built
struct AminoAcid
{
  std::vector<unsigned char> atomicNumbers;
  std::vector<std::string> atomNames;
  std::vector<InternalCoordinate> internalCoords;
};

AminoAcid readAminoAcid(const QString& directory, const QString& code)
{
  AminoAcid aa;

  // The code names a file in the directory, so it must be a plain name.
  static const QRegularExpression plainName("^[A-Z0-9]{1,8}$");
  if (!plainName.match(code).hasMatch())
    return aa;

  // Construct the filename (e.g., "ALA.zmat")
  QFile file(directory + "/" + code + ".zmat");
  if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
    qDebug() << "Failed to open amino acid file:" << file.fileName();
    return aa;
  }

  QTextStream in(&file);

  while (!in.atEnd()) {
    QString line = in.readLine().trimmed();

    // Skip empty lines
    if (line.isEmpty())
      continue;

    // Parse the line
    static const QRegularExpression whitespace("\\s+");
    QStringList parts = line.split(whitespace, Qt::SkipEmptyParts);

    // Need at least: Element AtomName Distance Angle Dihedral RefAtom1 RefAtom2
    // RefAtom3
    if (parts.size() < 8)
      continue;

    const QString& element = parts[0];
    const QString& atomName = parts[1];
    double distance = parts[2].toDouble();
    double angle = parts[3].toDouble();
    double dihedral = parts[4].toDouble();
    int refAtom1 = parts[5].toInt();
    int refAtom2 = parts[6].toInt();
    int refAtom3 = parts[7].toInt();

    // Get atomic number from element symbol
    unsigned char atomicNum =
      Core::Elements::atomicNumberFromSymbol(element.toStdString());
    aa.atomicNumbers.push_back(atomicNum);
    aa.atomNames.push_back(atomName.toStdString());

    // Create internal coordinate
    InternalCoordinate coord;

    // Convert 1-based indices to 0-based (but keep special cases)
    // 0 means no reference, keep as is
    coord.a = (refAtom1 > 0) ? refAtom1 - 1 : MaxIndex;
    coord.b = (refAtom2 > 0) ? refAtom2 - 1 : MaxIndex;
    coord.c = (refAtom3 > 0) ? refAtom3 - 1 : MaxIndex;

    coord.length = distance;
    // Keep in degrees as used in InternalCoordinate
    coord.angle = angle;
    coord.dihedral = dihedral;

    aa.internalCoords.push_back(coord);
  }

  file.close();

#ifndef NDEBUG
  qDebug() << "Read" << aa.atomicNumbers.size() << "atoms for" << code;
#endif

  return aa;
}

// The atoms that play the backbone roles. Standard residues have N, CA, C and
// O; ACE has no N or CA, its methyl carbon taking the place of CA; NME has no
// CA or C, its methyl carbon (named "C") taking the place of CA.
enum class Role
{
  None,
  N,
  CA,
  C,
  O,
  H
};

struct BackboneNames
{
  std::string n, ca, c, o, h; // empty when the residue has no such atom
};

BackboneNames backboneNames(const std::string& residue)
{
  if (residue == "ACE")
    return { "", "CH3", "C", "O", "" };
  if (residue == "NME")
    return { "N", "C", "", "", "HN1" };
  return { "N", "CA", "C", "O", "H" };
}

Role roleOf(const BackboneNames& names, const std::string& atom)
{
  if (atom == names.n)
    return Role::N;
  if (atom == names.ca)
    return Role::CA;
  if (atom == names.c)
    return Role::C;
  if (atom == names.o)
    return Role::O;
  if (atom == names.h)
    return Role::H;
  return Role::None;
}

// Does the residue have the atoms the builder needs to link it to its
// neighbors?
bool hasBackbone(const std::string& residue, const AminoAcid& amino)
{
  const BackboneNames names = backboneNames(residue);
  auto has = [&amino](const std::string& atom) {
    return std::find(amino.atomNames.begin(), amino.atomNames.end(), atom) !=
           amino.atomNames.end();
  };
  if (residue == "ACE")
    return has(names.c) && has(names.o) && has(names.ca);
  if (residue == "NME")
    return has(names.n) && has(names.ca);
  return has(names.n) && has(names.ca) && has(names.c);
}

void AddTerminus(unsigned char element, const QString& atomID, Index a,
                 double distance, Index b, double angle, Index c,
                 double dihedral, Molecule& molecule,
                 Array<InternalCoordinate>& coords)
{
  if (molecule.residueCount() == 0)
    return; // can't do anything -- we're in a weird state

  auto& residue = molecule.residue(molecule.residueCount() - 1);

  auto atom = molecule.addAtom(element);
  residue.addResidueAtom(atomID.toStdString(), atom);

  InternalCoordinate coord;
  coord.a = a;
  coord.b = b;
  coord.c = c;
  coord.length = distance;
  coord.angle = angle;
  coord.dihedral = dihedral;
  coords.push_back(coord);

  // Add a bond between the recently created atom and our "a"
  molecule.addBond(molecule.atomCount() - 1, a, 1);
}

// Add the hydrogens the N-terminal group still lacks, staggered about the
// N-CA bond with the groups the residue already has on N (its own H, and
// proline's CD). The residue's own H is placed by its z-matrix, so where it
// sits is read back rather than assumed. The hydrogens are added in the
// opposite sense for D residues, so a D peptide is the mirror image of L.
void addNTerminus(NTerminus nTerm, PeptideStereo stereo, Molecule& molecule,
                  Array<InternalCoordinate>& coords, Index n, Index ca, Index c)
{
  const double sense = (stereo == PeptideStereo::D) ? -1.0 : 1.0;
  const Array<Vector3> positions = Core::internalToCartesian(molecule, coords);
  if (n >= positions.size() || ca >= positions.size() || c >= positions.size())
    return;

  // torsion of each group on N about the N-CA bond, measured from C
  std::vector<double> existing;
  for (Index k = 0; k < positions.size(); ++k) {
    if (k == n || k == ca)
      continue;
    if ((positions[k] - positions[n]).norm() < 1.7)
      existing.push_back(calculateDihedral(positions[k], positions[n],
                                           positions[ca], positions[c]));
  }

  // NH3+ has three groups besides CA, neutral NH2 two
  const int wanted = (nTerm == NTerminus::Ammonium) ? 3 : 2;
  const int missing = wanted - static_cast<int>(existing.size());
  if (missing <= 0)
    return;

  std::vector<double> dihedrals;
  if (existing.empty()) {
    // not expected, but still stagger what we add
    dihedrals = { sense * 60.0, 180.0, sense * -60.0 };
    dihedrals.resize(missing);
  } else if (existing.size() == 1) {
    // the other groups sit a third of a turn to either side
    dihedrals = { existing[0] + sense * 120.0, existing[0] - sense * 120.0 };
    dihedrals.resize(missing);
  } else {
    // opposite the bisector of the two groups already there
    double x = 0.0, y = 0.0;
    for (double angle : existing) {
      x += std::cos(angle * DEG_TO_RAD);
      y += std::sin(angle * DEG_TO_RAD);
    }
    double middle = std::atan2(y, x) / DEG_TO_RAD;
    if (std::hypot(x, y) < 1.0e-6)
      middle = existing[0] + 90.0; // the two groups are opposite each other
    dihedrals = { middle + 180.0 };
  }

  const double angle = (nTerm == NTerminus::Ammonium) ? 109.5 : 111.0;
  const char* names[] = { "H2", "H3" };
  for (size_t k = 0; k < dihedrals.size() && k < 2; ++k)
    AddTerminus(1, names[k], n, 1.009, ca, angle, c, dihedrals[k], molecule,
                coords);
}

} // namespace

QStringList parseSequence(const QString& text)
{
  QString sequenceText = text.trimmed();
  QStringList sequenceList = sequenceText.split('-');

  // Check if we have single letter codes (no dashes, short strings)
  if (sequenceList.size() == 1 && sequenceList[0].length() > 3) {
    // Might be single letter codes like "ACDEFG"
    QString singleLetters = sequenceList[0];
    sequenceList.clear();
    for (int i = 0; i < singleLetters.length(); i++) {
      char letter = singleLetters[i].toUpper().toLatin1();
      auto it = threeLetterCodes.find(letter);
      if (it != threeLetterCodes.end())
        sequenceList.append(QString::fromStdString(it->second));
    }
  }
  return sequenceList;
}

bool buildPeptide(const QStringList& sequence, const PeptideOptions& options,
                  const QString& aminoDirectory, Molecule& newMol)
{
  if (newMol.atomCount() != 0 || newMol.residueCount() != 0)
    return false; // we build into an empty molecule

  const double phi = options.phi;
  const double psi = options.psi;
  // Proline's ring ties phi to about -63 degrees (+63 for D); any other
  // value pushes CD into the previous carbonyl carbon (0.7 A at phi = 180).
  const double prolinePhi = (options.stereo == PeptideStereo::D) ? 63.0 : -63.0;
  NTerminus nTerm = options.nTerminus;
  CTerminus cTerm = options.cTerminus;
  const QChar chainId = options.chain.isNull() ? QChar('A') : options.chain;

  // keep a map of the amino acids (i.e., only read once)
  std::map<std::string, AminoAcid> aaMap;

  // Read a residue once, and say whether it is usable.
  auto load = [&](const QString& name) {
    const std::string key = name.toStdString();
    auto it = aaMap.find(key);
    if (it == aaMap.end()) {
      AminoAcid aa = readAminoAcid(aminoDirectory, name);
      if (options.stereo == PeptideStereo::D) {
        // Mirror through the N-CA-C plane: negate every dihedral.
        // Bond lengths and angles are invariant under reflection, so this
        // converts the L geometry from the zmat into its D enantiomer.
        for (auto& coord : aa.internalCoords)
          coord.dihedral = -coord.dihedral;
      }
      it = aaMap.emplace(key, std::move(aa)).first;
    }
    if (it->second.atomicNumbers.empty() || !hasBackbone(key, it->second)) {
      qWarning() << "Failed to read amino acid, skipping:" << name;
      return false;
    }
    return true;
  };

  // Normalize the sequence: trim, drop empty tokens, and drop any residue
  // that cannot be loaded. This keeps "first" and "last" residue logic
  // correct even when a token (e.g., "XYZ" or a stray dash) is invalid.
  QStringList sequenceList;
  for (const QString& token : sequence) {
    QString name = token.trimmed().toUpper();
    if (!name.isEmpty() && load(name))
      sequenceList.append(name);
  }

  // ACE can only start a peptide and NME only end one
  QStringList placed;
  for (int k = 0; k < sequenceList.size(); ++k) {
    const QString& name = sequenceList[k];
    if ((name == "ACE" && !placed.isEmpty()) ||
        (name == "NME" && k != sequenceList.size() - 1)) {
      qWarning() << "Cap is not at the right end of the peptide, skipping:"
                 << name;
      continue;
    }
    placed.append(name);
  }
  sequenceList = placed;

  // caps alone are not a peptide
  const bool hasResidue = std::any_of(
    sequenceList.begin(), sequenceList.end(),
    [](const QString& name) { return name != "ACE" && name != "NME"; });
  if (!hasResidue)
    return false;

  // add the caps the options ask for, unless the sequence has them already
  if (nTerm == NTerminus::Acetyl && sequenceList.first() != "ACE" &&
      load("ACE"))
    sequenceList.prepend("ACE");
  if (cTerm == CTerminus::Methylamide && sequenceList.last() != "NME" &&
      load("NME"))
    sequenceList.append("NME");
  const bool hasAce = sequenceList.first() == "ACE";
  const bool hasNme = sequenceList.last() == "NME";
  // a typed cap wins over the terminus option, and a cap that could not be
  // added leaves the neutral amine or acid
  if (hasAce)
    nTerm = NTerminus::Acetyl;
  else if (nTerm == NTerminus::Acetyl)
    nTerm = NTerminus::Amine;
  if (hasNme)
    cTerm = CTerminus::Methylamide;
  else if (cTerm == CTerminus::Methylamide)
    cTerm = CTerminus::Acid;

  // iterate through sequenceList to read the amino acids
  Index currentResidueNumber = 0;
  Array<InternalCoordinate> internalCoords;
  // Track atom indices across residues
  Index totalAtomCount = 0;
  Index previousN = MaxIndex;
  Index previousCA = MaxIndex;
  Index previousC = MaxIndex;
  Index previousO = MaxIndex;
  bool previousIsAce = false;

  for (int i = 0; i < sequenceList.size(); i++) {
    std::string aaStdString = sequenceList[i].toStdString();
    const AminoAcid& amino = aaMap[aaStdString];
    const BackboneNames backbone = backboneNames(aaStdString);
    const bool isAce = (aaStdString == "ACE");
    const bool isNme = (aaStdString == "NME");
    const bool isProline = (aaStdString == "PRO");
    const bool isLastResidue = (i == sequenceList.size() - 1);
    const bool isFirstResidue = (i == 0);

    // the backbone atoms of this residue, as they are added
    Index currentN = MaxIndex;
    Index currentCA = MaxIndex;
    Index currentC = MaxIndex;
    Index currentO = MaxIndex;

    // Create residue
    char chainChar = chainId.toLatin1();
    auto& residue =
      newMol.addResidue(aaStdString, ++currentResidueNumber, chainChar);

    // Add atoms from this amino acid
    for (size_t j = 0; j < amino.atomNames.size(); j++) {
      std::string atomName = amino.atomNames[j];
      const Role role = roleOf(backbone, atomName);

      // Skip OXT/HXT for non-terminal residues
      if (!isLastResidue && (atomName == "OXT" || atomName == "HXT"))
        continue;
      // if it's the last residue, check the terminus
      if (isLastResidue && atomName == "HXT" &&
          cTerm == CTerminus::Carboxylate) {
        // CO2- termination
        continue;
      }
      // Proline's nitrogen is part of a five-membered ring (bonded to CA + CD).
      // For non-N-terminal residues it also forms the peptide bond to the
      // previous C, leaving no room for an N-H. Skip the H from the zmat.
      if (!isFirstResidue && aaStdString == "PRO" && atomName == "H")
        continue;

      // Add atom to molecule
      auto atom = newMol.addAtom(amino.atomicNumbers[j]);
      residue.addResidueAtom(atomName, atom);

      // formal charges
      if (isLastResidue && atomName == "OXT" &&
          cTerm == CTerminus::Carboxylate) {
        atom.setFormalCharge(-1);
      }
      if (isFirstResidue && role == Role::N && nTerm == NTerminus::Ammonium) {
        atom.setFormalCharge(1);
      }

      // Handle internal coordinates
      InternalCoordinate coord = amino.internalCoords[j];

      // For residues after the first, we need to adjust references
      if (i > 0) {
        // Atoms need to reference previous residue atoms for the peptide bond
        if (role == Role::N && previousIsAce) {
          // N bonds to the acetyl carbonyl carbon, in the plane of ACE
          coord.a = previousC;
          coord.b = previousO;
          coord.c = previousCA; // the methyl carbon
          coord.length = 1.335; // typical peptide bond length
          coord.angle = 122.7;  // typical O=C-N angle
          coord.dihedral = 180.0;
        } else if (role == Role::N) {
          // N connects to previous C
          coord.a = previousC;
          coord.b = previousCA;
          coord.c = previousN;
          coord.length = 1.329; // typical peptide bond length
          coord.angle = 116.2;  // typical CA-C-N angle
          coord.dihedral = psi;
        } else if (role == Role::CA) {
          // CA connects to N (just added); for NME this is the methyl carbon
          coord.a = currentN; // N we just added
          coord.b = previousC;
          coord.c = previousCA;
          coord.angle = 121.7;    // typical C-N-CA angle
          coord.dihedral = 180.0; // omega
        } else if (role == Role::C) {
          coord.a = currentCA; // CA we just added
          coord.b = currentN;  // N we just added
          coord.c = previousC;
          coord.dihedral = isProline ? prolinePhi : phi;
        } else if (role == Role::H && isNme) {
          // the amide H is trans to the previous O, cis to the previous CA
          coord.a = currentN;
          coord.b = previousC;
          coord.c = previousCA;
          coord.length = 1.01;
          coord.angle = 119.0;
          coord.dihedral = 0.0;
        } else {
          // Other atoms: adjust their reference indices
          // Add offset for all atoms from previous residues
          if (coord.a != MaxIndex)
            coord.a += totalAtomCount;
          if (coord.b != MaxIndex)
            coord.b += totalAtomCount;
          if (coord.c != MaxIndex)
            coord.c += totalAtomCount;
        }

        // The amide is planar, so the N-H lies in the C(i-1)-N-CA plane,
        // anti to C(i-1): H-N-CA-C is phi + 180.
        if (role == Role::H && !isNme) {
          coord.angle = 120.0;
          coord.dihedral = phi + 180.0;
        }
      }
      internalCoords.push_back(coord);

#ifndef NDEBUG
      qDebug() << " added " << QString::fromStdString(atomName) << " "
               << atom.index() << " " << coord.a << " " << coord.b << " "
               << coord.c << " " << coord.length << " " << coord.angle << " "
               << coord.dihedral;
#endif

      // Track key atoms for next residue
      const Index added = newMol.atomCount() - 1;
      if (role == Role::N)
        currentN = added;
      else if (role == Role::CA)
        currentCA = added;
      else if (role == Role::C)
        currentC = added;
      else if (role == Role::O)
        currentO = added;
    }

    if (isFirstResidue && !isAce) {
      // fix the N terminus (e.g., NH2 or NH3+)
      addNTerminus(nTerm, options.stereo, newMol, internalCoords, currentN,
                   currentCA, currentC);
    }

    totalAtomCount = newMol.atomCount();
    residue.resolveResidueBonds(newMol);
    if (i > 0 && previousC != MaxIndex && currentN != MaxIndex) {
      // Add peptide bond
      newMol.addBond(previousC, currentN);
      // adjust the dihedral of the previous oxygen, which ACE keeps planar
      // with its methyl carbon
      if (!previousIsAce && previousO < internalCoords.size())
        internalCoords[previousO].dihedral = 180.0 + psi;
    }

    previousN = currentN;
    previousCA = currentCA;
    previousC = currentC;
    previousO = currentO;
    previousIsAce = isAce;
  }

  // A nitrogen with four bonds (counting bond orders) is an ammonium or
  // iminium, e.g. Lys NZ, Arg NH2, His ND1. The residue dictionary supplies
  // the double bonds, so infer the +1 charge here rather than from data.
  for (Index i = 0; i < newMol.atomCount(); ++i) {
    if (newMol.atomicNumber(i) != 7 || newMol.formalCharge(i) != 0)
      continue;
    unsigned int bondOrderSum = 0;
    for (const auto& bond : newMol.bonds(i))
      bondOrderSum += bond.order();
    if (bondOrderSum == 4)
      newMol.setFormalCharge(i, 1);
  }

  // Convert internal coordinates to Cartesian
  Array<Vector3> positions = Core::internalToCartesian(newMol, internalCoords);

  // Set atom positions
  for (size_t i = 0; i < positions.size(); i++) {
    newMol.setAtomPosition3d(i, positions[i]);
  }

  return true;
}

} // namespace Avogadro::QtPlugins
