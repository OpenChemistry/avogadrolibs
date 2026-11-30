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
    QStringList parts =
      line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);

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
// sits is read back rather than assumed.
void addNTerminus(NTerminus nTerm, Molecule& molecule,
                  Array<InternalCoordinate>& coords, Index n, Index ca, Index c)
{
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
    dihedrals = { 60.0, 180.0, -60.0 };
    dihedrals.resize(missing);
  } else if (existing.size() == 1) {
    // the other groups sit a third of a turn to either side
    dihedrals = { existing[0] + 120.0, existing[0] - 120.0 };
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
  const NTerminus nTerm = options.nTerminus;
  const CTerminus cTerm = options.cTerminus;
  const QChar chainId = options.chain.isNull() ? QChar('A') : options.chain;

  // keep a map of the amino acids (i.e., only read once)
  std::map<std::string, AminoAcid> aaMap;

  // Normalize the sequence: trim, drop empty tokens, and drop any residue
  // that cannot be loaded. This keeps "first" and "last" residue logic
  // correct even when a token (e.g., "XYZ" or a stray dash) is invalid.
  QStringList sequenceList;
  for (const QString& token : sequence) {
    QString name = token.trimmed().toUpper();
    if (name.isEmpty())
      continue;

    std::string aaStdString = name.toStdString();
    auto it = aaMap.find(aaStdString);
    if (it == aaMap.end()) {
      AminoAcid aa = readAminoAcid(aminoDirectory, name);
      if (options.stereo == PeptideStereo::D) {
        // Mirror through the N-CA-C plane: negate every dihedral.
        // Bond lengths and angles are invariant under reflection, so this
        // converts the L geometry from the zmat into its D enantiomer.
        for (auto& coord : aa.internalCoords)
          coord.dihedral = -coord.dihedral;
      }
      it = aaMap.emplace(aaStdString, std::move(aa)).first;
    }

    if (it->second.atomicNumbers.empty()) {
      qWarning() << "Failed to read amino acid, skipping:" << name;
      continue;
    }
    sequenceList.append(name);
  }

  if (sequenceList.isEmpty())
    return false;

  // iterate through sequenceList to read the amino acids
  Index currentResidueNumber = 0;
  Array<InternalCoordinate> internalCoords;
  // Track atom indices across residues
  Index totalAtomCount = 0;
  Index previousN = MaxIndex;
  Index previousCA = MaxIndex;
  Index previousC = MaxIndex;
  Index previousO = MaxIndex;
  Index currentN = MaxIndex;
  Index currentCA = MaxIndex;
  Index currentC = MaxIndex;
  Index currentO = MaxIndex;

  for (int i = 0; i < sequenceList.size(); i++) {
    std::string aaStdString = sequenceList[i].toStdString();
    const AminoAcid& amino = aaMap[aaStdString];

    // Create residue
    char chainChar = chainId.toLatin1();
    auto& residue =
      newMol.addResidue(aaStdString, ++currentResidueNumber, chainChar);

    // Add atoms from this amino acid
    for (size_t j = 0; j < amino.atomNames.size(); j++) {
      std::string atomName = amino.atomNames[j];

      // Skip terminal atoms for middle residues
      bool isLastResidue = (i == sequenceList.size() - 1);
      bool isFirstResidue = (i == 0);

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
      if (isFirstResidue && atomName == "N" && nTerm == NTerminus::Ammonium) {
        atom.setFormalCharge(1);
      }

      // Handle internal coordinates
      InternalCoordinate coord = amino.internalCoords[j];

      // For residues after the first, we need to adjust references
      if (i > 0) {
        // Atoms need to reference previous residue atoms for the peptide bond
        if (atomName == "N") {
          // N connects to previous C
          coord.a = previousC;
          coord.b = previousCA;
          coord.c = previousN;
          coord.length = 1.329; // typical peptide bond length
          coord.angle = 116.2;  // typical CA-C-N angle
          coord.dihedral = psi;
        } else if (atomName == "CA") {
          // CA connects to N (just added)
          coord.a = currentN; // N we just added
          coord.b = previousC;
          coord.c = previousCA;
          coord.angle = 121.7;    // typical C-N-CA angle
          coord.dihedral = 180.0; // omega
        } else if (atomName == "C") {
          coord.a = currentCA; // CA we just added
          coord.b = currentN;  // N we just added
          coord.c = previousC;
          coord.dihedral = phi;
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

        // adjust the N-H position
        if (atomName == "H") {
          coord.angle = 120.0;
          coord.dihedral = phi + 180.0 + 5.0 * sin(psi * DEG_TO_RAD);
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
      if (atomName == "N")
        currentN = newMol.atomCount() - 1;
      else if (atomName == "CA")
        currentCA = newMol.atomCount() - 1;
      else if (atomName == "C")
        currentC = newMol.atomCount() - 1;
      else if (atomName == "O")
        currentO = newMol.atomCount() - 1;
    }

    if (i == 0) {
      // fix the N terminus (e.g., NH2 or NH3+)
      addNTerminus(nTerm, newMol, internalCoords, currentN, currentCA,
                   currentC);
    }

    totalAtomCount = newMol.atomCount();
    residue.resolveResidueBonds(newMol);
    if (i > 0 && previousC != MaxIndex && currentN != MaxIndex) {
      // Add peptide bond
      newMol.addBond(previousC, currentN);
      // adjust the dihedral of the previous oxygen
      if (previousO < internalCoords.size())
        internalCoords[previousO].dihedral = 180.0 + psi;
    }

    previousN = currentN;
    previousCA = currentCA;
    previousC = currentC;
    previousO = currentO;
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
