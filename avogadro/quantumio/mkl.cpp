/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "mkl.h"

#include <avogadro/core/gaussianset.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/utilities.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <istream>
#include <string_view>

namespace Avogadro::QuantumIO {

using Core::GaussianSet;
using std::string;
using std::vector;

namespace {

constexpr int maxAtomicNumber = 118;

bool startsWith(const string& text, std::string_view prefix)
{
  return text.size() >= prefix.size() &&
         std::string_view(text).substr(0, prefix.size()) == prefix;
}

// Read the next non-blank line, trimmed. Returns false at the end of input.
bool nextLine(std::istream& in, string& line)
{
  string raw;
  while (Core::getLine(in, raw)) {
    line = Core::trimmed(raw);
    if (!line.empty())
      return true;
  }
  line.clear();
  return false;
}

// "$END", possibly with leading white space (already trimmed) or a comment
bool isEnd(const string& line)
{
  return startsWith(line, "$END");
}

bool isAlphabetic(std::string_view token)
{
  return !token.empty() && std::isalpha(static_cast<unsigned char>(token[0]));
}

// Parse all of the tokens as finite numbers.
bool parseDoubles(const vector<std::string_view>& tokens, size_t first,
                  vector<double>& out)
{
  for (size_t i = first; i < tokens.size(); ++i) {
    const auto value = Core::lexicalCast<double>(tokens[i]);
    if (!value || !std::isfinite(*value))
      return false;
    out.push_back(*value);
  }
  return true;
}

// Sum the occupations before rounding, since those of natural orbitals are
// fractional. An orbital holds zero to two electrons: clamp anything else, so
// that a damaged file cannot overflow the count.
int countElectrons(const vector<double>& occupations)
{
  double electrons = 0.0;
  for (double occupation : occupations)
    electrons += std::clamp(occupation, 0.0, 2.0);
  return static_cast<int>(std::lround(electrons));
}

struct ShellKind
{
  GaussianSet::orbital type;
  int l;          // for the Molden flags: 2 d, 3 f, 4 g, else 0
  bool cartesian; // meaningful for l >= 2
  bool valid;
};

ShellKind shellKind(const string& name, int count)
{
  if (name == "s" && count == 1)
    return { GaussianSet::S, 0, false, true };
  if (name == "p" && count == 3)
    return { GaussianSet::P, 1, false, true };
  if (name == "sp" && count == 4)
    return { GaussianSet::SP, 0, false, true };
  if (name == "d" && count == 5)
    return { GaussianSet::D5, 2, false, true };
  if (name == "d" && count == 6)
    return { GaussianSet::D, 2, true, true };
  if (name == "f" && count == 7)
    return { GaussianSet::F7, 3, false, true };
  if (name == "f" && count == 10)
    return { GaussianSet::F, 3, true, true };
  if (name == "g" && count == 9)
    return { GaussianSet::G9, 4, false, true };
  if (name == "g" && count == 15)
    return { GaussianSet::G, 4, true, true };
  return { GaussianSet::UU, 0, false, false };
}

} // namespace

MklFile::MklFile() = default;

MklFile::~MklFile() = default;

std::vector<std::string> MklFile::fileExtensions() const
{
  return { "mkl" };
}

std::vector<std::string> MklFile::mimeTypes() const
{
  return {};
}

bool MklFile::readNumbers(std::istream& in, vector<double>& values)
{
  string line;
  vector<std::string_view> tokens;
  while (nextLine(in, line)) {
    if (isEnd(line))
      return true;
    if (line[0] == '$') {
      appendError("Unexpected section start in an MKL numeric section.");
      return false;
    }
    Core::tokenize(line, tokens);
    if (!parseDoubles(tokens, 0, values)) {
      appendError("Invalid number in an MKL file section.");
      return false;
    }
  }
  appendError("Unterminated section in MKL file (missing $END).");
  return false;
}

bool MklFile::readCoordinates(std::istream& in)
{
  string line;
  vector<std::string_view> tokens;
  while (nextLine(in, line)) {
    if (isEnd(line))
      return true;
    Core::tokenize(line, tokens);
    if (tokens.size() < 4) {
      appendError("Invalid atom line in MKL file.");
      return false;
    }
    const auto z = Core::lexicalCast<int>(tokens[0]);
    if (!z || *z < 1 || *z > maxAtomicNumber) {
      appendError("Invalid atomic number in MKL file.");
      return false;
    }
    vector<double> xyz;
    xyz.reserve(3);
    if (tokens.size() != 4 || !parseDoubles(tokens, 1, xyz)) {
      appendError("Invalid atom coordinates in MKL file.");
      return false;
    }
    m_aNums.push_back(*z);
    m_aPos.insert(m_aPos.end(), xyz.begin(), xyz.end());
  }
  appendError("Unterminated $COORD section in MKL file.");
  return false;
}

bool MklFile::readBasis(std::istream& in, size_t& blockCount)
{
  string line;
  vector<std::string_view> tokens;
  bool haveSpherical[5] = { false, false, false, false, false };
  bool haveCartesian[5] = { false, false, false, false, false };
  bool haveShell = false;
  bool terminated = false;

  blockCount = 1;
  while (nextLine(in, line)) {
    if (isEnd(line)) {
      terminated = true;
      break;
    }
    if (startsWith(line, "$$")) {
      ++blockCount;
      continue;
    }
    if (line[0] == '$') {
      appendError("Unexpected section start in the MKL basis set.");
      return false;
    }
    Core::tokenize(line, tokens);
    if (tokens.size() >= 2 && isAlphabetic(tokens[1])) {
      // A shell: <number of functions> <type> <scale factor>
      const auto count = Core::lexicalCast<int>(tokens[0]);
      if (!count) {
        appendError("Invalid shell line in the MKL basis set.");
        return false;
      }
      string name(tokens[1]);
      name = Core::toLower(name);
      const ShellKind kind = shellKind(name, *count);
      if (!kind.valid) {
        appendError("Unsupported shell type or function count in the MKL "
                    "basis set: " +
                    string(line));
        return false;
      }
      double scale = 1.0;
      if (tokens.size() > 2) {
        const auto value = Core::lexicalCast<double>(tokens[2]);
        if (!value || !std::isfinite(*value) || !(*value > 0.0)) {
          appendError("Invalid shell scale factor in the MKL basis set.");
          return false;
        }
        scale = *value;
      }
      if (kind.l >= 2) {
        if (kind.cartesian)
          haveCartesian[kind.l] = true;
        else
          haveSpherical[kind.l] = true;
      }
      m_shellTypes.push_back(kind.type);
      m_shellNums.push_back(0);
      m_shelltoAtom.push_back(static_cast<int>(blockCount));
      m_shellScale.push_back(scale);
      haveShell = true;
      continue;
    }

    // A primitive of the current shell
    if (!haveShell || m_shellTypes.empty()) {
      appendError("Primitive found before any shell in the MKL basis set.");
      return false;
    }
    const bool sp = m_shellTypes.back() == GaussianSet::SP;
    if (tokens.size() != (sp ? 3u : 2u)) {
      appendError("Invalid primitive line in the MKL basis set.");
      return false;
    }
    vector<double> values;
    if (!parseDoubles(tokens, 0, values)) {
      appendError("Invalid number in the MKL basis set.");
      return false;
    }
    const double scale = m_shellScale.back();
    m_a.push_back(values[0] * scale * scale);
    m_c.push_back(values[1]);
    if (sp)
      m_csp.push_back(values[2]);
    ++m_shellNums.back();
  }
  if (!terminated) {
    appendError("Unterminated $BASIS section in MKL file.");
    return false;
  }

  for (size_t shell = 0; shell < m_shellNums.size(); ++shell) {
    if (m_shellNums[shell] == 0) {
      appendError("A shell without primitives in the MKL basis set.");
      return false;
    }
  }

  // The Molden flags are per angular momentum.
  for (int l = 2; l <= 4; ++l) {
    if (haveSpherical[l] && haveCartesian[l]) {
      appendError("Both spherical and Cartesian shells of the same angular "
                  "momentum in the MKL basis set are not supported.");
      return false;
    }
  }
  if (haveSpherical[2] || haveCartesian[2])
    m_cartesianD = haveCartesian[2];
  if (haveSpherical[3] || haveCartesian[3])
    m_cartesianF = haveCartesian[3];
  if (haveSpherical[4] || haveCartesian[4])
    m_cartesianG = haveCartesian[4];

  m_haveBasis = haveShell;
  return true;
}

bool MklFile::readCoefficients(std::istream& in, bool beta)
{
  const size_t nbf = basisFunctionCount();
  if (!m_haveBasis || nbf == 0) {
    appendError("Orbital coefficients without a basis set in MKL file.");
    return false;
  }

  vector<double>& coefficients = beta ? m_betaMOcoeffs : m_MOcoeffs;
  vector<double>& energies = beta ? m_betaOrbitalEnergy : m_orbitalEnergy;
  vector<string>& labels = beta ? m_betaSymmetryLabels : m_symmetryLabels;

  string line;
  vector<std::string_view> tokens;
  vector<double> values;
  vector<double> block; // rows of the current block
  while (nextLine(in, line)) {
    if (isEnd(line))
      return true;
    if (line[0] == '$') {
      appendError("Unexpected section start in the MKL orbital block.");
      return false;
    }

    // The symmetry labels of the block's orbitals
    Core::tokenize(line, tokens);
    const size_t count = tokens.size();
    if (energies.size() + count > nbf) {
      appendError("More molecular orbitals than basis functions in MKL file.");
      return false;
    }
    vector<string> blockLabels;
    blockLabels.reserve(count);
    for (const auto& token : tokens)
      blockLabels.emplace_back(token);

    // Their energies, in Hartree
    values.clear();
    if (!nextLine(in, line) || line[0] == '$') {
      appendError("Truncated orbital block in MKL file.");
      return false;
    }
    Core::tokenize(line, tokens);
    if (tokens.size() != count || !parseDoubles(tokens, 0, values)) {
      appendError("The orbital energies of an MKL block do not match its "
                  "orbital labels.");
      return false;
    }
    vector<double> blockEnergies = values;

    // nbf rows of one coefficient per orbital of the block
    block.clear();
    for (size_t row = 0; row < nbf; ++row) {
      if (!nextLine(in, line) || line[0] == '$') {
        appendError("Truncated orbital coefficients in MKL file.");
        return false;
      }
      Core::tokenize(line, tokens);
      if (tokens.size() != count || !parseDoubles(tokens, 0, block)) {
        appendError("Invalid row of orbital coefficients in MKL file.");
        return false;
      }
    }

    // Store orbital by orbital, as the Molden reader does.
    for (size_t mo = 0; mo < count; ++mo) {
      for (size_t row = 0; row < nbf; ++row)
        coefficients.push_back(block[row * count + mo]);
      energies.push_back(blockEnergies[mo] * HARTREE_TO_EV_D);
      labels.push_back(blockLabels[mo]);
    }
  }
  appendError("Unterminated orbital coefficients in MKL file.");
  return false;
}

bool MklFile::read(std::istream& in, Core::Molecule& molecule)
{
  // ORCA's interchange format: same conventions as its Molden files.
  m_orcaTitle = true;

  string line;
  if (!nextLine(in, line) || !startsWith(line, "$MKL")) {
    appendError("Not an MKL file: the first line must be $MKL.");
    return false;
  }

  bool haveAlpha = false;
  bool haveBeta = false;
  size_t blockCount = 0;
  vector<std::string_view> tokens;

  while (nextLine(in, line)) {
    if (line[0] != '$')
      continue; // comment or stray text between sections
    Core::tokenize(line, tokens);
    string name(tokens[0]);
    name = Core::toLower(name);

    if (name == "$char_mult") {
      vector<double> values;
      if (!readNumbers(in, values))
        return false;
      if (values.size() < 2) {
        appendError("Invalid $CHAR_MULT section in MKL file.");
        return false;
      }
      m_charge = static_cast<int>(std::lround(values[0]));
      m_multiplicity = static_cast<int>(std::lround(values[1]));
      m_haveChargeMultiplicity = true;
    } else if (name == "$coord") {
      if (!readCoordinates(in))
        return false;
    } else if (name == "$charges") {
      if (!readNumbers(in, m_charges))
        return false;
    } else if (name == "$basis") {
      if (!readBasis(in, blockCount))
        return false;
    } else if (name == "$coeff_alpha") {
      if (!readCoefficients(in, false))
        return false;
      haveAlpha = true;
    } else if (name == "$coeff_beta") {
      if (!readCoefficients(in, true))
        return false;
      haveBeta = true;
    } else if (name == "$occ_alpha") {
      if (!readNumbers(in, m_occupationAlpha))
        return false;
      m_haveOccupationAlpha = true;
    } else if (name == "$occ_beta") {
      if (!readNumbers(in, m_occupationBeta))
        return false;
      m_haveOccupationBeta = true;
    } else {
      // $AUXBASIS and anything we do not know: skip to $END
      bool terminated = false;
      while (nextLine(in, line)) {
        if (isEnd(line)) {
          terminated = true;
          break;
        }
      }
      if (!terminated) {
        appendError("Unterminated section in MKL file (missing $END).");
        return false;
      }
    }
  }

  const size_t atomCount = m_aNums.size();
  if (atomCount == 0) {
    appendError("No atoms in MKL file.");
    return false;
  }
  if (m_haveBasis && blockCount != atomCount) {
    appendError("The number of basis set blocks in MKL file does not match "
                "the number of atoms.");
    return false;
  }

  // Occupations must match the orbitals of each spin
  if (haveAlpha || haveBeta) {
    if (haveAlpha && (!m_haveOccupationAlpha ||
                      m_occupationAlpha.size() != m_orbitalEnergy.size())) {
      appendError("The alpha occupations in MKL file do not match the "
                  "number of orbitals.");
      return false;
    }
    if (haveBeta && (!m_haveOccupationBeta ||
                     m_occupationBeta.size() != m_betaOrbitalEnergy.size())) {
      appendError("The beta occupations in MKL file do not match the "
                  "number of orbitals.");
      return false;
    }
    if (haveBeta && !haveAlpha) {
      appendError("Beta orbitals without alpha orbitals in MKL file.");
      return false;
    }
  }
  // m_electrons is the total, of which m_electronsBeta are beta electrons
  m_electronsBeta = haveBeta ? countElectrons(m_occupationBeta) : 0;
  m_electrons = countElectrons(m_occupationAlpha) + m_electronsBeta;
  m_openShell = haveBeta;

  // ORCA labels every orbital a1g when there is no point-group symmetry
  bool allPlaceholder = true;
  for (const auto* labels : { &m_symmetryLabels, &m_betaSymmetryLabels }) {
    for (const string& label : *labels) {
      if (Core::toLower(label) != "a1g") {
        allPlaceholder = false;
        break;
      }
    }
  }
  if (allPlaceholder) {
    m_symmetryLabels.clear();
    m_betaSymmetryLabels.clear();
  }

  if (!buildMolecule(molecule, m_haveBasis))
    return false;

  if (m_haveChargeMultiplicity) {
    molecule.setData("totalCharge", m_charge);
    molecule.setData("totalSpinMultiplicity", m_multiplicity);
  }

  if (!m_charges.empty() && m_charges.size() == atomCount) {
    MatrixX charges(static_cast<Eigen::Index>(atomCount), 1);
    for (size_t i = 0; i < atomCount; ++i)
      charges(static_cast<Eigen::Index>(i), 0) = m_charges[i];
    molecule.setPartialCharges("Mulliken", charges);
  }

  return true;
}

} // namespace Avogadro::QuantumIO
