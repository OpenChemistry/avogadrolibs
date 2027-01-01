/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "mkl.h"

#include <avogadro/core/elements.h>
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
using Core::startsWith;
using std::string;
using std::vector;

namespace {

// Read the next non-blank line, trimmed. Returns false at the end of input,
// with an empty line.
bool nextLine(std::istream& in, string& line)
{
  constexpr const char* whitespace = " \n\r\t";
  while (Core::getLine(in, line)) {
    const size_t first = line.find_first_not_of(whitespace);
    if (first == string::npos)
      continue;
    // trim in place, to reuse the buffer for every line of a large file
    line.erase(line.find_last_not_of(whitespace) + 1);
    line.erase(0, first);
    return true;
  }
  return false; // getLine() cleared the line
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

// Append the tokens from first on, which must all be finite numbers, to out.
bool parseDoubles(const vector<std::string_view>& tokens, size_t first,
                  vector<double>& out)
{
  for (size_t i = first; i < tokens.size(); ++i) {
    const auto value = Core::lexicalCast<double>(tokens[i]);
    if (!value)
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

// The shell type from its name and number of functions, UU if not supported
GaussianSet::orbital shellType(const string& name, int count)
{
  if (name == "s" && count == 1)
    return GaussianSet::S;
  if (name == "p" && count == 3)
    return GaussianSet::P;
  if (name == "sp" && count == 4)
    return GaussianSet::SP;
  if (name == "d" && count == 5)
    return GaussianSet::D5;
  if (name == "d" && count == 6)
    return GaussianSet::D;
  if (name == "f" && count == 7)
    return GaussianSet::F7;
  if (name == "f" && count == 10)
    return GaussianSet::F;
  if (name == "g" && count == 9)
    return GaussianSet::G9;
  if (name == "g" && count == 15)
    return GaussianSet::G;
  return GaussianSet::UU;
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
    if (tokens.size() != 4) {
      appendError("Invalid atom line in MKL file.");
      return false;
    }
    const auto z = Core::lexicalCast<int>(tokens[0]);
    if (!z || *z < 1 || *z >= Core::element_count) {
      appendError("Invalid atomic number in MKL file.");
      return false;
    }
    if (!parseDoubles(tokens, 1, m_aPos)) {
      appendError("Invalid atom coordinates in MKL file.");
      return false;
    }
    m_aNums.push_back(*z);
  }
  appendError("Unterminated $COORD section in MKL file.");
  return false;
}

bool MklFile::readBasis(std::istream& in, size_t& blockCount)
{
  string line;
  vector<std::string_view> tokens;
  bool haveShell = false;
  double scale = 1.0; // of the current shell

  blockCount = 1;
  while (nextLine(in, line) && !isEnd(line)) {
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
      const auto type = shellType(Core::toLower(string(tokens[1])), *count);
      if (type == GaussianSet::UU) {
        appendError("Unsupported shell type or function count in the MKL "
                    "basis set: " +
                    line);
        return false;
      }
      scale = 1.0;
      if (tokens.size() > 2) {
        const auto value = Core::lexicalCast<double>(tokens[2]);
        if (!value || *value <= 0.0) {
          appendError("Invalid shell scale factor in the MKL basis set.");
          return false;
        }
        scale = *value;
      }
      m_shellTypes.push_back(type);
      m_shellNums.push_back(0);
      m_shelltoAtom.push_back(static_cast<int>(blockCount));
      haveShell = true;
      continue;
    }

    // A primitive of the current shell
    if (!haveShell) {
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
    m_a.push_back(values[0] * scale * scale);
    m_c.push_back(values[1]);
    if (sp)
      m_csp.push_back(values[2]);
    ++m_shellNums.back();
  }
  if (!isEnd(line)) {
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
  const auto has = [this](GaussianSet::orbital type) {
    return std::find(m_shellTypes.begin(), m_shellTypes.end(), type) !=
           m_shellTypes.end();
  };
  m_cartesianD = has(GaussianSet::D);
  m_cartesianF = has(GaussianSet::F);
  m_cartesianG = has(GaussianSet::G);
  if ((m_cartesianD && has(GaussianSet::D5)) ||
      (m_cartesianF && has(GaussianSet::F7)) ||
      (m_cartesianG && has(GaussianSet::G9))) {
    appendError("Both spherical and Cartesian shells of the same angular "
                "momentum in the MKL basis set are not supported.");
    return false;
  }
  return true;
}

bool MklFile::readCoefficients(std::istream& in, bool beta)
{
  const size_t nbf = basisFunctionCount();
  if (nbf == 0) {
    appendError("Orbital coefficients without a basis set in MKL file.");
    return false;
  }

  vector<double>& coefficients = beta ? m_betaMOcoeffs : m_MOcoeffs;
  vector<double>& energies = beta ? m_betaOrbitalEnergy : m_orbitalEnergy;
  vector<string>& labels = beta ? m_betaSymmetryLabels : m_symmetryLabels;

  string line;
  vector<std::string_view> tokens;
  vector<double> blockEnergies;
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
    for (const auto& token : tokens)
      labels.emplace_back(token);

    // Their energies, in Hartree
    blockEnergies.clear();
    if (!nextLine(in, line) || line[0] == '$') {
      appendError("Truncated orbital block in MKL file.");
      return false;
    }
    Core::tokenize(line, tokens);
    if (tokens.size() != count || !parseDoubles(tokens, 0, blockEnergies)) {
      appendError("The orbital energies of an MKL block do not match its "
                  "orbital labels.");
      return false;
    }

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
    }
  }
  appendError("Unterminated orbital coefficients in MKL file.");
  return false;
}

bool MklFile::read(std::istream& in, Core::Molecule& molecule)
{
  // ORCA's interchange format: same conventions as its Molden files.
  m_writtenByOrca = true;

  string line;
  if (!nextLine(in, line) || !startsWith(line, "$MKL")) {
    appendError("Not an MKL file: the first line must be $MKL.");
    return false;
  }

  bool haveAlpha = false;
  bool haveBeta = false;
  bool haveOccupationAlpha = false;
  bool haveOccupationBeta = false;
  size_t blockCount = 0;
  vector<double> chargeMultiplicity; // empty if not in the file
  vector<double> charges;
  vector<std::string_view> tokens;

  while (nextLine(in, line)) {
    if (line[0] != '$')
      continue; // comment or stray text between sections
    Core::tokenize(line, tokens);
    string name(tokens[0]);
    name = Core::toLower(name);

    if (name == "$char_mult") {
      chargeMultiplicity.clear();
      if (!readNumbers(in, chargeMultiplicity))
        return false;
      if (chargeMultiplicity.size() < 2) {
        appendError("Invalid $CHAR_MULT section in MKL file.");
        return false;
      }
    } else if (name == "$coord") {
      if (!readCoordinates(in))
        return false;
    } else if (name == "$charges") {
      if (!readNumbers(in, charges))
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
      haveOccupationAlpha = true;
    } else if (name == "$occ_beta") {
      if (!readNumbers(in, m_occupationBeta))
        return false;
      haveOccupationBeta = true;
    } else {
      // $AUXBASIS and anything we do not know: skip to $END
      while (nextLine(in, line) && !isEnd(line)) {}
      if (!isEnd(line)) {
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
  const bool haveBasis = !m_shellTypes.empty();
  if (haveBasis && blockCount != atomCount) {
    appendError("The number of basis set blocks in MKL file does not match "
                "the number of atoms.");
    return false;
  }

  // Occupations must match the orbitals of each spin
  if (haveAlpha && (!haveOccupationAlpha ||
                    m_occupationAlpha.size() != m_orbitalEnergy.size())) {
    appendError("The alpha occupations in MKL file do not match the "
                "number of orbitals.");
    return false;
  }
  if (haveBeta && (!haveOccupationBeta ||
                   m_occupationBeta.size() != m_betaOrbitalEnergy.size())) {
    appendError("The beta occupations in MKL file do not match the "
                "number of orbitals.");
    return false;
  }
  if (haveBeta && !haveAlpha) {
    appendError("Beta orbitals without alpha orbitals in MKL file.");
    return false;
  }

  // m_electrons is the total, of which m_electronsBeta are beta electrons
  m_electronsBeta = haveBeta ? countElectrons(m_occupationBeta) : 0;
  m_electrons = countElectrons(m_occupationAlpha) + m_electronsBeta;
  m_openShell = haveBeta;

  // orca_2mkl labels every orbital a1g, whatever its symmetry
  const auto allPlaceholders = [](const vector<string>& labels) {
    return std::all_of(labels.begin(), labels.end(), [](const string& label) {
      return Core::caseInsensitiveEquals(label, "a1g");
    });
  };
  if (allPlaceholders(m_symmetryLabels) &&
      allPlaceholders(m_betaSymmetryLabels)) {
    m_symmetryLabels.clear();
    m_betaSymmetryLabels.clear();
  }

  if (!buildMolecule(molecule, haveBasis))
    return false;

  if (!chargeMultiplicity.empty()) {
    molecule.setData("totalCharge",
                     static_cast<int>(std::lround(chargeMultiplicity[0])));
    molecule.setData("totalSpinMultiplicity",
                     static_cast<int>(std::lround(chargeMultiplicity[1])));
  }

  if (!charges.empty() && charges.size() == atomCount) {
    MatrixX mulliken(static_cast<Eigen::Index>(atomCount), 1);
    for (size_t i = 0; i < atomCount; ++i)
      mulliken(static_cast<Eigen::Index>(i), 0) = charges[i];
    molecule.setPartialCharges("Mulliken", mulliken);
  }

  return true;
}

} // namespace Avogadro::QuantumIO
