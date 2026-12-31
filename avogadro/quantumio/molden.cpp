/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "molden.h"

#include <avogadro/core/elements.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/utilities.h>

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string_view>

using std::cout;
using std::endl;
using std::string;
using std::vector;

namespace Avogadro::QuantumIO {

using Core::Atom;
using Core::BasisSet;
using Core::GaussianSet;

namespace {

// Self-overlap of a contracted shell of angular momentum l whose coefficients
// belong to normalized primitives. The overlap of two normalized primitives
// is (2 sqrt(a b) / (a + b))^(l + 3/2).
double shellSelfOverlap(const double* exponents, const double* coefficients,
                        size_t count, int l)
{
  double overlap = 0.0;
  for (size_t i = 0; i < count; ++i) {
    for (size_t j = 0; j < count; ++j) {
      overlap += coefficients[i] * coefficients[j] *
                 std::pow(2.0 * std::sqrt(exponents[i] * exponents[j]) /
                            (exponents[i] + exponents[j]),
                          l + 1.5);
    }
  }
  return overlap;
}

// How ORCA's Molden files differ from the xtb convention for a shell: the
// factor for its coefficients. The positions (relative to the first function
// of the shell) of the MO coefficients ORCA negates are appended to flips.
// cartesian is set for Cartesian d, f and g, which have not been checked.
double orcaShellAdjustment(GaussianSet::orbital type, vector<size_t>& flips,
                           bool& cartesian)
{
  switch (type) {
    case GaussianSet::D5:
      return 1.0 / std::sqrt(3.0);
    case GaussianSet::F7:
      // Molden order m = 0, +1, -1, +2, -2, +3, -3, which is also the order
      // of GaussianSetTools::pointF7
      flips.push_back(5);
      flips.push_back(6);
      return 1.0 / std::sqrt(15.0);
    case GaussianSet::G9:
      // m = 0, +1, -1, +2, -2, +3, -3, +4, -4 (pointG9)
      for (size_t k = 5; k < 9; ++k)
        flips.push_back(k);
      return 1.0 / std::sqrt(35.0);
    case GaussianSet::D:
    case GaussianSet::F:
    case GaussianSet::G:
      cartesian = true;
      return 1.0;
    default:
      return 1.0;
  }
}

// Electrons in one orbital, rounded to a whole number. An orbital holds zero
// to two electrons, so clamp anything else: a damaged file could otherwise
// overflow the electron counts, which are sums over all the orbitals.
int orbitalElectrons(double occupation)
{
  if (std::isnan(occupation))
    return 0;
  return static_cast<int>(std::lround(std::clamp(occupation, 0.0, 2.0)));
}

} // namespace

MoldenFile::MoldenFile()
  : m_coordFactor(1.0), m_electrons(0), m_mode(Unrecognized)
{
}

MoldenFile::~MoldenFile() {}

std::vector<std::string> MoldenFile::fileExtensions() const
{
  std::vector<std::string> extensions;
  extensions.emplace_back("mold");
  extensions.emplace_back("molf");
  extensions.emplace_back("molden");
  return extensions;
}

std::vector<std::string> MoldenFile::mimeTypes() const
{
  return std::vector<std::string>();
}

bool MoldenFile::read(std::istream& in, Core::Molecule& molecule)
{
  // Read the log file line by line, most sections are terminated by an empty
  // line, so they should be retained.
  while (!in.eof() && in.good()) {
    processLine(in);
  }

  return buildMolecule(molecule);
}

bool MoldenFile::buildMolecule(Core::Molecule& molecule, bool withBasis)
{
  if (m_aPos.size() % 3 != 0) {
    appendError("Invalid atom coordinate data in Molden file.");
    return false;
  }

  const size_t atomCount = m_aPos.size() / 3;
  if (m_aNums.size() < atomCount) {
    appendError("Invalid atom list in Molden file.");
    return false;
  }

  for (size_t i = 0; i < atomCount; ++i) {
    Atom a = molecule.addAtom(static_cast<unsigned char>(m_aNums[i]));
    const size_t posIndex = i * 3;
    a.setPosition3d(
      Vector3(m_aPos[posIndex], m_aPos[posIndex + 1], m_aPos[posIndex + 2]));
  }
  // Do simple bond perception.
  molecule.perceiveBondsSimple();
  molecule.perceiveBondOrders();

  if (withBasis) {
    auto* basis = new GaussianSet;
    if (!load(basis, atomCount)) {
      delete basis;
      return false;
    }

    molecule.setBasisSet(basis);
    basis->setMolecule(&molecule);
  }

  if (!m_frequencies.empty() &&
      m_frequencies.size() == m_vibDisplacements.size()) {
    molecule.setVibrationFrequencies(m_frequencies);
    molecule.setVibrationLx(m_vibDisplacements);

    // if we don't have intensities, set them all to zero
    if (m_IRintensities.size() != m_frequencies.size()) {
      m_IRintensities.resize(m_frequencies.size());
      for (unsigned int i = 0; i < m_frequencies.size(); i++)
        m_IRintensities[i] = 0.0;
    }
    molecule.setVibrationIRIntensities(m_IRintensities);

    if (!m_RamanIntensities.empty())
      molecule.setVibrationRamanIntensities(m_RamanIntensities);
  }

  return true;
}

void MoldenFile::processLine(std::istream& in)
{
  // First truncate the line, remove trailing white space and check for blanks.
  string line;
  if (!Core::getLine(in, line) || Core::trimmed(line).empty())
    return;

  // The text of a [Title] section is free-form, so keep it away from the
  // section tests below.
  if (m_mode == Title && Core::trimmed(line)[0] != '[') {
    if (Core::contains(line, "orca_2mkl"))
      m_orcaTitle = true;
    return;
  }

  // The tokens are views into line: use them before line is read or
  // assigned again, and tokenize again afterwards.
  auto& list = m_tokens;
  Core::tokenize(line, list);

  // Big switch statement checking for various things we are interested in. The
  // Molden file format uses sections, each starts with a header line of the
  // form [Atoms], and the beginning of a new section denotes the end of the
  // last.
  if (Core::contains(line, "[Atoms]") || Core::contains(line, "[ATOMS]")) {
    if (list.size() > 1 && list[1].find("AU") != std::string_view::npos)
      m_coordFactor = BOHR_TO_ANGSTROM_D;
    m_mode = Atoms;
  } else if (Core::contains(line, "[Title]") ||
             Core::contains(line, "[TITLE]")) {
    m_mode = Title;
  } else if (Core::contains(line, "[GTO]")) {
    m_mode = GTO;
  } else if (Core::contains(line, "[MO]")) {
    m_mode = MO;
  } else if (Core::contains(line, "[FREQ]")) {
    m_mode = Frequencies;
  } else if (Core::contains(line, "[FR-NORM-COORD]")) {
    m_mode = VibrationalModes;
  } else if (Core::contains(line, "[INT]")) {
    m_mode = Intensities;
  } else if (Core::contains(line, "5D") || Core::contains(line, "5d")) {
    // Handles [5D], [5D7F], [5D7F11G], etc. (Dalton combined tokens)
    m_cartesianD = false;
    // Check for combined tokens like [5D7F] or [5D7F11G]
    if (Core::contains(line, "7F") || Core::contains(line, "7f"))
      m_cartesianF = false;
    if (Core::contains(line, "9G") || Core::contains(line, "9g"))
      m_cartesianG = false;
  } else if (Core::contains(line, "7F") || Core::contains(line, "7f")) {
    m_cartesianF = false;
    if (Core::contains(line, "9G") || Core::contains(line, "9g"))
      m_cartesianG = false;
  } else if (Core::contains(line, "9G") || Core::contains(line, "9g")) {
    m_cartesianG = false;
  } else if (Core::contains(line, "[")) { // unknown section
    m_mode = Unrecognized;
  } else {
    // We are in a section, and must parse the lines in that section.
    string shell;
    GaussianSet::orbital shellType;

    std::streampos currentPos = in.tellg();

    // Parsing a line of data in a section - what mode are we in?
    switch (m_mode) {
      case Atoms:
        readAtom(list);
        break;
      case GTO: {
        // TODO: detect dead files and make bullet-proof
        if (list.empty())
          break;
        int atom = Core::lexicalCast<int>(list[0]).value_or(0);

        Core::getLine(in, line);
        line = Core::trimmed(line);
        while (!line.empty()) { // Read the shell types in this GTO.
          Core::tokenize(line, list);
          // a shell line is "<type> <numGTOs> ...", so both are required
          if (list.size() < 2)
            break;
          shell = string(list[0]);
          shell = Core::toLower(shell);
          shellType = GaussianSet::UU;
          if (shell == "sp")
            shellType = GaussianSet::SP;
          else if (shell == "s")
            shellType = GaussianSet::S;
          else if (shell == "p")
            shellType = GaussianSet::P;
          else if (shell == "d") {
            if (m_cartesianD)
              shellType = GaussianSet::D;
            else
              shellType = GaussianSet::D5;
          } else if (shell == "f") {
            if (m_cartesianF)
              shellType = GaussianSet::F;
            else
              shellType = GaussianSet::F7;
          } else if (shell == "g") {
            if (m_cartesianG)
              shellType = GaussianSet::G;
            else
              shellType = GaussianSet::G9;
          }
          // TODO if Molden ever supports h, i, j
          if (shellType != GaussianSet::UU) {
            m_shellTypes.push_back(shellType);
            m_shelltoAtom.push_back(atom);
          } else {
            return;
          }

          int numGTOs = Core::lexicalCast<int>(list[1]).value_or(0);
          m_shellNums.push_back(numGTOs);

          // Now read all the exponents and contraction coefficients.
          for (int gto = 0; gto < numGTOs; ++gto) {
            // numGTOs comes from the file and can be enormous; end at the end
            // of input rather than spinning the count out on a cleared line.
            if (!Core::getLine(in, line))
              break;
            line = Core::trimmed(line);
            Core::tokenize(line, list);
            if (list.size() > 1) {
              m_a.push_back(Core::lexicalCast<double>(list[0]).value_or(0.0));
              m_c.push_back(Core::lexicalCast<double>(list[1]).value_or(0.0));
            }
            if (shellType == GaussianSet::SP && list.size() > 2)
              m_csp.push_back(Core::lexicalCast<double>(list[2]).value_or(0.0));
          }
          // Start reading the next shell.
          Core::getLine(in, line);
          line = Core::trimmed(line);
        }
      } break;

      case MO: {
        const unsigned int numBasisFunctions = basisFunctionCount();
        // Buffer for orbital header fields - we need to wait for Spin line
        // before committing, since Ene/Sym may appear before Spin
        double pendingEnergy = 0.0;
        bool havePendingEnergy = false;
        string pendingSymmetry;
        bool havePendingSymmetry = false;
        bool pendingSpinBeta = m_currentSpinBeta; // default to current state
        int pendingOccupation = 0;
        bool havePendingOccupation = false;

        // Parse the occupation, spin, energy, etc (Occup, Spin, Ene).
        while (!line.empty() && Core::contains(line, "=")) {
          if (Core::contains(line, "Occup")) {
            // counted below, once the spin is known and (with a basis count)
            // once the orbital is known not to be all-zero padding
            pendingOccupation = orbitalElectrons(
              Core::lexicalCast<double>(list.back()).value_or(0.0));
            havePendingOccupation = true;
          } else if (Core::contains(line, "Ene")) {
            pendingEnergy =
              Core::lexicalCast<double>(list.back()).value_or(0.0) *
              HARTREE_TO_EV_D;
            havePendingEnergy = true;
          } else if (Core::contains(line, "Spin")) {
            // Check for Beta spin - handle both "Spin= Beta" and "Spin=Beta"
            if (Core::contains(line, "Beta")) {
              pendingSpinBeta = true;
              m_openShell = true;
            } else {
              pendingSpinBeta = false;
            }
          } else if (Core::contains(line, "Sym")) {
            pendingSymmetry = string(list.back());
            havePendingSymmetry = true;
          }
          Core::getLine(in, line);
          line = Core::trimmed(line);
          Core::tokenize(line, list);
        }

        // Set the correct spin before reading coefficients; the legacy
        // (no basis count) path below routes coefficients based on it.
        m_currentSpinBeta = pendingSpinBeta;

        // For the legacy path (no basis count) commit the header fields now,
        // since coefficients are streamed directly and cannot be buffered.
        // For the normal path we defer the commit until after the
        // coefficients are read, so all-zero "padding" orbitals can be
        // dropped as a unit (see below).
        if (numBasisFunctions == 0) {
          m_electrons += pendingOccupation;
          if (m_currentSpinBeta)
            m_electronsBeta += pendingOccupation;
          if (havePendingEnergy) {
            if (m_currentSpinBeta)
              m_betaOrbitalEnergy.push_back(pendingEnergy);
            else
              m_orbitalEnergy.push_back(pendingEnergy);
          }
          if (havePendingOccupation) {
            if (m_currentSpinBeta)
              m_occupationBeta.push_back(
                static_cast<double>(pendingOccupation));
            else
              m_occupationAlpha.push_back(
                static_cast<double>(pendingOccupation));
          }
          if (havePendingSymmetry) {
            if (m_currentSpinBeta)
              m_betaSymmetryLabels.push_back(pendingSymmetry);
            else
              m_symmetryLabels.push_back(pendingSymmetry);
          }
        }

        // Parse the molecular orbital coefficients.
        vector<double> orbitalCoefficients;
        if (numBasisFunctions > 0)
          orbitalCoefficients.assign(numBasisFunctions, 0.0);
        unsigned int sequentialIndex = 0;
        while (!line.empty() && !Core::contains(line, "=") &&
               !Core::contains(line, "[")) {
          Core::tokenize(line, list);
          if (list.size() < 2)
            break;

          const double coefficient =
            Core::lexicalCast<double>(list[1]).value_or(0.0);
          if (numBasisFunctions > 0) {
            const int basisIndex = Core::lexicalCast<int>(list[0]).value_or(0);
            if (basisIndex > 0 &&
                static_cast<unsigned int>(basisIndex) <= numBasisFunctions) {
              orbitalCoefficients[static_cast<size_t>(basisIndex - 1)] =
                coefficient;
            } else if (sequentialIndex < numBasisFunctions) {
              orbitalCoefficients[sequentialIndex++] = coefficient;
            }
          } else if (m_currentSpinBeta) {
            m_betaMOcoeffs.push_back(coefficient);
          } else {
            m_MOcoeffs.push_back(coefficient);
          }

          // we might go too far ahead
          currentPos = in.tellg();
          Core::getLine(in, line);
          line = Core::trimmed(line);
          Core::tokenize(line, list);
        }
        if (numBasisFunctions > 0) {
          // Some codes pad the [MO] section out to the full basis dimension
          // with all-zero, zero-energy "orbitals" (common for localized
          // orbital sets such as IAO/IBO, NBO, Pipek-Mezey, which represent
          // a reduced subspace). A normalized MO can never have all-zero
          // coefficients, so drop such padding entries entirely - together
          // with their buffered energy and symmetry - to keep the orbital
          // list limited to the meaningful orbitals.
          bool allZero = true;
          for (double c : orbitalCoefficients) {
            if (c != 0.0) {
              allZero = false;
              break;
            }
          }

          if (!allZero) {
            m_electrons += pendingOccupation;
            if (m_currentSpinBeta)
              m_electronsBeta += pendingOccupation;
            if (havePendingEnergy) {
              if (m_currentSpinBeta)
                m_betaOrbitalEnergy.push_back(pendingEnergy);
              else
                m_orbitalEnergy.push_back(pendingEnergy);
            }
            if (havePendingOccupation) {
              if (m_currentSpinBeta)
                m_occupationBeta.push_back(
                  static_cast<double>(pendingOccupation));
              else
                m_occupationAlpha.push_back(
                  static_cast<double>(pendingOccupation));
            }
            if (havePendingSymmetry) {
              if (m_currentSpinBeta)
                m_betaSymmetryLabels.push_back(pendingSymmetry);
              else
                m_symmetryLabels.push_back(pendingSymmetry);
            }
            if (m_currentSpinBeta)
              m_betaMOcoeffs.insert(m_betaMOcoeffs.end(),
                                    orbitalCoefficients.begin(),
                                    orbitalCoefficients.end());
            else
              m_MOcoeffs.insert(m_MOcoeffs.end(), orbitalCoefficients.begin(),
                                orbitalCoefficients.end());
          }
        }
        // go back one line
        in.seekg(currentPos);
      } break;

      case Frequencies:
        // Parse the frequencies.
        m_frequencies.clear();
        while (!line.empty() && !Core::contains(line, "[")) {
          line = Core::trimmed(line);
          m_frequencies.push_back(
            Core::lexicalCast<double>(line).value_or(0.0));
          currentPos = in.tellg();
          Core::getLine(in, line);
        }
        // go back to previous line
        in.seekg(currentPos);
        break;

      case VibrationalModes:
        // Parse the vibrational modes.
        // should be "vibration 1" etc.
        // then the normal mode displacements
        m_vibDisplacements.clear();
        // shouldn't be more than the number of frequencies
        while (!line.empty() && !Core::contains(line, "[")) {
          if (Core::contains(line, "vibration")) {
            m_vibDisplacements.push_back(Core::Array<Vector3>());
            Core::getLine(in, line);
            line = Core::trimmed(line);
            while (!line.empty() && !Core::contains(line, "[") &&
                   !Core::contains(line, "vibration")) {
              Core::tokenize(line, list);
              if (list.size() < 3)
                break;

              m_vibDisplacements.back().push_back(
                Vector3(Core::lexicalCast<double>(list[0]).value_or(0.0) *
                          BOHR_TO_ANGSTROM_D,
                        Core::lexicalCast<double>(list[1]).value_or(0.0) *
                          BOHR_TO_ANGSTROM_D,
                        Core::lexicalCast<double>(list[2]).value_or(0.0) *
                          BOHR_TO_ANGSTROM_D));

              currentPos = in.tellg();
              Core::getLine(in, line);
              line = Core::trimmed(line);
            }
          } else {
            // we shouldn't hit this, but better to be safe
            break;
          }

          // okay, we're either done reading
          // or we're at the next vibration
          if (m_vibDisplacements.size() == m_frequencies.size()) {
            // reset to make sure we don't miss any other sections
            // (e.g., intensities)
            in.seekg(currentPos);
            break;
          }
        }
        break;

      case Intensities:
        // could be just IR or two pieces including Raman
        while (!line.empty() && !Core::contains(line, "[")) {
          Core::tokenize(line, list);
          if (list.empty())
            break;
          m_IRintensities.push_back(
            Core::lexicalCast<double>(list[0]).value_or(0.0));
          if (list.size() == 2)
            m_RamanIntensities.push_back(
              Core::lexicalCast<double>(list[1]).value_or(0.0));

          if (m_IRintensities.size() == m_frequencies.size()) {
            // we're done
            break;
          }

          currentPos = in.tellg();
          Core::getLine(in, line);
          line = Core::trimmed(line);
        }
        break;
      default:
        break;
    }
  }
}

void MoldenFile::readAtom(const vector<std::string_view>& list)
{
  // element_name number atomic_number x y z
  if (list.size() < 6)
    return;
  m_aNums.push_back(Core::lexicalCast<int>(list[2]).value_or(0));
  m_aPos.push_back(Core::lexicalCast<double>(list[3]).value_or(0.0) *
                   m_coordFactor);
  m_aPos.push_back(Core::lexicalCast<double>(list[4]).value_or(0.0) *
                   m_coordFactor);
  m_aPos.push_back(Core::lexicalCast<double>(list[5]).value_or(0.0) *
                   m_coordFactor);
}

unsigned int MoldenFile::basisFunctionCount() const
{
  unsigned int count = 0;

  for (auto shellType : m_shellTypes) {
    if (!m_cartesianD && shellType == GaussianSet::D)
      shellType = GaussianSet::D5;
    else if (m_cartesianD && shellType == GaussianSet::D5)
      shellType = GaussianSet::D;

    if (!m_cartesianF && shellType == GaussianSet::F)
      shellType = GaussianSet::F7;
    else if (m_cartesianF && shellType == GaussianSet::F7)
      shellType = GaussianSet::F;

    if (!m_cartesianG && shellType == GaussianSet::G)
      shellType = GaussianSet::G9;
    else if (m_cartesianG && shellType == GaussianSet::G9)
      shellType = GaussianSet::G;

    count += GaussianSet::componentCount(shellType);
  }

  return count;
}

bool MoldenFile::coefficientsIncludeRadialNormalization() const
{
  // Only s and p shells can tell the conventions apart: xtb and ORCA agree
  // there, but not for d, f and g. A contracted shell of normalized
  // primitives has a self-overlap of 1 only under the matching convention;
  // under the other it is off by far more than the tolerance (measured
  // 0.35 to 82 for the wrong one on ORCA and xtb files). A shell for which
  // both conventions give 1 (N_axis close to 1) is ambiguous and skipped, as
  // is a shell of more than maxDetectionPrimitives primitives (the overlap
  // is O(n^2); real contractions are far smaller). Shells of one primitive
  // use the same test (the self-overlap is c^2) but only count when no
  // contracted s or p shell was tested.
  constexpr double tolerance = 1e-3;
  constexpr size_t maxDetectionPrimitives = 100;
  size_t nGTO = 0;
  size_t nSP = 0;
  size_t tested = 0;       // contracted shells that fit the radial convention
  size_t testedSingle = 0; // one-primitive shells that do
  bool singleDisagrees = false;
  for (size_t i = 0; i < m_shellTypes.size(); ++i) {
    const GaussianSet::orbital type = m_shellTypes[i];
    const int count = m_shellNums[i];
    if (count < 0 || nGTO + static_cast<size_t>(count) > m_a.size() ||
        nGTO + static_cast<size_t>(count) > m_c.size())
      return false;
    const size_t n = static_cast<size_t>(count);
    for (size_t j = nGTO; j < nGTO + n; ++j)
      if (!(m_a[j] > 0.0) || !std::isfinite(m_c[j]))
        return false;

    // An SP shell is an s and a p shell sharing the exponents
    for (int pass = 0; pass < 2; ++pass) {
      const bool isS =
        type == GaussianSet::S || (type == GaussianSet::SP && pass == 0);
      const bool isP =
        type == GaussianSet::P || (type == GaussianSet::SP && pass == 1);
      if ((!isS && !isP) || n == 0 || n > maxDetectionPrimitives)
        continue;
      const vector<double>* coefficients = &m_c;
      size_t first = nGTO;
      if (type == GaussianSet::SP && pass == 1) {
        if (nSP + n > m_csp.size())
          return false;
        coefficients = &m_csp;
        first = nSP;
      }
      const int l = isP ? 1 : 0;
      const double* a = m_a.data() + nGTO;
      const double* c = coefficients->data() + first;
      // The coefficients of normalized primitives, if they include N_axis
      vector<double> divided(n);
      for (size_t k = 0; k < n; ++k)
        divided[k] = c[k] / GaussianSet::axisNormalization(a[k], l);
      const double radial = shellSelfOverlap(a, divided.data(), n, l);
      const double standard = shellSelfOverlap(a, c, n, l);
      const bool radialFits = std::abs(radial - 1.0) < tolerance;
      const bool standardFits = std::abs(standard - 1.0) < tolerance;
      if (radialFits && standardFits)
        continue; // ambiguous
      if (n >= 2) {
        if (!radialFits)
          return false;
        ++tested;
      } else if (radialFits) {
        ++testedSingle;
      } else {
        singleDisagrees = true;
      }
    }
    if (type == GaussianSet::SP)
      nSP += n;
    nGTO += n;
  }
  if (tested > 0)
    return true;
  return testedSingle > 0 && !singleDisagrees;
}

bool MoldenFile::load(GaussianSet* basis, size_t atomCount)
{
  // Now load up our basis set. An open-shell file has separate alpha and beta
  // orbitals, with different numbers of electrons.
  if (m_openShell) {
    basis->setElectronCount(
      static_cast<unsigned int>(std::max(m_electrons - m_electronsBeta, 0)),
      BasisSet::Alpha);
    basis->setElectronCount(
      static_cast<unsigned int>(std::max(m_electronsBeta, 0)), BasisSet::Beta);
  } else {
    basis->setElectronCount(m_electrons);
  }

  if (m_shellTypes.size() != m_shellNums.size() ||
      m_shellTypes.size() != m_shelltoAtom.size()) {
    appendError("Invalid basis set data in Molden file.");
    return false;
  }

  // xtb and ORCA put the radial normalization into the coefficients.
  const bool radialIncluded = coefficientsIncludeRadialNormalization();
  const bool orca = radialIncluded && m_orcaTitle;
  if (radialIncluded) {
    // (always accepted: unlike AsIs it works for spherical shells too)
    basis->setPrimitiveNormalization(
      GaussianSet::PrimitiveNormalization::RadialIncluded);
    // Informational only, so not an error() entry, which callers read as a
    // sign of trouble.
    cout << "Molden: the contraction coefficients include the radial "
            "normalization ("
         << (orca ? "ORCA" : "xtb") << " convention).\n";
  }
  // Position (in the list of basis functions) of the MO coefficients whose
  // sign ORCA flips, see below.
  vector<size_t> orcaSignFlips;
  size_t functionOffset = 0;
  bool orcaCartesian = false;

  // Set up the GTO primitive counter, go through the shells and add them
  int nGTO = 0;
  int nSP = 0; // number of SP shells
  for (unsigned int i = 0; i < m_shellTypes.size(); ++i) {
    if (m_shelltoAtom[i] <= 0 ||
        static_cast<size_t>(m_shelltoAtom[i]) > atomCount) {
      appendError("Invalid basis set atom index in Molden file.");
      return false;
    }

    // Handle the SP case separately - this should possibly be a distinct type
    if (m_shellTypes.at(i) == GaussianSet::SP) {
      // SP orbital type - currently have to unroll into two shells
      int s = basis->addBasis(m_shelltoAtom[i] - 1, GaussianSet::S);
      int p = basis->addBasis(m_shelltoAtom[i] - 1, GaussianSet::P);
      for (int j = 0; j < m_shellNums[i]; ++j) {
        if (static_cast<size_t>(nGTO) >= m_c.size() ||
            static_cast<size_t>(nGTO) >= m_a.size()) {
          appendError("Invalid basis set coefficients in Molden file.");
          return false;
        }
        if (static_cast<size_t>(nSP) >= m_csp.size()) {
          appendError("Invalid SP coefficients in Molden file.");
          return false;
        }
        basis->addGto(s, m_c[nGTO], m_a[nGTO]);
        basis->addGto(p, m_csp[nSP], m_a[nGTO]);
        ++nSP;
        ++nGTO;
      }
      functionOffset += GaussianSet::componentCount(GaussianSet::SP);
    } else {
      // adjust the shell types if needed
      if (!m_cartesianD && m_shellTypes[i] == GaussianSet::D)
        m_shellTypes[i] = GaussianSet::D5;
      else if (m_cartesianD && m_shellTypes[i] == GaussianSet::D5)
        m_shellTypes[i] = GaussianSet::D;

      if (!m_cartesianF && m_shellTypes[i] == GaussianSet::F)
        m_shellTypes[i] = GaussianSet::F7;
      else if (m_cartesianF && m_shellTypes[i] == GaussianSet::F7)
        m_shellTypes[i] = GaussianSet::F;

      if (!m_cartesianG && m_shellTypes[i] == GaussianSet::G)
        m_shellTypes[i] = GaussianSet::G9;
      else if (m_cartesianG && m_shellTypes[i] == GaussianSet::G9)
        m_shellTypes[i] = GaussianSet::G;

      // ORCA writes the d, f and g coefficients for a different angular
      // normalization than xtb: it divides by sqrt(D_l) with D_l = 1 for d
      // and f, 3 for g, where RadialIncluded expects sqrt((2l-1)!!) = sqrt(3),
      // sqrt(15), sqrt(35). Rescale by sqrt(D_l / (2l-1)!!). It also negates
      // the m = +3 and -3 functions of f and the m = +-3 and +-4 functions of
      // g. Only the spherical shells were checked against reference data.
      double scale = 1.0;
      if (orca) {
        vector<size_t> flips;
        scale = orcaShellAdjustment(m_shellTypes[i], flips, orcaCartesian);
        for (size_t flip : flips)
          orcaSignFlips.push_back(functionOffset + flip);
      }
      functionOffset += GaussianSet::componentCount(m_shellTypes[i]);

      int b = basis->addBasis(m_shelltoAtom[i] - 1, m_shellTypes[i]);
      for (int j = 0; j < m_shellNums[i]; ++j) {
        if (static_cast<size_t>(nGTO) >= m_c.size() ||
            static_cast<size_t>(nGTO) >= m_a.size()) {
          appendError("Invalid basis set coefficients in Molden file.");
          return false;
        }
        basis->addGto(b, m_c[nGTO] * scale, m_a[nGTO]);
        ++nGTO;
      }
    }
  }
  if (orcaCartesian)
    appendError("Warning: Cartesian d, f or g shells in an ORCA Molden file "
                "have not been checked; the orbitals may be wrong.");

  // The ORCA sign flips act on whole basis functions, in every orbital.
  if (!orcaSignFlips.empty() && functionOffset > 0) {
    for (vector<double>* mos : { &m_MOcoeffs, &m_betaMOcoeffs }) {
      for (size_t start = 0; start + functionOffset <= mos->size();
           start += functionOffset)
        for (size_t flip : orcaSignFlips)
          (*mos)[start + flip] = -(*mos)[start + flip];
    }
  }

  // Now to load in the MO coefficients
  if (m_openShell) {
    // Set SCF type to UHF for open-shell calculations
    basis->setScfType(Core::Uhf);
    // Occupancies let BasisSet::homo() and lumo() find the frontier orbitals
    // of each spin. Only set when they line up with that spin's orbitals.
    for (auto spin : { BasisSet::Alpha, BasisSet::Beta }) {
      const bool beta = spin == BasisSet::Beta;
      const vector<double>& occupations =
        beta ? m_occupationBeta : m_occupationAlpha;
      const vector<double>& energies =
        beta ? m_betaOrbitalEnergy : m_orbitalEnergy;
      if (occupations.empty() || occupations.size() != energies.size())
        continue;
      vector<unsigned char> occupancy;
      occupancy.reserve(occupations.size());
      for (double occupation : occupations)
        occupancy.push_back(
          static_cast<unsigned char>(orbitalElectrons(occupation)));
      basis->setMolecularOrbitalOccupancy(occupancy, spin);
    }

    // Alpha orbitals (stored in m_MOcoeffs)
    if (!m_MOcoeffs.empty())
      basis->setMolecularOrbitals(m_MOcoeffs, BasisSet::Alpha);
    if (!m_orbitalEnergy.empty())
      basis->setMolecularOrbitalEnergy(m_orbitalEnergy, BasisSet::Alpha);
    if (!m_symmetryLabels.empty())
      basis->setSymmetryLabels(m_symmetryLabels, BasisSet::Alpha);

    // Beta orbitals
    if (!m_betaMOcoeffs.empty())
      basis->setMolecularOrbitals(m_betaMOcoeffs, BasisSet::Beta);
    if (!m_betaOrbitalEnergy.empty())
      basis->setMolecularOrbitalEnergy(m_betaOrbitalEnergy, BasisSet::Beta);
    if (!m_betaSymmetryLabels.empty())
      basis->setSymmetryLabels(m_betaSymmetryLabels, BasisSet::Beta);
  } else {
    // Closed-shell (RHF) - use Paired type
    basis->setScfType(Core::Rhf);
    if (!m_MOcoeffs.empty())
      basis->setMolecularOrbitals(m_MOcoeffs);
    if (!m_orbitalEnergy.empty())
      basis->setMolecularOrbitalEnergy(m_orbitalEnergy);
    if (!m_symmetryLabels.empty())
      basis->setSymmetryLabels(m_symmetryLabels);
  }

  return true;
}

void MoldenFile::outputAll()
{
  cout << "Shell mappings:\n";
  for (unsigned int i = 0; i < m_shellTypes.size(); ++i)
    cout << i << ": type = " << m_shellTypes.at(i)
         << ", number = " << m_shellNums.at(i)
         << ", atom = " << m_shelltoAtom.at(i) << '\n';
  cout << "MO coefficients:\n";
  for (double m_MOcoeff : m_MOcoeffs)
    cout << m_MOcoeff << "\t";
  cout << '\n';
}

bool MoldenFile::write(std::ostream& out, const Core::Molecule& molecule)
{
  // Set output precision for floating point numbers
  out << std::setprecision(10) << std::scientific;

  // Write the Molden format header
  out << "[Molden Format]\n";

  // Get the basis set if available
  const auto* basis = dynamic_cast<const GaussianSet*>(molecule.basisSet());

  // Check for spherical basis functions and write appropriate flags
  if (basis != nullptr) {
    // We need to check what types of shells are present
    std::vector<int> symmetry = basis->symmetry();
    bool hasD5 = false, hasF7 = false, hasG9 = false;

    for (int sym : symmetry) {
      if (sym == GaussianSet::D5)
        hasD5 = true;
      else if (sym == GaussianSet::F7)
        hasF7 = true;
      else if (sym == GaussianSet::G9)
        hasG9 = true;
    }

    if (hasD5)
      out << "[5D]\n";
    if (hasF7)
      out << "[7F]\n";
    if (hasG9)
      out << "[9G]\n";
  }

  // Write atoms section
  writeAtoms(out, molecule);

  // Write GTO basis set if available
  if (basis != nullptr) {
    writeGTO(out, basis);
    writeMO(out, basis);
  }

  // Write multiple coordinate sets if available
  if (molecule.coordinate3dCount() > 1) {
    writeGeometries(out, molecule);
  }

  // Write vibrational data if available
  if (!molecule.vibrationFrequencies().empty()) {
    writeFrequencies(out, molecule);
  }

  return out.good();
}

void MoldenFile::writeAtoms(std::ostream& out, const Core::Molecule& molecule)
{
  out << "[Atoms] Angs\n";

  for (Index i = 0; i < molecule.atomCount(); ++i) {
    unsigned char atomicNum = molecule.atomicNumber(i);
    Vector3 pos = molecule.atomPosition3d(i);

    // Format: element_name number atomic_number x y z
    out << std::left << std::setw(4) << Core::Elements::symbol(atomicNum)
        << std::right << std::setw(6) << (i + 1) << std::setw(6)
        << static_cast<int>(atomicNum) << "  " << std::setw(18) << pos.x()
        << std::setw(18) << pos.y() << std::setw(18) << pos.z() << "\n";
  }
}

void MoldenFile::writeGTO(std::ostream& out, const Core::GaussianSet* basis)
{
  out << "[GTO]\n";

  std::vector<int> symmetry = basis->symmetry();
  std::vector<unsigned int> atomIndices = basis->atomIndices();
  std::vector<unsigned int> gtoIndices = basis->gtoIndices();
  std::vector<double> gtoA = basis->gtoA();
  std::vector<double> gtoC = basis->gtoC();

  // Group shells by atom
  unsigned int currentAtom = UINT_MAX;
  for (unsigned int i = 0; i < symmetry.size(); ++i) {
    unsigned int atomIdx = atomIndices[i];

    // Start a new atom block if needed
    if (atomIdx != currentAtom) {
      if (currentAtom != UINT_MAX) {
        out << "\n"; // Blank line between atoms
      }
      currentAtom = atomIdx;
      out << (atomIdx + 1)
          << " 0\n"; // atom number (1-indexed) and unused field
    }

    // Get shell type string
    string shellType;
    int shellSym = symmetry[i];
    switch (shellSym) {
      case GaussianSet::S:
        shellType = "s";
        break;
      case GaussianSet::P:
        shellType = "p";
        break;
      case GaussianSet::D:
      case GaussianSet::D5:
        shellType = "d";
        break;
      case GaussianSet::F:
      case GaussianSet::F7:
        shellType = "f";
        break;
      case GaussianSet::G:
      case GaussianSet::G9:
        shellType = "g";
        break;
      case GaussianSet::H:
      case GaussianSet::H11:
        shellType = "h";
        break;
      case GaussianSet::I:
      case GaussianSet::I13:
        shellType = "i";
        break;
      default:
        shellType = "s"; // fallback
        break;
    }

    // Get the number of primitives in this shell
    unsigned int startGTO = gtoIndices[i];
    unsigned int endGTO =
      (i + 1 < gtoIndices.size()) ? gtoIndices[i + 1] : gtoA.size();
    unsigned int numPrimitives = endGTO - startGTO;

    out << shellType << " " << numPrimitives << " 1.00\n";

    // Write exponents and contraction coefficients
    for (unsigned int j = startGTO; j < endGTO; ++j) {
      out << "  " << std::setw(18) << gtoA[j] << std::setw(18) << gtoC[j]
          << "\n";
    }
  }
  out << "\n"; // Final blank line to end GTO section
}

void MoldenFile::writeMO(std::ostream& out, const Core::GaussianSet* basis)
{
  out << "[MO]\n";

  Core::ScfType scfType = basis->scfType();
  bool isOpenShell = (scfType == Core::Uhf || scfType == Core::Rohf);

  // Helper lambda to write orbitals for a given electron type
  auto writeOrbitals = [&](BasisSet::ElectronType type,
                           const string& spinLabel) {
    MatrixX moMatrix = basis->moMatrix(type);
    std::vector<double> energies = basis->moEnergy(type);
    std::vector<std::string> symLabels = basis->symmetryLabels(type);
    std::vector<unsigned char> occupancies = basis->moOccupancy(type);

    if (moMatrix.cols() == 0)
      return;

    unsigned int numMOs = moMatrix.cols();
    unsigned int numBasis = moMatrix.rows();

    for (unsigned int mo = 0; mo < numMOs; ++mo) {
      // Write symmetry label
      string symLabel = (mo < symLabels.size() && !symLabels[mo].empty())
                          ? symLabels[mo]
                          : "a1";
      out << " Sym= " << symLabel << "\n";

      // Write energy (convert from eV back to Hartree for Molden format)
      double energy =
        (mo < energies.size()) ? energies[mo] / HARTREE_TO_EV_D : 0.0;
      out << " Ene= " << std::setw(18) << energy << "\n";

      // Write spin
      out << " Spin= " << spinLabel << "\n";

      // Write occupation
      int occup = 0;
      if (mo < occupancies.size()) {
        occup = occupancies[mo];
      } else if (!isOpenShell) {
        // For closed shell, assume doubly occupied up to HOMO
        occup = (mo < basis->homo(type)) ? 2 : 0;
      } else {
        // For open shell, assume singly occupied up to HOMO
        occup = (mo < basis->homo(type)) ? 1 : 0;
      }
      out << " Occup= " << occup << "\n";

      // Write MO coefficients
      for (unsigned int bf = 0; bf < numBasis; ++bf) {
        out << std::setw(6) << (bf + 1) << std::setw(18) << moMatrix(bf, mo)
            << "\n";
      }
    }
  };

  if (isOpenShell) {
    // Write alpha and beta orbitals separately
    writeOrbitals(BasisSet::Alpha, "Alpha");
    writeOrbitals(BasisSet::Beta, "Beta");
  } else {
    // Write paired orbitals as Alpha (standard convention)
    writeOrbitals(BasisSet::Paired, "Alpha");
  }
}

void MoldenFile::writeFrequencies(std::ostream& out,
                                  const Core::Molecule& molecule)
{
  Core::Array<double> frequencies = molecule.vibrationFrequencies();
  Core::Array<double> irIntensities = molecule.vibrationIRIntensities();
  Core::Array<double> ramanIntensities = molecule.vibrationRamanIntensities();

  if (frequencies.empty())
    return;

  // Write frequencies
  out << "[FREQ]\n";
  for (size_t i = 0; i < frequencies.size(); ++i) {
    out << std::setw(18) << frequencies[i] << "\n";
  }

  // Write coordinates for vibrations (in Bohr)
  out << "[FR-COORD]\n";
  for (Index i = 0; i < molecule.atomCount(); ++i) {
    unsigned char atomicNum = molecule.atomicNumber(i);
    Vector3 pos = molecule.atomPosition3d(i) * ANGSTROM_TO_BOHR_D;

    out << std::left << std::setw(4) << Core::Elements::symbol(atomicNum)
        << std::right << std::setw(18) << pos.x() << std::setw(18) << pos.y()
        << std::setw(18) << pos.z() << "\n";
  }

  // Write normal mode displacements (in Bohr)
  out << "[FR-NORM-COORD]\n";
  for (size_t mode = 0; mode < frequencies.size(); ++mode) {
    out << "vibration " << (mode + 1) << "\n";
    Core::Array<Vector3> lx = molecule.vibrationLx(static_cast<int>(mode));
    for (size_t atom = 0; atom < lx.size(); ++atom) {
      // Convert from Angstrom to Bohr for Molden format
      Vector3 disp = lx[atom] * ANGSTROM_TO_BOHR_D;
      out << std::setw(18) << disp.x() << std::setw(18) << disp.y()
          << std::setw(18) << disp.z() << "\n";
    }
  }

  // Write intensities if available
  if (!irIntensities.empty()) {
    out << "[INT]\n";
    for (size_t i = 0; i < irIntensities.size(); ++i) {
      out << std::setw(18) << irIntensities[i];
      if (i < ramanIntensities.size()) {
        out << std::setw(18) << ramanIntensities[i];
      }
      out << "\n";
    }
  }
}

void MoldenFile::writeGeometries(std::ostream& out,
                                 const Core::Molecule& molecule)
{
  size_t numCoordSets = molecule.coordinate3dCount();
  if (numCoordSets <= 1)
    return;

  out << "[GEOMETRIES] XYZ\n";

  for (size_t coordIdx = 0; coordIdx < numCoordSets; ++coordIdx) {
    Core::Array<Vector3> coords = molecule.coordinate3d(coordIdx);

    // Write number of atoms and a comment line (required for XYZ format)
    out << molecule.atomCount() << "\n";
    out << "Frame " << (coordIdx + 1) << "\n";

    for (Index i = 0; i < molecule.atomCount(); ++i) {
      unsigned char atomicNum = molecule.atomicNumber(i);
      Vector3 pos = (i < coords.size()) ? coords[i] : Vector3::Zero();

      out << std::left << std::setw(4) << Core::Elements::symbol(atomicNum)
          << std::right << std::setw(18) << pos.x() << std::setw(18) << pos.y()
          << std::setw(18) << pos.z() << "\n";
    }
  }
}

} // namespace Avogadro::QuantumIO
