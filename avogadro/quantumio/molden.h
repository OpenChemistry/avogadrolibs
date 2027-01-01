/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QUANTUMIO_MOLDEN_H
#define AVOGADRO_QUANTUMIO_MOLDEN_H

#include "avogadroquantumioexport.h"
#include <avogadro/core/array.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/io/fileformat.h>

#include <string_view>
#include <vector>

namespace Avogadro::QuantumIO {

class AVOGADROQUANTUMIO_EXPORT MoldenFile : public Io::FileFormat
{
public:
  MoldenFile();
  ~MoldenFile() override;

  Operations supportedOperations() const override
  {
    return Read | Write | File | Stream | String;
  }

  FileFormat* newInstance() const override { return new MoldenFile; }
  std::string identifier() const override { return "Avogadro: Molden"; }
  std::string name() const override { return "Molden"; }
  std::string description() const override { return "Molden file format."; }

  std::string specificationUrl() const override
  {
    return "https://www.theochem.ru.nl/molden/molden_format.html";
  }

  std::vector<std::string> fileExtensions() const override;
  std::vector<std::string> mimeTypes() const override;

  [[nodiscard]] bool read(std::istream& in, Core::Molecule& molecule) override;
  [[nodiscard]] bool write(std::ostream& out,
                           const Core::Molecule& molecule) override;

protected:
  /**
   * Create the atoms, bonds and basis set of molecule from the parsed data
   * (m_aNums, m_aPos, the shells and orbitals) and set any vibrations.
   * Shared with the readers of other formats that fill in those members.
   * @param withBasis If false, only the atoms (and vibrations) are created.
   */
  bool buildMolecule(Core::Molecule& molecule, bool withBasis = true);

  unsigned int basisFunctionCount() const;

  // The parsed data
  bool m_cartesianD = true;
  bool m_cartesianF = true;
  bool m_cartesianG = true;

  int m_electrons;
  int m_electronsBeta = 0; // part of m_electrons from Spin= Beta orbitals
  std::vector<int> m_aNums;
  std::vector<double> m_aPos;
  std::vector<Core::GaussianSet::orbital> m_shellTypes;
  std::vector<int> m_shellNums;
  std::vector<int> m_shelltoAtom;
  std::vector<double> m_a;
  std::vector<double> m_c;
  std::vector<double> m_csp;
  std::vector<double> m_orbitalEnergy;
  std::vector<double> m_betaOrbitalEnergy;
  std::vector<std::string> m_symmetryLabels;
  std::vector<std::string> m_betaSymmetryLabels;
  // Occupation of each MO of a spin, index-aligned with the energies
  std::vector<double> m_occupationAlpha;
  std::vector<double> m_occupationBeta;
  std::vector<double> m_MOcoeffs;
  std::vector<double> m_betaMOcoeffs;

  // True if ORCA wrote the file (for Molden files, from the [Title] line).
  // Its d, f and g conventions then apply, if the contraction coefficients
  // include the radial normalization.
  bool m_writtenByOrca = false;

  bool m_openShell = false;

private:
  void outputAll();

  void processLine(std::istream& in);
  void readAtom(const std::vector<std::string_view>& list);
  bool load(Core::GaussianSet* basis, size_t atomCount);

  /**
   * @return True if the s and p shells read show that the contraction
   * coefficients include the normalization of x^l exp(-alpha r^2), as xtb
   * and ORCA write them (GaussianSet::PrimitiveNormalization::RadialIncluded)
   * rather than being the coefficients of normalized primitives.
   * One-primitive shells are used only if no contracted s or p shell could
   * be tested.
   */
  bool coefficientsIncludeRadialNormalization() const;

  // Write helper methods
  void writeAtoms(std::ostream& out, const Core::Molecule& molecule);
  void writeGTO(std::ostream& out, const Core::GaussianSet* basis);
  void writeMO(std::ostream& out, const Core::GaussianSet* basis);
  void writeFrequencies(std::ostream& out, const Core::Molecule& molecule);
  void writeGeometries(std::ostream& out, const Core::Molecule& molecule);

  // Reused for every line; holds views into the line being processed.
  std::vector<std::string_view> m_tokens;

  double m_coordFactor;

  Core::Array<double> m_frequencies;
  Core::Array<double> m_IRintensities;
  Core::Array<double> m_RamanIntensities;
  Core::Array<Core::Array<Vector3>> m_vibDisplacements;

  enum Mode
  {
    Atoms,
    GTO,
    MO,
    Frequencies,
    VibrationalModes,
    Intensities,
    Title,
    Unrecognized
  };
  Mode m_mode;

  bool m_currentSpinBeta = false; // Track current spin during MO parsing
};

} // namespace Avogadro::QuantumIO

#endif
