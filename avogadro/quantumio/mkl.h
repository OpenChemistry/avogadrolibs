/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QUANTUMIO_MKL_H
#define AVOGADRO_QUANTUMIO_MKL_H

#include "avogadroquantumioexport.h"
#include "molden.h"

#include <iosfwd>
#include <string>
#include <vector>

namespace Avogadro::QuantumIO {

/**
 * @class MklFile mkl.h <avogadro/quantumio/mkl.h>
 * @brief Reader for Molekel MKL files, as written by ORCA's orca_2mkl.
 *
 * The file holds the same wave function as the ORCA Molden file (shells,
 * contraction coefficients, orbital coefficients and energies, occupations),
 * so it is read into the data of MoldenFile and loaded the same way, as a file
 * written by ORCA.
 */
class AVOGADROQUANTUMIO_EXPORT MklFile : public MoldenFile
{
public:
  MklFile();
  ~MklFile() override;

  Operations supportedOperations() const override
  {
    return Read | File | Stream | String;
  }

  FileFormat* newInstance() const override { return new MklFile; }
  std::string identifier() const override { return "Avogadro: MKL"; }
  std::string name() const override { return "MKL"; }
  std::string description() const override
  {
    return "Molekel MKL format (e.g., from ORCA orca_2mkl).";
  }

  std::string specificationUrl() const override { return std::string(); }

  std::vector<std::string> fileExtensions() const override;
  std::vector<std::string> mimeTypes() const override;

  [[nodiscard]] bool read(std::istream& in, Core::Molecule& molecule) override;
  [[nodiscard]] bool write(std::ostream&, const Core::Molecule&) override
  {
    // Empty, as we do not write out MKL files.
    return false;
  }

private:
  bool readCoordinates(std::istream& in);
  bool readBasis(std::istream& in, size_t& blockCount);
  bool readCoefficients(std::istream& in, bool beta);
  bool readNumbers(std::istream& in, std::vector<double>& values);
};

} // namespace Avogadro::QuantumIO

#endif
