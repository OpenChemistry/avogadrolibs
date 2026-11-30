/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTPLUGINS_PEPTIDEBUILDER_H
#define AVOGADRO_QTPLUGINS_PEPTIDEBUILDER_H

#include <QtCore/QChar>
#include <QtCore/QString>
#include <QtCore/QStringList>

namespace Avogadro::Core {
class Molecule;
}

namespace Avogadro::QtPlugins {

/** The group at the N terminus of the peptide. */
enum class NTerminus
{
  Amine,    ///< neutral NH2
  Ammonium, ///< NH3+
  Acetyl    ///< ACE cap
};

/** The group at the C terminus of the peptide. */
enum class CTerminus
{
  Acid,        ///< neutral CO2H
  Carboxylate, ///< CO2-
  Methylamide  ///< NME cap
};

/** The chirality of the amino acids. */
enum class PeptideStereo
{
  L,
  D
};

struct PeptideOptions
{
  /// backbone torsion C-N-CA-C, degrees; proline always uses -63 (+63 for D)
  double phi = 180.0;
  double psi = 180.0; ///< backbone torsion N-CA-C-N, degrees
  NTerminus nTerminus = NTerminus::Amine;
  CTerminus cTerminus = CTerminus::Acid;
  PeptideStereo stereo = PeptideStereo::L;
  QChar chain = QLatin1Char('A'); ///< chain identifier of the residues
};

/**
 * Split a sequence typed by the user into residue codes: three-letter codes
 * separated by dashes (e.g. "ALA-GLY"), or a run of one-letter codes (e.g.
 * "AGWK"), whose unknown letters are dropped.
 */
QStringList parseSequence(const QString& text);

/**
 * Build a peptide from three-letter residue codes.
 *
 * Each residue is read from "<aminoDirectory>/<CODE>.zmat". Tokens are
 * trimmed and upper-cased; empty tokens and residues that cannot be loaded
 * are dropped with a warning. The caps ACE and NME are only valid as the
 * first and last residue, and are dropped elsewhere. An ACE or NME in
 * @p options is added unless the sequence already has one. A sequence
 * without a standard residue builds nothing.
 *
 * @param sequence The residue codes, e.g. "ALA", "GLY".
 * @param options Backbone torsions, termini, stereochemistry and chain.
 * @param aminoDirectory The directory of the amino acid z-matrix files.
 * @param molecule An empty molecule to build into.
 * @return True if a peptide was built, false otherwise.
 */
bool buildPeptide(const QStringList& sequence, const PeptideOptions& options,
                  const QString& aminoDirectory, Core::Molecule& molecule);

} // namespace Avogadro::QtPlugins

#endif // AVOGADRO_QTPLUGINS_PEPTIDEBUILDER_H
