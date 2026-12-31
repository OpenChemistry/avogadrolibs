/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTPLUGINS_FLUCTUATIONSERIES_H
#define AVOGADRO_QTPLUGINS_FLUCTUATIONSERIES_H

#include <avogadro/core/avogadrocore.h>

#include <optional>
#include <vector>

namespace Avogadro {
namespace Core {
class Molecule;
}

namespace QtPlugins {

/** What one point of the fluctuation plot stands for. */
enum class FluctuationMode
{
  /** A residue, shown by the fluctuation of its alpha carbon. */
  Residue,
  Atom
};

/** One line of the fluctuation plot. */
struct FluctuationSeries
{
  /** The chain, in residue mode. */
  char chain = 0;
  /** Residue number, or atom number counting from one. */
  std::vector<float> x;
  /** RMSF in Angstrom, always finite. */
  std::vector<float> y;
  /** The residue or atom index behind each point. */
  std::vector<Index> items;
};

/** The axis limits of the plot. y starts at zero. */
struct FluctuationRanges
{
  float xMin = 0.0f;
  float xMax = 1.0f;
  float yMax = 1.0f;
};

/** A point of the plot: series[series].x[point]. */
struct FluctuationPoint
{
  size_t series = 0;
  size_t point = 0;
};

/**
 * @return the lines to plot for @p molecule, given one RMSF value per atom as
 * from Core::atomFluctuations(). Atoms that were not measured are left out.
 * In residue mode there is one line per chain, in order of first appearance.
 */
std::vector<FluctuationSeries> fluctuationSeries(
  const Core::Molecule& molecule, const std::vector<double>& fluctuations,
  FluctuationMode mode);

/** @return limits with a little padding, never of zero width. */
FluctuationRanges fluctuationRanges(
  const std::vector<FluctuationSeries>& series);

/**
 * @return the point nearest to (@p x, @p y), with each direction measured as a
 * fraction of the axis, or nothing when there are no points.
 */
std::optional<FluctuationPoint> nearestFluctuationPoint(
  const std::vector<FluctuationSeries>& series, const FluctuationRanges& ranges,
  float x, float y);

} // namespace QtPlugins
} // namespace Avogadro

#endif // AVOGADRO_QTPLUGINS_FLUCTUATIONSERIES_H
