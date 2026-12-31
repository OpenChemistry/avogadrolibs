/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "fluctuationseries.h"

#include <avogadro/core/molecule.h>
#include <avogadro/core/residue.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>

namespace Avogadro::QtPlugins {

std::vector<FluctuationSeries> fluctuationSeries(
  const Core::Molecule& molecule, const std::vector<double>& fluctuations,
  FluctuationMode mode)
{
  std::vector<FluctuationSeries> result;
  const Index atoms =
    std::min<Index>(molecule.atomCount(), fluctuations.size());

  const auto append = [](FluctuationSeries& series, float x, double y,
                         Index item) {
    series.x.push_back(x);
    series.y.push_back(static_cast<float>(y));
    series.items.push_back(item);
  };

  if (mode == FluctuationMode::Atom) {
    FluctuationSeries series;
    for (Index i = 0; i < atoms; ++i) {
      if (std::isfinite(fluctuations[i]))
        append(series, static_cast<float>(i + 1), fluctuations[i], i);
    }
    if (!series.items.empty())
      result.push_back(std::move(series));
    return result;
  }

  for (Index i = 0; i < molecule.residueCount(); ++i) {
    const Core::Residue& residue = molecule.residue(i);
    if (residue.residueId() == std::numeric_limits<Index>::max())
      continue;

    // A calcium ion is also named CA in PDB files, so ask for a carbon.
    const Index alpha = residue.atomIndexByName("CA");
    if (alpha >= atoms || molecule.atomicNumber(alpha) != 6 ||
        !std::isfinite(fluctuations[alpha]))
      continue;

    auto series = std::find_if(result.begin(), result.end(),
                               [&residue](const FluctuationSeries& other) {
                                 return other.chain == residue.chainId();
                               });
    if (series == result.end()) {
      result.emplace_back();
      series = result.end() - 1;
      series->chain = residue.chainId();
    }
    // Signed, since a negative residue number is stored wrapped around.
    append(*series,
           static_cast<float>(static_cast<std::int64_t>(residue.residueId())),
           fluctuations[alpha], i);
  }
  return result;
}

FluctuationRanges fluctuationRanges(
  const std::vector<FluctuationSeries>& series)
{
  float low = std::numeric_limits<float>::max();
  float high = std::numeric_limits<float>::lowest();
  float top = 0.0f;
  for (const FluctuationSeries& line : series) {
    for (size_t i = 0; i < line.x.size(); ++i) {
      low = std::min(low, line.x[i]);
      high = std::max(high, line.x[i]);
      top = std::max(top, line.y[i]);
    }
  }

  FluctuationRanges ranges;
  if (low > high)
    return ranges;

  const float pad = high > low ? 0.02f * (high - low) : 1.0f;
  ranges.xMin = low - pad;
  ranges.xMax = high + pad;
  if (top > 0.0f)
    ranges.yMax = 1.05f * top;
  return ranges;
}

std::optional<FluctuationPoint> nearestFluctuationPoint(
  const std::vector<FluctuationSeries>& series, const FluctuationRanges& ranges,
  float x, float y)
{
  const float width = ranges.xMax - ranges.xMin;
  const float height = ranges.yMax;
  if (!(width > 0.0f) || !(height > 0.0f))
    return std::nullopt;

  std::optional<FluctuationPoint> nearest;
  float best = std::numeric_limits<float>::max();
  for (size_t s = 0; s < series.size(); ++s) {
    for (size_t i = 0; i < series[s].x.size(); ++i) {
      const float dx = (series[s].x[i] - x) / width;
      const float dy = (series[s].y[i] - y) / height;
      const float distance = dx * dx + dy * dy;
      if (distance < best) {
        best = distance;
        nearest = FluctuationPoint{ s, i };
      }
    }
  }
  return nearest;
}

} // namespace Avogadro::QtPlugins
