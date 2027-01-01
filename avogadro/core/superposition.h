/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_CORE_SUPERPOSITION_H
#define AVOGADRO_CORE_SUPERPOSITION_H

#include "avogadrocoreexport.h"

#include <avogadro/core/matrix.h>
#include <avogadro/core/vector.h>

#include <vector>

namespace Avogadro::Core {

/** A rigid-body motion: a proper rotation followed by a translation. */
struct Superposition
{
  Matrix3 rotation = Matrix3::Identity();
  Vector3 translation = Vector3::Zero();

  Vector3 apply(const Vector3& position) const
  {
    return rotation * position + translation;
  }
};

/**
 * @return the motion that best places @p mobile on @p target in the unweighted
 * least squares sense (the Kabsch algorithm), pairing the points by position
 * in the two lists. Reflections are never used.
 *
 * Where the best rotation is not unique (one point, or collinear points) one of
 * the equally good ones is returned. The identity is returned when the lists
 * are empty or differ in length, or when the result would not be finite.
 */
AVOGADROCORE_EXPORT Superposition superpose(const std::vector<Vector3>& mobile,
                                            const std::vector<Vector3>& target);

} // namespace Avogadro::Core

#endif // AVOGADRO_CORE_SUPERPOSITION_H
