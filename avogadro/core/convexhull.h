/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_CORE_CONVEXHULL_H
#define AVOGADRO_CORE_CONVEXHULL_H

#include "avogadrocoreexport.h"

#include "array.h"
#include "avogadrocore.h"
#include "vector.h"

#include <array>
#include <vector>

namespace Avogadro::Core {

/**
 * The triangulated convex hull of a set of points.
 */
struct ConvexHull
{
  /**
   * Indices into the input points, counter-clockwise seen from outside. For a
   * planar hull, counter-clockwise seen from the side the normal points to.
   */
  std::vector<std::array<Index, 3>> triangles;
  /** One unit outward normal per triangle. */
  std::vector<Vector3> normals;
  /**
   * All points lie in one plane. The triangles cover the polygon once and
   * share a single normal.
   */
  bool planar = false;

  /**
   * @return true if there is no polygon or solid: fewer than 3 distinct points,
   * collinear points, or non-finite input.
   */
  bool degenerate() const { return triangles.empty(); }
};

/**
 * The convex hull of @p points, e.g. the coordination polyhedron of a metal's
 * ligands. Points inside the hull, or on its faces and edges without being
 * corners, appear in no triangle, and nor do duplicates.
 *
 * The cost grows with the number of points times the number of hull faces, so
 * this is meant for small sets.
 *
 * @param points Positions in Angstrom.
 * @param planeTolerance Distance in Angstrom. It only decides whether the set
 * as a whole is planar, i.e. every point is this close to the best-fit plane.
 * It never merges or drops points of a three-dimensional hull.
 */
AVOGADROCORE_EXPORT ConvexHull convexHull(const Array<Vector3>& points,
                                          Real planeTolerance = 0.02);

} // namespace Avogadro::Core

#endif // AVOGADRO_CORE_CONVEXHULL_H
