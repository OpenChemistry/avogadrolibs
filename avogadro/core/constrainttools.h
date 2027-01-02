/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_CORE_CONSTRAINTTOOLS_H
#define AVOGADRO_CORE_CONSTRAINTTOOLS_H

#include "avogadrocoreexport.h"

#include "array.h"
#include "avogadrocore.h"
#include "constraint.h"
#include "vector.h"

#include <vector>

namespace Avogadro::Core {

class Molecule;

/**
 * @file constrainttools.h
 * @brief Helpers for building and managing sparse rigid-body restraint
 * networks.
 */

/**
 * @brief Build a sparse O(N) set of internal constraints that holds @p atoms
 * rigid relative to one another while allowing rigid translation and rotation
 * as a single unit.
 *
 * Instead of adding all N*(N-1)/2 pairwise distance restraints (which is
 * severely over-constrained and scales internal stiffness as O(N)), this builds
 * a locally bounded-degree rigid framework:
 * - For non-coplanar 3D selections (N >= 4): a rigid seed tetrahedron plus
 *   four non-coplanar anchors per added atom and a global bounding-tetrahedron
 *   brace (at most 4N - 4 distance constraints).
 * - For selections within 0.3 Angstrom of a plane (N >= 3): a 2D rigid
 *   triangle network (three non-collinear anchors per added atom) plus one
 *   improper dihedral per added atom to provide first-order out-of-plane
 *   stiffness (at most 4N - 6 constraints).
 * - For collinear selections (N >= 3): nearest-neighbor and next-nearest
 *   distances plus 180-degree angle restraints along the line (at most 3N - 5
 *   constraints).
 *
 * Invalid indices, duplicate indices, non-finite coordinates, and coincident
 * pairs (distance < 1e-6 Angstrom) are ignored. Distances are in Angstrom and
 * angles/dihedrals in degrees.
 *
 * @param positions Atomic 3D coordinates in Angstrom.
 * @param atoms Atom indices to fuse together.
 * @return Sparse rigid restraint list, or empty if fewer than two distinct
 * valid atoms can be constrained.
 */
AVOGADROCORE_EXPORT std::vector<Constraint> fuseConstraints(
  const Array<Vector3>& positions, const std::vector<Index>& atoms);

/**
 * @brief Add a sparse rigid restraint network (from fuseConstraints()) to
 * @p molecule for @p atoms.
 *
 * Existing internal constraints whose atoms all belong to @p atoms are
 * replaced with the new network at the current geometry (avoiding duplicates
 * and stale restraints after atom moves), while external constraints involving
 * atoms outside @p atoms are preserved.
 *
 * @param molecule Target molecule whose constraint list is updated.
 * @param atoms Atom indices to fuse together.
 * @return Number of constraints added.
 */
AVOGADROCORE_EXPORT std::size_t fuseAtoms(Molecule& molecule,
                                          const std::vector<Index>& atoms);

/**
 * @brief Remove all constraints from @p molecule whose atoms are all members
 * of @p atoms, in a single O(N + M) pass.
 *
 * Constraints that involve at least one atom outside @p atoms (for example, a
 * restraint between a fused unit and an external ligand) are preserved.
 *
 * @param molecule Target molecule whose constraint list is updated.
 * @param atoms Atom indices to unfuse.
 * @return Number of constraints removed.
 */
AVOGADROCORE_EXPORT std::size_t unfuseAtoms(Molecule& molecule,
                                            const std::vector<Index>& atoms);

} // namespace Avogadro::Core

#endif // AVOGADRO_CORE_CONSTRAINTTOOLS_H
