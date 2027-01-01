/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_CORE_HIDDENATOMS_H
#define AVOGADRO_CORE_HIDDENATOMS_H

#include "avogadrocoreexport.h"

#include "array.h"
#include "avogadrocore.h"
#include "vector.h"

#include <vector>

namespace Avogadro::Core {

class Molecule;

/**
 * @file hiddenatoms.h
 * @brief Helpers for atoms that sit on a hidden layer.
 *
 * An atom is hidden if and only if its layer id @c l satisfies
 * <tt>l &lt; info.visible.size() &amp;&amp; !info.visible[l]</tt>. An atom that
 * is in no layer, or on a layer past the end of the visibility list, is not
 * hidden. (The renderer, PluginLayerManager::enabledAndVisible(), treats a
 * layer past the end of the list as not visible. Calculations, selection and
 * export are deliberately more conservative: they only skip atoms the user
 * explicitly hid.)
 *
 * Calculations, selection, non-native file export, and Python command and
 * input generator scripts skip hidden atoms. A script can opt in to receiving
 * them with <tt>"hiddenAtoms": "include"</tt>. Python charge models
 * deliberately do not skip them: they always receive every atom. The native
 * format (CJSON) keeps hidden atoms, since it stores the layers.
 */

/** @return true if @p atom is on a hidden layer of @p molecule. */
AVOGADROCORE_EXPORT bool isAtomHidden(const Molecule& molecule, Index atom);

/**
 * @return true if @p atom is on a locked layer of @p molecule. An atom in no
 * layer, or on a layer past the end of the lock list, is not locked.
 */
AVOGADROCORE_EXPORT bool isAtomLocked(const Molecule& molecule, Index atom);

/**
 * @return one flag per atom of @p molecule, true where the atom is on a locked
 * layer. All false (and no layer lookups) when no layer is locked.
 */
AVOGADROCORE_EXPORT std::vector<bool> lockedAtomMask(const Molecule& molecule);

/**
 * @return The 3N coordinate mask optimizers multiply gradients with: the
 * molecule's frozen-atom mask (all ones if it is not set up for every atom)
 * with the coordinates of every locked atom zeroed. Locked atoms never move.
 * Unlike activeCoordinateMask(), this leaves hidden atoms alone.
 */
AVOGADROCORE_EXPORT Eigen::VectorXd frozenCoordinateMask(
  const Molecule& molecule);

/** @return true if any atom of @p molecule is hidden. */
AVOGADROCORE_EXPORT bool hasHiddenAtoms(const Molecule& molecule);

/**
 * @return one flag per atom of @p molecule, true where the atom is hidden. All
 * false (and no layer lookups) when no layer is hidden.
 */
AVOGADROCORE_EXPORT std::vector<bool> hiddenAtomMask(const Molecule& molecule);

/**
 * @return The 3N coordinate mask to multiply gradients and velocities with:
 * frozenCoordinateMask() with the coordinates of hidden atoms zeroed too.
 */
AVOGADROCORE_EXPORT Eigen::VectorXd activeCoordinateMask(
  const Molecule& molecule);

/**
 * @brief Remove from @p molecule every atom whose flag in @p remove is set,
 * along with its bonds, keeping the order and the layers of the rest. Atoms
 * past the end of @p remove are kept. This edits the molecule in place with
 * removeAtom(), so the same data is discarded as by that function.
 */
AVOGADROCORE_EXPORT void removeAtomsKeepingOrder(
  Molecule& molecule, const std::vector<bool>& remove);

/**
 * @brief Copy @p molecule without the atoms flagged in @p remove.
 *
 * This is the structural part of moleculeWithoutHiddenAtoms(): the copy keeps
 * everything Molecule::removeAtom() keeps (the bonds among the remaining
 * atoms, the unit cell, the per-atom data), drops results calculated for the
 * full molecule and any residue or constraint that named a removed atom, and
 * keeps the remaining atoms in their relative order and on their layers.
 *
 * It does not touch the stored total charge or spin multiplicity: the copy
 * carries the molecule's values as they were. Callers decide what they mean
 * for the atoms that are left.
 *
 * @param remove One flag per atom, true for the atoms to leave out. Atoms
 * past the end of the list are kept.
 * @param indexMap Optional. Receives, for every atom of the returned molecule,
 * the index of the atom it came from in @p molecule (new -> old).
 */
AVOGADROCORE_EXPORT Molecule
moleculeWithoutAtoms(const Molecule& molecule, const std::vector<bool>& remove,
                     std::vector<Index>* indexMap = nullptr);

/**
 * Remove the stored spin multiplicity of @p molecule if its parity does not
 * fit the electron count (the atomic numbers minus the total charge), so the
 * default applies. A molecule without a stored multiplicity is left alone.
 */
AVOGADROCORE_EXPORT void dropMisfitSpin(Molecule& molecule);

/**
 * @brief Copy @p molecule without its translational duplicates.
 *
 * A periodic structure can show the same atom more than once, such as an atom
 * at fractional coordinate 0.0 and its image at 1.0. This leaves out every
 * atom that sits within 0.01 Angstrom of a lattice translation of an earlier
 * atom of the same element, keeping the first of each. The tolerance is a
 * distance, so it does not grow with the cell. The positions of the kept atoms
 * are not changed or wrapped into the cell. A molecule without a unit cell, or
 * with any atom lacking a 3D position, is copied as it is.
 *
 * The images are not extra atoms, so a stored total charge describes the
 * unique cell and is carried over unchanged. A stored spin multiplicity is
 * carried over too, unless its parity does not fit the electron count of the
 * copy (atoms minus that charge), in which case it is dropped and the default
 * applies.
 *
 * @param indexMap Optional. Receives the index in @p molecule of each atom of
 * the returned molecule (new -> old).
 */
AVOGADROCORE_EXPORT Molecule moleculeWithoutPeriodicImages(
  const Molecule& molecule, std::vector<Index>* indexMap = nullptr);

/**
 * @brief Copy @p molecule without its hidden atoms.
 *
 * The copy keeps everything Molecule::removeAtom() keeps: the bonds among the
 * remaining atoms, the unit cell, and the per-atom data. As removeAtom() does,
 * it drops results calculated for the full molecule and any residue or
 * constraint that named a removed atom. The remaining atoms keep their
 * relative order.
 *
 * An atom that is in no layer stays in no layer. If the molecule stores a
 * total charge, the copy stores that charge minus the formal charges of the
 * hidden atoms: hidden atoms are assumed to carry their formal charges (so
 * they are neutral if none are set), and the user's total charge applies to
 * the visible part. With no stored total charge the copy has none either, and
 * sums its own formal charges as usual. A stored spin multiplicity whose parity
 * does not fit the copy's electron count is dropped, so the default applies.
 *
 * With no hidden atoms the result is a plain copy and the map is the identity,
 * so callers that want to avoid the copy should test hasHiddenAtoms() first.
 *
 * @param indexMap Optional. Receives, for every atom of the returned molecule,
 * the index of the atom it came from in @p molecule (new -> old).
 */
AVOGADROCORE_EXPORT Molecule moleculeWithoutHiddenAtoms(
  const Molecule& molecule, std::vector<Index>* indexMap = nullptr);

/**
 * @brief Write the positions of a molecule without its hidden atoms back into
 * the full molecule's positions.
 *
 * @param visible Positions of the visible atoms.
 * @param full Positions of every atom; hidden atoms keep theirs.
 * @param indexMap For each visible atom, its index in the full molecule (the
 * map moleculeWithoutHiddenAtoms() returns).
 * @return @p full with <tt>full[indexMap[i]] = visible[i]</tt>. Entries where
 * @p i is past @p visible, or @c indexMap[i] is past @p full, are skipped.
 */
AVOGADROCORE_EXPORT Array<Vector3> scatterPositions(
  const Array<Vector3>& visible, Array<Vector3> full,
  const std::vector<Index>& indexMap);

/**
 * @brief As scatterPositions(), for flat coordinate vectors with three doubles
 * per atom (x, y, z, x, y, z, ...), such as gradients.
 *
 * @param reduced Three doubles for each visible atom.
 * @param full Three doubles for every atom; it is the result's starting
 * point, so pass zeros for a gradient.
 * @param indexMap Visible atom to full atom, as for scatterPositions().
 * Entries that do not fit in @p reduced or @p full are skipped.
 */
AVOGADROCORE_EXPORT Eigen::VectorXd scatterCoordinates(
  const Eigen::VectorXd& reduced, Eigen::VectorXd full,
  const std::vector<Index>& indexMap);

/**
 * @brief The inverse of scatterCoordinates(): pick the visible atoms out of a
 * full coordinate vector.
 *
 * @return Three doubles for each entry of @p indexMap, in map order. An atom
 * that lies outside @p full gets zeros.
 */
AVOGADROCORE_EXPORT Eigen::VectorXd gatherCoordinates(
  const Eigen::VectorXd& full, const std::vector<Index>& indexMap);

} // namespace Avogadro::Core

#endif
