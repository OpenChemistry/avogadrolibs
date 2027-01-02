/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_CORE_CRYSTALTOOLS_H
#define AVOGADRO_CORE_CRYSTALTOOLS_H

#include "avogadrocoreexport.h"

#include "array.h"
#include "avogadrocore.h"
#include "matrix.h"
#include "vector.h"

#include <tuple>

namespace Avogadro::Core {
class Molecule;
class UnitCell;

/**
 * @class CrystalTools crystaltools.h <avogadro/core/crystaltools.h>
 * @brief The CrystalTools class contains a collection of static functions
 * that perform common crystallographic operations on a Core::Molecule.
 */
class AVOGADROCORE_EXPORT CrystalTools
{
public:
  /**
   * @brief The Option enum provides bitwise option flags for the various
   * algorithms.
   */
  enum Option
  {
    /** No options specified. */
    None = 0x0,
    /** Transform atoms along with the unit cell. */
    TransformAtoms = 0x1,
    /** Enforce right-handed system */
    RightHanded = 0x2,
    /** Bond the replicated cells to each other across periodic boundaries. */
    PerceivePeriodicBonds = 0x4
  };
  using Options = int;

  /** The most atoms packCrystal() will build. */
  static constexpr Index maxPackedAtoms = 2000000;

  /** Which atoms packCrystal() places in the requested range. */
  enum class PackingMode
  {
    /** Every atom in the range, as buildSupercell() does. */
    Atoms,
    /** Whole molecules whose centroid is in the range. */
    MoleculesCentroid,
    /** Whole molecules with at least one atom in the range. */
    MoleculesAnyAtom,
    /** Whole molecules with every atom in the range. */
    MoleculesAllAtoms
  };

  /**
   * @brief A set of connected atoms of a periodic structure, with one atom for
   * each translationally unique site.
   *
   * Atom k of the component lies at the fractional position of atoms[k] in
   * the molecule plus shifts[k].
   */
  struct PeriodicComponent
  {
    /** Indices of the atoms in the molecule, ascending. */
    Array<Index> atoms;
    /** Whole cells to move each atom by. For a finite component this makes it
     * contiguous, with its centroid in [0, 1); for a periodic one each atom is
     * in [0, 1). A value within 1e-5 below 1 counts as 0. */
    Array<Vector3i> shifts;
    /** Bonds as (first, second, order), indices into atoms. */
    Array<std::tuple<Index, Index, unsigned char>> bonds;
    /** Parallel to bonds: the lattice offset of the second atom of the bond
     * from its shifted position. Always zero for a finite component. */
    Array<Vector3i> bondOffsets;
    /** True if the component is infinite: a chain, sheet or framework. */
    bool isPeriodic = false;
    /** Plain mean of the shifted positions of the visible atoms, or of all
     * atoms if none is visible. */
    Vector3 fractionalCentroid = Vector3::Zero();
    /** Lower corner of the box around the shifted positions of the visible
     * atoms, or of all atoms if none is visible. */
    Vector3 fractionalMin = Vector3::Zero();
    /** Upper corner of that box. */
    Vector3 fractionalMax = Vector3::Zero();
  };

  /** The outcome of packCrystal(). */
  struct PackingResult
  {
    /** True if the molecule was rebuilt. */
    bool success = false;
    /** True if an infinite component was packed atom by atom. */
    bool hadPeriodicComponent = false;
    /** True if no atom would be placed. The molecule is unchanged. */
    bool nothingFits = false;
    /** True if the result was refused as larger than maxPackedAtoms. The
     * molecule is unchanged. */
    bool tooManyAtoms = false;
    /** True if RWMolecule::packCrystal() filled the cell from its symmetry
     * before packing it. packCrystal() and fillFromSymmetry() leave it
     * false. */
    bool filled = false;
  };

  /** Whether fillFromSymmetry() can be used on a molecule. */
  enum class FillStatus
  {
    /** The space group is P1, so the atoms present already fill the cell. */
    NothingToFill,
    /** The cell can be filled. */
    Available,
    /** The space group is not known, or there is no unit cell. */
    UnknownSpaceGroup,
    /** The space group has a centered lattice but the cell looks primitive, so
     * its symmetry operations would put atoms in the wrong places. */
    PrimitiveCell
  };

  CrystalTools() = delete;  // not implemented
  ~CrystalTools() = delete; // not implemented

  /**
   * Adjust the atomic positions in @a molecule so that the fractional (lattice)
   * coordinates of all atoms are in the range [0, 1].
   * @return True on success, false otherwise.
   */
  static bool wrapAtomsToUnitCell(Molecule& molecule);

  /**
   * This function will rotate the input molecule so that the unit cell's 'a'
   * vector is aligned to the x-axis, and the 'b' axis is in the xy-plane. It
   * does not use trig functions or the cell parameters, since such
   * implementations are fragile and cannot handle negative cell angles. The
   * derivation of this algorithm can be found at
   * http://xtalopt.openmolecules.net/misc/rotateToStdOrientation.pdf.
   *
   * @param opts If TransformAtoms is specified, the atoms in @a molecule are
   * rotated along with the unit cell.
   * @return True on success, false otherwise.
   */
  static bool rotateToStandardOrientation(Molecule& molecule,
                                          Options opts = None);

  /**
   * Isotropically scale the volume of the unit cell in @a molecule to @a
   * newVolume (in cubic angstrom).
   * @param opts If TransformAtoms is specified, the atoms in @a molecule are
   * adjusted so that their fractional (lattice) coordinates are preserved.
   * @return True on success, false on failure.
   */
  static bool setVolume(Molecule& molecule, Real newVolume,
                        Options opts = None);

  /**
   * Perform a Niggli reduction on @a molecule's unit cell. This produces a
   * canonical unit cell representation that strives to be as cubic as possible.
   *
   * The space group of the old axes does not hold for the new ones. If the axes
   * change, the cell is first filled with the atoms that the Hall number or the
   * stored operations generate, and the space group becomes P1.
   * @note Implements the niggli reduction algorithm detailed in:
   * Grosse-Kunstleve RW, Sauter NK, Adams PD. Numerically stable
   * algorithms for the computation of reduced unit cells. Acta
   * Crystallographica Section A Foundations of
   * Crystallography. 2003;60(1):1-6.
   * @param opts If TransformAtoms is specified, the atom positions are modified
   * to ensure that the same extended atomic structure from the input is
   * represented by the output.
   * @return True on success, false on failure.
   */
  static bool niggliReduce(Molecule& molecule, Options opts = None);

  /**
   * Return true if the unit cell in @a molecule is already Niggli-reduced. This
   * method checks the conditions listed in the paper Gruber B.. Acta Cryst. A.
   * 1973;29(4):433-440.
   */
  static bool isNiggliReduced(const Molecule& mol);

  /**
   * @brief A single bond of a periodic structure.
   *
   * The bond joins @a atom1 to the image of @a atom2 displaced by @a offset
   * lattice vectors, so a zero @a offset is an ordinary bond lying wholly
   * inside the cell and anything else crosses a cell boundary.
   */
  struct PeriodicBond
  {
    /** Index of the first atom. */
    Index atom1;
    /** Index of the second atom. */
    Index atom2;
    /** Lattice translation applied to @a atom2, in whole cell units. */
    Vector3i offset;
    /** Bond order. Newly perceived bonds are always single. */
    unsigned char order;
    /** True if this pass found the bond, false if @a molecule already had it.
     */
    bool perceived;
  };

  /**
   * Work out the full bond topology of a periodic structure, including the
   * bonds that cross a cell boundary and are therefore missing from the
   * molecule itself: once the atoms have been wrapped into the cell their
   * periodic neighbors sit a whole cell away in Cartesian space, so ordinary
   * distance-based perception never sees them.
   *
   * The molecule's own bonds come first in the returned list, in molecule bond
   * order, followed by any that this pass perceived.
   *
   * Every bond already in @a molecule comes back with its order intact and with
   * the lattice offset of whichever image of the second atom lies nearest the
   * first, so a bond stored stretched across the cell is reported as the short
   * bond it really is. Further bonds are perceived only where they cross a cell
   * boundary, using covalent radii plus @a tolerance. Pairs lying wholly inside
   * the cell are left to the molecule's own connectivity, so this never
   * second-guesses the bonding that a file specified.
   *
   * In a small cell an atom can be bonded to its own images, so @a atom1 and
   * @a atom2 are then equal and @a offset is not zero.
   *
   * If @a molecule has no unit cell, or has no coordinates, its bonds are
   * returned unchanged with zero offsets.
   *
   * @param tolerance Added to the sum of the two covalent radii.
   * @param insideCell If true, also perceive bonds between atoms inside the
   * cell. Filling a unit cell adds atoms without bonds, so the molecule's own
   * bonds are not enough to find every neighbor.
   */
  static Array<PeriodicBond> perceivePeriodicBonds(const Molecule& molecule,
                                                   double tolerance = 0.45,
                                                   bool insideCell = false);

  /**
   * Build a supercell by expanding upon the unit cell of @a molecule. It will
   * only return false if the molecule does not have a unit cell or if a, b, or
   * c is set to zero.
   * @param a The number of units along lattice vector a for the supercell
   * @param b The number of units along lattice vector b for the supercell
   * @param c The number of units along lattice vector c for the supercell
   * @param opts If PerceivePeriodicBonds is specified, the copies are bonded to
   * each other across the cell boundaries they share.
   * @return True on success, false on failure.
   * @note As with the range form below, a supercell of more than one cell has
   * no space group but P1.
   */
  static bool buildSupercell(Molecule& molecule, unsigned int a, unsigned int b,
                             unsigned int c, Options opts = None);

  /**
   * Build a supercell by replicating the unit cell of @a molecule over a
   * fractional range along each lattice vector, e.g. -0.5 to 0.5, or 0.0 to
   * 1.5.
   *
   * If every limit is an integer the result is a true supercell: the range is
   * treated as half-open, the cell vectors are scaled by (max - min), and the
   * atoms are shifted so that @a rangeMin lands on the new origin. Passing
   * (0, 0, 0) and (a, b, c) is therefore identical to the integer form above.
   * If the range spans more than one cell along any axis, the symmetry of the
   * original cell need not hold for the new one, so any space group (Hall
   * number, stored operations or international number) is replaced with P1.
   *
   * A non-integer limit cannot describe a lattice, so in that case the unit
   * cell is left untouched and the replicated atoms simply extend beyond it -
   * the usual crystal packing view. The range is then treated as closed, so
   * atoms lying on either bounding face are included.
   *
   * The original atoms come first, in their order, followed by the copies. A
   * packing view removes the original atoms that are outside the range.
   *
   * @param rangeMin The lower fractional limit along a, b and c.
   * @param rangeMax The upper fractional limit along a, b and c.
   * @param opts If PerceivePeriodicBonds is specified, the copies are bonded to
   * each other across the cell boundaries they share, so that a molecule split
   * by a boundary is drawn whole wherever both of its halves are present.
   * @return True on success. False, leaving @a molecule unchanged, if it has
   * no unit cell, if any axis has an empty range (max <= min), if a value is
   * not finite, if an atom has no position, or if no atom falls inside the
   * range.
   */
  static bool buildSupercell(Molecule& molecule, const Vector3& rangeMin,
                             const Vector3& rangeMax, Options opts = None);

  /**
   * Split a periodic structure into its connected components.
   *
   * Atoms that are lattice translations of one another, within 0.01 Angstrom
   * and with the same element and disorder labels, are one site: only the
   * first is listed. Bonds are the molecule's own together with those of
   * perceivePeriodicBonds() inside the cell and across its faces.
   *
   * @param tolerance Added to the sum of the two covalent radii.
   * @return The components, ordered by their first atom. Empty if the
   * molecule has no atoms or no usable unit cell, if an atom has no position,
   * or if a position is not finite or over a million cells away.
   */
  static Array<PeriodicComponent> periodicComponents(const Molecule& molecule,
                                                     double tolerance = 0.45);

  /**
   * Replace the atoms of @a molecule with the copies of its molecules that
   * fall in a fractional range. Only the atoms present are packed; fill the
   * cell first to pack from symmetry.
   *
   * PackingMode::Atoms is buildSupercell(). The other modes keep the
   * components of periodicComponents() whole. Infinite components are packed
   * atom by atom instead.
   *
   * If @a molecule holds more than one atom of a site, such as an earlier
   * packing view or a cell with boundary copies, Atoms mode also starts from
   * one atom per site, so that no atoms are stacked. It then keeps and drops
   * the same data as the other modes.
   *
   * A molecule is judged by its visible atoms: its centroid, whether any atom
   * and whether every atom is in the range ignore hidden ones, unless all of
   * them are hidden. The copies placed include the hidden atoms.
   *
   * MoleculesCentroid with integer limits gives a true supercell, as
   * buildSupercell() does: the range is half-open, only its size matters, the
   * cell is scaled and an enlarged cell is set to P1. Otherwise the range is
   * closed and the cell and space group are unchanged.
   *
   * Copies keep the element, isotope, formal charge, occupancy, disorder
   * labels, layer and bonds. Except in Atoms mode, other per-atom data,
   * constraints, coordinate sets, calculated results and the basis set are
   * dropped. Cubes and meshes are kept. A residue goes to the first copy of
   * its atoms, and is dropped if any of them is not placed.
   *
   * @param rangeMin The lower fractional limit along a, b and c.
   * @param rangeMax The upper fractional limit along a, b and c.
   * @param mode What has to be inside the range.
   * @param opts Passed to buildSupercell() in Atoms mode. The other modes
   * always bond the atoms they place.
   * @return success is false, and @a molecule unchanged, if nothing fits, the
   * result would be too large, or the input is unusable: no unit cell, an
   * empty range, a limit that is not finite or beyond a million cells, or a
   * missing or non-finite atom position.
   */
  static PackingResult packCrystal(Molecule& molecule, const Vector3& rangeMin,
                                   const Vector3& rangeMax, PackingMode mode,
                                   Options opts = None);

  /**
   * @return Whether packCrystal() turns this range into a true supercell: every
   * limit is an integer and @a mode is Atoms or MoleculesCentroid.
   */
  static bool makesSupercell(const Vector3& rangeMin, const Vector3& rangeMax,
                             PackingMode mode);

  /**
   * @return The number of atoms of @a molecule that are not lattice
   * translations of an earlier one, or 0 if it cannot be packed.
   */
  static Index uniqueSiteCount(const Molecule& molecule);

  /**
   * @return Whether the unit cell of @a molecule can be filled from its space
   * group (the Hall number, or else the stored symmetry operations).
   */
  static FillStatus symmetryFillStatus(const Molecule& molecule);

  /**
   * Add the atoms that the space group implies and @a molecule lacks, with a
   * tolerance of 0.25 Angstrom and no copies on the cell boundaries. The atoms
   * and bonds present are kept as they are. Lattice translations of one site
   * count as one, so a packed view is not filled copy by copy. New atoms are
   * wrapped into the cell and bonded, with single bonds, to their neighbors.
   *
   * @return success is true if the cell was filled, which may add nothing.
   * Otherwise @a molecule is unchanged: symmetryFillStatus() is not Available,
   * an atom position is unusable, or (tooManyAtoms) the filled cell would hold
   * more than maxPackedAtoms.
   */
  static PackingResult fillFromSymmetry(Molecule& molecule);

  /**
   * @return MoleculesCentroid if every component of the cell is a finite
   * molecule and at least one has more than one atom, otherwise Atoms.
   *
   * @param fill Judge the cell as fillFromSymmetry() would leave it.
   * @param maxAtoms Larger cells are not examined, and give Atoms.
   */
  static PackingMode suggestedPackingMode(const Molecule& molecule, bool fill,
                                          Index maxAtoms = 2000);

  /**
   * Set the unit cell in @a molecule to represent the real-space column-vector
   * unit cell description in @a newCellColMatrix. A unit cell is created if
   * needed.
   * @param opt If TransformAtoms is specified, the atoms in @a molecule are
   * adjusted so that their fractional (lattice) coordinates are preserved. This
   * option is ignored if the input molecule has no unit cell.
   * @return True on success, false otherwise.
   */
  static bool setCellMatrix(Molecule& molecule, const Matrix3& newCellColMatrix,
                            Options opt = None);

  /**
   * Populate the @a frac vector with the fractional representation of the
   * cartesian coordinates in @a cart, using @a unitCell to perform the
   * coordinate transformation.
   * @return True on success, false otherwise.
   */
  static bool fractionalCoordinates(const UnitCell& unitCell,
                                    const Array<Vector3>& cart,
                                    Array<Vector3>& frac);

  /**
   * Populate the @a coords vector with the fractional coordinates of the atoms
   * in @a molecule, using the unit cell of @a molecule to perform the
   * coordinate transformation. Coordinates are ordered the same as the
   * Molecule::atomPositions3d() result.
   * @return True on success, false otherwise.
   */
  static bool fractionalCoordinates(const Molecule& molecule,
                                    Array<Vector3>& coords);

  /**
   * Set the atomic positions of @a molecule to the fractional coordinates in
   * @a coords, using the unit cell of @a molecule to perform the coordinate
   * transformation.
   */
  static bool setFractionalCoordinates(Molecule& molecule,
                                       const Array<Vector3>& coords);
};

} // namespace Avogadro::Core

#endif // AVOGADRO_CORE_CRYSTALTOOLS_H
