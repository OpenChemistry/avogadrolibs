/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_CORE_SPACE_GROUPS_H
#define AVOGADRO_CORE_SPACE_GROUPS_H

#include "avogadrocoreexport.h"

#include "array.h"
#include "vector.h"

#include <string>
#include <vector>

namespace Avogadro::Core {

class Molecule;
class UnitCell;

/**
 * Enumeration of the crystal system.
 */
enum CrystalSystem
{
  None,
  Triclinic,
  Monoclinic,
  Orthorhombic,
  Tetragonal,
  Trigonal,
  Rhombohedral,
  Hexagonal,
  Cubic
};

/**
 * @class SpaceGroups spacegroups.h <avogadro/core/spacegroups.h>
 * @brief The Spacegroups class stores basic data about crystal spacegroups.
 *
 * The spacegroups class gives a simple interface to basic data about crystal
 * spacegroups. The data is generated from information in spglib.
 */

class AVOGADROCORE_EXPORT SpaceGroups
{
public:
  SpaceGroups() = default;
  ~SpaceGroups() = default;

  /**
   * The highest Hall number. The Hall numbers run from 1 to this value; 0 means
   * "no space group" throughout this class.
   */
  static constexpr unsigned short lastHallNumber = 530;

  /**
   * @return The hall number of the matching space group string or 0 if not
   * found
   *
   * Besides the strings in the table (Hall symbol, international symbols),
   * this accepts the spellings other programs write: screw axes without the
   * underscore ("P 63 m c", "P 1 21/c 1"), a trailing setting that selects an
   * origin choice or the hexagonal / rhombohedral axes ("F d -3 m :2",
   * "R -3 m :H"), the pre-1983 cubic notation ("I m 3 m") and a bare
   * international table number ("229").
   *
   * A symbol or number that fits several settings (origin choice, axes) is
   * not guessed: 0 is returned. See internationalNumberFromString().
   */
  static unsigned short hallNumber(const std::string& spaceGroup);

  /**
   * @return the hall number whose Hall symbol is exactly @p hallSymbol, or 0
   * if there is none.
   *
   * Unlike hallNumber(), the international symbols and numbers are not
   * accepted: a string that is not a Hall symbol of the table gives 0. Runs of
   * white space are collapsed and a double quote is read as '=', as in the
   * table, so "-P  2yn" and "P 3 2\"" (the table's "P 3 2=") match.
   */
  static unsigned short hallNumberFromHallSymbol(const std::string& hallSymbol);

  /**
   * @return @p hallSymbol in the spelling of the table: runs of white space
   * (spaces, tabs and line endings) collapsed to one space, the ends trimmed,
   * and '=' where a file has a double quote. The result is not checked against
   * the table.
   */
  static std::string normalizeHallSymbol(const std::string& hallSymbol);

  /**
   * @return the hall number of the space group whose symmetry operations are
   * exactly @p operations, or 0 if no entry of the table has this set.
   *
   * This is how most crystallography programs resolve a setting: the symmetry
   * operations a CIF file lists identify the origin choice and axes (which an
   * H-M symbol often leaves out), and cannot disagree with the coordinates.
   *
   * Each operation is written like "x,y,z", "-x+1/2,y,-z", "1/2+x,y,z" or
   * "x-y,x,z+1/6". Letters may be upper case, spaces and quotes are ignored,
   * and constants may be decimals (0.5, 0.3333, 0.6667) if they are close to a
   * multiple of 1/12. Translations are taken modulo one. The order of the
   * operations and repeats do not matter. All operations must be present and
   * none may be extra. Text that is not an operation, or an empty list,
   * gives 0.
   *
   * Three pairs of entries in the table (hall numbers 322 and 324, 326 and 328,
   * 330 and 332, all group 68) have the same operations and the same Hall
   * symbol, and differ only in a setting label. The lower number is returned.
   */
  static unsigned short hallNumberFromTransforms(
    const std::vector<std::string>& operations);

  /**
   * @return the international table number (1-230) that the string refers to,
   * even if hallNumber() cannot pick one setting for it (e.g. "74"), or 0 if
   * the string is not recognized.
   */
  static unsigned short internationalNumberFromString(
    const std::string& spaceGroup);

  /**
   * Record the space group that a file gives as a string (a symbol, with or
   * without a setting, or a bare international table number) in @p molecule.
   *
   * If the string identifies one setting, the Hall number of the molecule is
   * set (see hallNumber()). If it only identifies the group, because several
   * settings fit (origin choice, axes), the international table number is
   * kept in the data map under internationalNumberKey(), so that the user can
   * be asked for just those settings. A Hall number set later removes it.
   *
   * The string is resolved once. A space group that is not recognized leaves
   * the molecule unchanged.
   *
   * @return true if the Hall number or the international number was set.
   */
  static bool setSpaceGroup(Molecule& molecule, const std::string& spaceGroup);

  /**
   * @return the key of the Molecule data map entry (an int) in which file
   * readers keep the international table number of a space group whose Hall
   * number is ambiguous. Molecule::setHallNumber() removes it once a Hall
   * number is known. It is never written to files: the file writers and the
   * molecular properties table skip it.
   */
  static const char* internationalNumberKey();

  /**
   * @return the key of the Molecule data map entry (a string) in which file
   * readers keep the symmetry operations of a file whose operations match no
   * entry of the space group table (a non-standard setting or an origin
   * shift). The operations are joined with newlines. They go with a Hall
   * number of 0; Molecule::setHallNumber() removes them once a real Hall
   * number is set. See setStoredOperations().
   */
  static const char* operationsKey();

  /**
   * @return the key of the Molecule data map entry (a string) that holds the
   * name of the space group as the file gave it, for display, next to
   * operationsKey(). Removed together with it.
   */
  static const char* fileNameKey();

  /**
   * @return true if @p key is one of the keys SpaceGroups keeps in a
   * molecule's data map (internationalNumberKey(), operationsKey() and
   * fileNameKey()), which generic property writers should skip.
   */
  static bool isSpaceGroupDataKey(const std::string& key);

  /**
   * @return true if every operation can be parsed (the grammar of
   * hallNumberFromTransforms()) and the list is not empty.
   */
  static bool operationsAreValid(const std::vector<std::string>& operations);

  /**
   * @return the symmetry operations stored in @p molecule under
   * operationsKey(), or an empty list if there are none.
   */
  static std::vector<std::string> storedOperations(const Molecule& molecule);

  /**
   * Store the symmetry operations of a file in @p molecule (under
   * operationsKey()) and the name of its space group (under fileNameKey()).
   * Nothing is stored unless every operation can be parsed. On success the
   * Hall number of the molecule is set to 0 and internationalNumberKey() is
   * removed, since no table entry describes the structure.
   *
   * @return true if the operations were stored.
   */
  static bool setStoredOperations(Molecule& molecule,
                                  const std::vector<std::string>& operations,
                                  const std::string& name);

  /**
   * @return an enum representing the crystal system for a given hall number.
   * If an invalid hall number is given, None will be returned.
   */
  static CrystalSystem crystalSystem(unsigned short hallNumber);

  /**
   * @return true if @p cell looks like a primitive cell although the space
   * group (@p hallNumber) has a centered lattice (F, I, A, B or C), i.e. the
   * cell is probably not the conventional cell the group's operations expect.
   *
   * The test is on the cell angles, with a tolerance of 5 degrees from 90.
   * It depends on the crystal system, because conventional cells of some
   * systems legitimately have angles other than 90:
   *  - monoclinic: suspicious only if more than one angle deviates (one
   *    non-90 angle is the normal conventional setting, e.g. C2/c);
   *  - orthorhombic, tetragonal, cubic: suspicious if any angle deviates;
   *  - all other systems (and primitive lattices, R lattices, or an invalid
   *    hall number) are never judged: false is returned.
   */
  static bool cellLooksPrimitive(unsigned short hallNumber,
                                 const UnitCell& cell);

  /**
   * @return the international number for a given hall number.
   * If an invalid hall number is given, 0 will be returned.
   */
  static unsigned short internationalNumber(unsigned short hallNumber);

  /**
   * @return the Schoenflies symbol for a given hall number.
   * If an invalid hall number is given, an empty string will be returned.
   */
  static const char* schoenflies(unsigned short hallNumber);

  /**
   * @return the Hall symbol for a given hall number. '=' is used instead of
   * '"'. If an invalid hall number is given, an empty string will be returned.
   */
  static const char* hallSymbol(unsigned short hallNumber);

  /**
   * @return the international symbol for a given hall number.
   * If an invalid hall number is given, an empty string will be returned.
   */
  static const char* international(unsigned short hallNumber);

  /**
   * @return the full international symbol for a given hall number.
   * If an invalid hall number is given, an empty string will be returned.
   */
  static const char* internationalFull(unsigned short hallNumber);

  /**
   * @return the short international symbol for a given hall number.
   * If an invalid hall number is given, an empty string will be returned.
   */
  static const char* internationalShort(unsigned short hallNumber);

  /**
   * @return the setting for a given hall number.
   * If an invalid hall number is given, an empty string will be returned.
   * An empty string may also be returned if there are no settings for this
   * space group.
   */
  static const char* setting(unsigned short hallNumber);

  /**
   * @return the number of transforms for a given hall number.
   * If an invalid hall number is given, 0 will be returned.
   */
  static unsigned short transformsCount(unsigned short hallNumber);

  /**
   * @return an array of transforms for a given hall number and a vector v.
   * The vector should be in fractional coordinates.
   * If an invalid hall number is given, an empty array will be returned.
   */
  static Array<Vector3> getTransforms(unsigned short hallNumber,
                                      const Vector3& v);

  /**
   * Fill a crystal with atoms by using transforms from a hall number.
   * Nothing will be done if the molecule does not have a unit cell.
   * The cartesian tolerance is used to check if an atom is already
   * present at that location. If there is another atom within that
   * distance, the new atom will not be placed there.
   */
  static void fillUnitCell(Molecule& mol, unsigned short hallNumber,
                           double cartTol = 1e-5, bool wrapToCell = true,
                           bool allCopies = false);

  /**
   * Fill a crystal with atoms by applying a list of symmetry operations
   * written like "x,y,z" or "-x+1/2,y+1/2,-z" (the grammar of
   * hallNumberFromTransforms()), as given by a file, instead of the ones of a
   * table entry. The operations are applied as listed; the set is not closed
   * to a group, and need not be one. Identity operations and any atom that
   * would land within @p cartTol of an existing atom are skipped, so applying
   * the operations to a structure that is already expanded adds nothing.
   *
   * @return false, and leave @p mol unchanged, if the molecule has no unit
   * cell or any operation cannot be parsed. An empty list is accepted and
   * adds nothing.
   */
  static bool fillUnitCellFromOperations(
    Molecule& mol, const std::vector<std::string>& operations,
    double cartTol = 1e-5, bool wrapToCell = true, bool allCopies = false);

  /**
   * Reduce a cell to its asymmetric unit with a list of symmetry operations
   * (the grammar of hallNumberFromTransforms()), as given by a file, instead
   * of the ones of a table entry; the counterpart of
   * fillUnitCellFromOperations(). Identity operations are ignored.
   *
   * @return false, and leave @p mol unchanged, if the molecule has no unit
   * cell or any operation cannot be parsed.
   */
  static bool reduceToAsymmetricUnitFromOperations(
    Molecule& mol, const std::vector<std::string>& operations,
    double cartTol = 1e-5);

  /**
   * Add translational copies of atoms on the unit cell boundary.
   * For atoms at fractional coordinate ~0, a copy is placed at ~1 and
   * vice versa, plus edge and corner combinations.
   * No symmetry operations are applied.
   */
  static void fillTranslationalCopies(Molecule& mol, double cartTol = 1e-5);

  /**
   * Reduce a cell to its asymmetric unit.
   * Nothing will be done if the molecule does not have a unit cell.
   * The cartesian tolerance is used to check if an atom is present
   * at a location within the tolerance distance.
   * If an atom is present, the atom gets removed.
   */
  static void reduceToAsymmetricUnit(Molecule& mol, unsigned short hallNumber,
                                     double cartTol = 1e-5);

  /**
   * Get indices of translationally unique atoms, filtering out duplicates.
   * Atoms with fractional coordinates near 1.0 that duplicate atoms near 0.0
   * (due to periodic boundary conditions) are excluded.
   * @param mol The molecule with a unit cell
   * @param tolerance Fractional coordinate tolerance for duplicate detection
   * @return Array of atom indices to include (empty if no unit cell)
   */
  static Array<Index> translationalUniqueAtoms(const Molecule& mol,
                                               double tolerance = 0.001);

private:
  /**
   * Get the transforms string stored in the database.
   */
  static const char* transformsString(unsigned short hallNumber);
};

} // namespace Avogadro::Core

#endif // AVOGADRO_CORE_SPACE_GROUPS_H
