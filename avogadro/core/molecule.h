/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_CORE_MOLECULE_H
#define AVOGADRO_CORE_MOLECULE_H

#include "avogadrocoreexport.h"

#include "avogadrocore.h"

#include "array.h"
#include "atomstate.h"
#include "bond.h"
#include "bondstate.h"
#include "bondorderperception.h"
#include "constraint.h"
#include "elements.h"
#include "graph.h"
#include "layer.h"
#include "moleculeinfo.h"
#include "moleculesnapshot.h"
#include "propertymap.h"
#include "variantmap.h"
#include "vector.h"

#include <bitset>
#include <cassert>
#include <cmath>
#include <cstddef>
#include <list>
#include <map>
#include <memory>
#include <string>

namespace Avogadro::Core {
class BasisSet;
class Cube;
class Mesh;
class Residue;
class UnitCell;

/** Concrete atom/bond proxy classes for Core::Molecule. @{ */
class Atom;
class Bond;
/** @} */

/**
 * @class Molecule molecule.h <avogadro/core/molecule.h>
 * @brief The Molecule class represents a chemical molecule.
 */
class AVOGADROCORE_EXPORT Molecule
{
public:
  /** Typedef for Atom class. */
  using AtomType = Atom;

  /** Typedef for Bond class. */
  using BondType = Bond;
  /** Type for custom element map. */
  using CustomElementMap = std::map<unsigned char, std::string>;

  /** Type for element masks (e.g., does this molecule contain certain elements)
   */
  using ElementMask = std::bitset<element_count>;

  /** Creates a new, empty molecule. */
  Molecule();

  /** Copy constructor  */
  Molecule(const Molecule& other);

  /**
   * Move constructor.
   *
   * Takes every member from @p other and leaves it equivalent to a
   * default-constructed Molecule. The layer state is a shared_ptr whose handle
   * is transferred, not rebuilt. noexcept, but not allocation-free: leaving the
   * source empty allocates small empty containers, and the graph's edge list
   * may be copied. An allocation failure here terminates the program.
   */
  Molecule(Molecule&& other) noexcept;

  /** Assignment operator */
  Molecule& operator=(const Molecule& other);

  /**
   * Move assignment operator. noexcept but may allocate, as the move
   * constructor does; an allocation failure terminates the program.
   */
  Molecule& operator=(Molecule&& other) noexcept;

  /** Destroys the molecule object. */
  virtual ~Molecule();

  /**
   * Adds the properties from the supplied
   * molecule to this molecule. Does not otherwise
   * modify atoms / bonds / residues, etc.
   */
  void readProperties(const Molecule& other);

  /** Sets the data value with @p name to @p value. */
  void setData(const std::string& name, const Variant& value);

  /** @return the data value for @p name. */
  Variant data(const std::string& name) const;

  /**
   * @return true if the molecule has data with the given key, false otherwise.
   */
  bool hasData(const std::string& name) const;

  /** Set the molecule's variant data to the entries in map. */
  void setDataMap(const VariantMap& map);

  /** @return the molecule's variant data. */
  const VariantMap& dataMap() const;

  /** \overload */
  VariantMap& dataMap();

  /** @return a specific spectra entry */
  MatrixX spectra(const std::string& name) const;

  /** Sets the spectra value with @p name to @p value. */
  void setSpectra(const std::string& name, const MatrixX& value);

  /** @return the list of available spectra */
  std::set<std::string> spectraTypes() const;

  /** Sets atomic partial charges with @p type to @p value. */
  void setPartialCharges(const std::string& type, const MatrixX& value);

  /**
   * Discards the stored partial charges of type @p type, if any. Other
   * charge types are left alone.
   */
  void removePartialCharges(const std::string& type);

  /** @return the atomic partial charges of type @p type */
  MatrixX partialCharges(const std::string& type) const;

  /** @return the types of partial charges available stored with this molecule.
   */
  std::set<std::string> partialChargeTypes() const;

  /** @return the per-atom custom property map. */
  PropertyMap& atomProperties();

  /** \overload */
  const PropertyMap& atomProperties() const;

  /** @return the per-bond custom property map. */
  PropertyMap& bondProperties();

  /** \overload */
  const PropertyMap& bondProperties() const;

  /** @return the per-residue custom property map. */
  PropertyMap& residueProperties();

  /** \overload */
  const PropertyMap& residueProperties() const;

  /** @return the per-conformer custom property map. */
  PropertyMap& conformerProperties();

  /** \overload */
  const PropertyMap& conformerProperties() const;

  /** @return a vector of hybridizations for the atoms in the molecule. */
  Array<AtomHybridization>& hybridizations();

  /** \overload */
  const Array<AtomHybridization>& hybridizations() const;

  /**
   * Get the hybridization for the requested atom.
   * @param atomId The index of the atom.
   * @return The hybridization of the atom indexed at @a atomId, or
   * 0 if @a atomId is invalid.
   */
  AtomHybridization hybridization(Index atomId) const;

  /**
   * Replace the current array of hybridizations.
   * @param hybs The new hybridization array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setHybridizations(const Core::Array<AtomHybridization>& hybs);

  /**
   * Set the hybridization of a single atom.
   * @param atomId The index of the atom to modify.
   * @param hybridization The new hybridization.
   * @return True on success, false otherwise.
   */
  bool setHybridization(Index atomId, AtomHybridization hybridization);

  /** @return a vector of formal charges for the atoms in the molecule. */
  Array<signed char>& formalCharges();

  /** \overload */
  const Array<signed char>& formalCharges() const;

  /**
   * Get the formal charge for the requested atom.
   * @param atomId The index of the atom.
   * @return The formal charge of the atom indexed at @a atomId, or
   * 0 if @a atomId is invalid.
   */
  signed char formalCharge(Index atomId) const;

  /**
   * Replace the current array of formal charges.
   * @param charges The new formal charge array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setFormalCharges(const Core::Array<signed char>& charges);

  /**
   * Set the formal charge of a single atom.
   * @param atomId The index of the atom to modify.
   * @param charge The new formal charge.
   * @return True on success, false otherwise.
   */
  bool setFormalCharge(Index atomId, signed char charge);

  /**
   * Get the total charge on the molecule.
   * The method will first check to see if a total charge has been set. If not,
   * it will calculate the total charge from the formal charges (if set).
   * If neither has been set, it will assume the total charge is zero.
   * @return The total charge of the molecule.
   */
  signed char totalCharge() const;

  /**
   * Get the total spin multiplicity of the molecule.
   * The method will first check to see if a total spin has been set. If not,
   * it will either suggest a singlet if an even number of electrons are
   * present, or a doublet if an odd number of electrons are present.
   * @return The total spin multiplicity of the molecule.
   */
  char totalSpinMultiplicity() const;

  /** @return an array of the isotopes for the atoms in the molecule. */
  Array<unsigned short>& isotopes();

  /** \overload */
  const Array<unsigned short>& isotopes() const;

  /**
   * Get the isotope for the requested atom.
   * @param atomId The index of the atom.
   * @return The isotope of the atom indexed at @a atomId, or
   * 0 if @a atomId is invalid.
   */
  unsigned short isotope(Index atomId) const;

  /**
   * Replace the current array of isotopes.
   * @param charges The new isotope array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setIsotopes(const Core::Array<unsigned short>& isotopes);

  /**
   * Set the isotope of a single atom.
   * @param atomId The index of the atom to modify.
   * @param isotope The new isotope (or zero for most common)
   * @return True on success, false otherwise.
   */
  bool setIsotope(Index atomId, unsigned short isotope);

  /**
   * @return an array of the crystallographic site occupancies of the atoms in
   * the molecule. This is the fraction of the site the atom occupies (0 to 1,
   * default 1), as in the CIF @c _atom_site_occupancy and the PDB occupancy
   * field. It is not the molecular orbital occupation (see
   * BasisSet::moOccupancy()). The array is empty unless some occupancy has
   * been set.
   */
  Array<double>& occupancies();

  /** \overload */
  const Array<double>& occupancies() const;

  /**
   * Get the crystallographic site occupancy for the requested atom.
   * @param atomId The index of the atom.
   * @return The occupancy of the atom indexed at @a atomId, or 1.0 if none has
   * been set or @a atomId is invalid.
   */
  double occupancy(Index atomId) const;

  /**
   * Replace the current array of site occupancies. Values above 1 are kept as
   * given (files round, e.g. 1.0001).
   * @param occupancies The new array. Must be of length atomCount(), with
   * every value finite and not negative.
   * @return True on success, false (changing nothing) otherwise.
   */
  bool setOccupancies(const Core::Array<double>& occupancies);

  /**
   * Set the crystallographic site occupancy of a single atom.
   * @param atomId The index of the atom to modify.
   * @param occupancy The new occupancy, finite and not negative.
   * @return True on success, false (changing nothing) otherwise.
   */
  bool setOccupancy(Index atomId, double occupancy);

  /**
   * @return an array of the crystallographic disorder assembly labels of the
   * atoms in the molecule, as in the CIF @c _atom_site_disorder_assembly. The
   * array is empty unless some disorder has been set; an entry may be empty
   * too (see disorderAssembly()). Use setDisorders() or setDisorder() to
   * change it.
   */
  Array<std::string>& disorderAssemblies();

  /** \overload */
  const Array<std::string>& disorderAssemblies() const;

  /**
   * @return an array of the crystallographic disorder group labels of the
   * atoms in the molecule, as in the CIF @c _atom_site_disorder_group. An
   * empty label is an atom that is not disordered; the array is empty unless
   * some disorder has been set.
   */
  Array<std::string>& disorderGroups();

  /** \overload */
  const Array<std::string>& disorderGroups() const;

  /**
   * Get the disorder assembly label of the requested atom. The labels are
   * stored as the CIF file gives them. Atoms of one assembly that are in
   * different disorder groups are alternatives to each other (see
   * areDisorderAlternatives()); an empty assembly is the one implicit
   * assembly of the structure.
   * @param atomId The index of the atom.
   * @return The assembly label, or an empty string if none has been set or
   * @a atomId is invalid.
   */
  std::string disorderAssembly(Index atomId) const;

  /**
   * Get the disorder group label of the requested atom (for example "1" or
   * "2", or a negative one such as "-1" for SHELX disorder across a symmetry
   * element).
   * @param atomId The index of the atom.
   * @return The group label, or an empty string if the atom is not disordered,
   * none has been set or @a atomId is invalid.
   */
  std::string disorderGroup(Index atomId) const;

  /**
   * Replace the disorder labels of all the atoms. The group array is what
   * says an atom is disordered; an empty assembly array means that every atom
   * is in the one implicit assembly.
   * @param assemblies The assembly labels. Must be empty or of length
   * atomCount().
   * @param groups The group labels. Must be empty or of length atomCount().
   * @return True on success, false (changing nothing) otherwise.
   */
  bool setDisorders(const Core::Array<std::string>& assemblies,
                    const Core::Array<std::string>& groups);

  /**
   * Set the disorder labels of a single atom. Empty labels mean not
   * disordered (an empty group) and the implicit assembly (an empty assembly).
   * @param atomId The index of the atom to modify.
   * @param assembly The disorder assembly label.
   * @param group The disorder group label.
   * @return True on success, false (changing nothing) otherwise.
   */
  bool setDisorder(Index atomId, const std::string& assembly,
                   const std::string& group);

  /**
   * @return True if atoms @a atomA and @a atomB are alternatives of a
   * disordered site: both are in a disorder group, the groups differ and they
   * are in the same assembly. Alternatives are never bonded to each other.
   * False if either index is invalid or the molecule has no disorder.
   */
  bool areDisorderAlternatives(Index atomA, Index atomB) const;

  /**
   * @return true if the molecule stores disorder labels (see disorderGroups()).
   */
  bool hasDisorder() const;

  /**
   * Copy the formal charge, isotope, site occupancy and disorder labels of
   * atom @p sourceIndex of @p source to atom @p atomId of this molecule. Each
   * is copied only if @p source stores it, so a molecule with none of them
   * does not start to. The source may be this molecule.
   */
  void copySiteProperties(Index atomId, const Molecule& source,
                          Index sourceIndex);

  /** \returns a vector of colors for the atoms in the moleucle. */
  Array<Vector3ub>& colors();

  /** \overload */
  const Array<Vector3ub>& colors() const;

  /**
   * Get the color for the requested atom.
   * @param atomId The index of the atom.
   * @return The color of the atom indexed at @a atomId, or
   * (0,0,0) if @a atomId is invalid. If no color is set for the
   * given atomId, the default color for the atomic number of
   * the atomId is returned.
   */
  Vector3ub color(Index atomId) const;

  /**
   * Replace the current array of colors.
   * @param colors The new color array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setColors(const Core::Array<Vector3ub>& colors);

  /**
   * Set the color of a single atom.
   * @param atomId The index of the atom to modify.
   * @param color The new color.
   * @return True on success, false otherwise.
   */
  bool setColor(Index atomId, Vector3ub color);

  bool setLayer(Index atomId, size_t layer);
  size_t layer(Index atomId) const;

  /** @return a vector of 2d atom positions for the atoms in the molecule. */
  const Array<Vector2>& atomPositions2d() const;

  /** \overload */
  Array<Vector2>& atomPositions2d();

  /**
   * Get the 2D position of a single atom.
   * @param atomId The index of the atom.
   * @return The position of the atom, or Vector3::Zero() if no position
   * information has been set.
   */
  Vector2 atomPosition2d(Index atomId) const;

  /**
   * Replace the current array of 2D atomic coordinates.
   * @param pos The new coordinate array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setAtomPositions2d(const Core::Array<Vector2>& pos);

  /**
   * Set the 2D position of a single atom.
   * @param atomId The index of the atom to modify.
   * @param pos The new position of the atom.
   * @return True on success, false otherwise.
   */
  bool setAtomPosition2d(Index atomId, const Vector2& pos);

  /** @return a vector of 3d atom positions for the atoms in the molecule. */
  const Array<Vector3>& atomPositions3d() const;

  /** \overload */
  Array<Vector3>& atomPositions3d();

  /**
   * Get the 3D position of a single atom.
   * @param atomId The index of the atom.
   * @return The position of the atom, or Vector3::Zero() if no position
   * information has been set.
   */
  Vector3 atomPosition3d(Index atomId) const;

  /**
   * Replace the current array of 3D atomic coordinates.
   * @param pos The new coordinate array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setAtomPositions3d(const Core::Array<Vector3>& pos);

  /**
   * Set the 3D position of a single atom.
   * @param atomId The index of the atom to modify.
   * @param pos The new position of the atom.
   * @return True on success, false otherwise.
   */
  bool setAtomPosition3d(Index atomId, const Vector3& pos);

  /**
   * @return Any custom label for the requested atom.
   * @param atomId The index of the atom.
   */
  std::string atomLabel(Index atomId) const;
  /**
   * Set the custom label of a single atom.
   * @param atomId The index of the atom to modify.
   * @param label The new label of the atom.
   * @return True on success, false otherwise.
   */
  bool setAtomLabel(Index atomId, const std::string& label);

  const Core::Array<std::string> atomLabels() const
  {
    return m_atomState.labels.array();
  }

  /**
   * Set all the atom labels in the molecule.
   * @param label The new label array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setAtomLabels(const Core::Array<std::string>& label);

  /**
   * Set whether the specified atom is selected or not.
   */
  void setAtomSelected(Index atomId, bool selected);

  /**
   * Query whether the supplied atom index has been selected.
   */
  bool atomSelected(Index atomId) const;

  /** @return whether the selection is empty or not */
  bool isSelectionEmpty() const;

  /** @return the indices of the selected atoms, in ascending order. */
  std::vector<Index> selectedAtoms() const;

  /**
   * @return true when the atom at @p atomId is an oxygen bonded to exactly two
   * atoms, both hydrogen -- the oxygen of a water molecule.
   */
  bool isWaterOxygen(Index atomId) const;

  /**
   * @return the mass of the atom at @p atomId in amu, the mass of its isotope
   * where one is set. The rule mass() uses, for anything that has to weigh
   * the atoms one at a time.
   */
  double atomMass(Index atomId) const;

  /** A map of custom element atomic numbers to string identifiers. These ids
   * can be used to override the generic custom element names returned by the
   * Elements class, and should be somewhat meaningful to the user.
   *
   * @note Custom element atomic numbers lie between CustomElementMin and
   * CustomElementMax.
   * @sa Avogadro::QtGui::CustomElementDialog
   * @sa hasCustomElements
   * @{ */
  const CustomElementMap& customElementMap() const;
  void setCustomElementMap(const CustomElementMap& map);
  /** @} */

  /** @return the elements currently in this molecule */
  const ElementMask elements() const;

  /**
   * Adds an atom to the molecule.
   *
   * Every conformer / trajectory coordinate set that has an entry for each
   * existing atom gets an entry for the new one: the atom's position in the
   * active coordinates if it has one by now (see the overload below), else the
   * origin, which is what atomPosition3d() reports for an atom without a
   * position. Coordinate sets of any other length are left alone, as
   * removeAtom() does.
   */
  virtual AtomType addAtom(unsigned char atomicNumber);

  /**
   * Adds an atom at @p position3d. The position is stored in the active
   * coordinates when they have an entry for every atom, and then, with the
   * above, is also the atom's position in every coordinate set that was given
   * an entry for it, so the atom stays put when the active set changes.
   */
  AtomType addAtom(unsigned char atomicNumber, Vector3 position3d);

  /**
   * @brief Remove the specified atom from the molecule.
   * @param index The index of the atom to be removed.
   * @return True on success, false if the atom was not found.
   */
  virtual bool removeAtom(Index index);

  /**
   * @brief Remove the specified atom from the molecule.
   * @param atom The atom to be removed.
   * @return True on success, false if the atom was not found.
   * @overload
   */
  virtual bool removeAtom(const AtomType& atom);

  /**
   * @brief Save everything removeAtom(@p atomId) is about to discard, so that
   * restoreAtomSnapshot() can undo it.
   *
   * Call this immediately before removeAtom(@p atomId). The snapshot covers
   * the atom's element, layer and per-atom state, its position in every
   * coordinate frame, the constraints and scan coordinates and residues the
   * removal drops, and the bonds it takes with it. It holds no calculated
   * results, which a removal discards for good, nor the basis set, cubes or
   * meshes, which a removal does not touch.
   *
   * Taking a snapshot of an atom with bonds costs a copy of the bond columns
   * that have data, since the order the bonds go in is found by running the
   * removal on the columns alone.
   * @return the snapshot, which is empty if @p atomId is out of range.
   */
  AtomSnapshot atomSnapshot(Index atomId) const;

  /**
   * @brief Undo removeAtom(@p atomId), given the snapshot taken just before.
   *
   * The molecule has to be exactly as the removal left it. The atom, its bonds
   * and everything in the snapshot go back where they were: every index, the
   * layer, the per-atom state and the per-bond state are those from before
   * the removal. Calculated results and velocities, which the removal
   * discarded, stay discarded, and the order of the bond list inside a
   * vertex of the graph, which nothing outside the graph can see, is not
   * kept. A bond's two atoms come back in ascending order.
   * @return true on success. false, changing nothing, if @p snapshot is
   * empty, the molecule does not have one atom (or the snapshot's bonds) fewer
   * than when it was taken, or @p atomId is not the index it was taken at.
   */
  bool restoreAtomSnapshot(Index atomId, const AtomSnapshot& snapshot);

  /**
   * Remove all atoms from the molecule.
   */
  virtual void clearAtoms();

  /**
   * @return the atom at @p index in the molecule.
   */
  AtomType atom(Index index) const;

  /**
   * Create a new bond in the molecule.
   * @param atom1 The first atom in the bond.
   * @param atom2 The second atom in the bond.
   * @param order The bond order.
   * @return The new bond object. Will be invalid if @a atom1 or @a atom2 does
   * not exist, or if they are the same atom: an atom cannot bond to itself.
   * @{
   */
  virtual BondType addBond(Index atom1, Index atom2, unsigned char order = 1);
  virtual BondType addBond(const AtomType& atom1, const AtomType& atom2,
                           unsigned char order = 1);
  /** @} */

  /**
   * @brief Remove the specified bond.
   * @param index The index of the bond to be removed.
   * @return True on success, false if the bond was not found.
   */
  virtual bool removeBond(Index index);

  /**
   * @brief Remove the specified bond.
   * @param bond The bond to be removed.
   * @return True on success, false if the bond was not found.
   * @overload
   */
  virtual bool removeBond(const BondType& bond);

  /**
   * @brief Remove the specified bond.
   * @param atom1 One atom in the bond.
   * @param atom2 The other atom in the bond.
   * @return True on success, false if the bond was not found.
   * @overload
   * @{
   */
  virtual bool removeBond(Index atom1, Index atom2);
  virtual bool removeBond(const AtomType& atom1, const AtomType& atom2);
  /** @} */

  /**
   * @brief Save what removeBond(@p bondId) is about to discard, so that
   * restoreBondSnapshot() can undo it. Call it immediately before the removal.
   * It holds the bond's atoms and per-bond state (order, label, custom
   * properties), not the partial charges the removal clears.
   * @return the snapshot, which is empty if @p bondId is out of range.
   */
  BondSnapshot bondSnapshot(Index bondId) const;

  /**
   * @brief Undo removeBond(@p bondId), given the snapshot taken just before.
   * The molecule has to be exactly as the removal left it. The bond returns
   * with its index, its atoms (in ascending order) and its state.
   * @return true on success. false, changing nothing, if @p snapshot is empty,
   * the molecule does not have one bond fewer than when it was taken, @p bondId
   * is past bondCount(), or the bond's atoms are not in the molecule or are
   * already bonded.
   */
  bool restoreBondSnapshot(Index bondId, const BondSnapshot& snapshot);

  /**
   * Remove all bonds from the molecule.
   */
  virtual void clearBonds();

  /** @return the bond at @p index in the molecule. */
  BondType bond(Index index) const;

  /** @return the bond between atoms @p a and @p b. */
  BondType bond(const AtomType& a, const AtomType& b) const;

  /** @return the bond between atomId1 and atomId2. */
  BondType bond(Index atomId1, Index atomId2) const;

  /**
   * @return Any custom label for the requested bond.
   * @param bondIndex The index of the bond.
   */
  std::string bondLabel(Index bondIndex) const;
  /**
   * Set the custom label of a single bond.
   * @param bondIndex The index of the bond to modify.
   * @param label The new label of the bond.
   * @return True on success, false otherwise.
   */
  bool setBondLabel(Index bondIndex, const std::string& label);

  const Core::Array<std::string> bondLabels() const
  {
    return m_bondState.labels.array();
  }

  /**
   * Set all the bond labels in the molecule.
   * @param label The new label array. Must be of length bondCount().
   * @return True on success, false otherwise.
   */
  bool setBondLabels(const Core::Array<std::string>& label);

  /**
   * @brief Get all bonds to @p a.
   * @return A vector of bonds to the supplied atom @p a.
   * @note The const overload allocates on every call and is deprecated; use
   * the non-const overload, or iterate graph().edges(a) with bondPair().
   * The const overload returns an empty array when @p a >= atomCount(), but
   * graph().edges(a) does not, so check @p a < atomCount() before calling it.
   * It will be removed at the next ABI break.
   * @{
   */
  Array<BondType> bonds(const AtomType& a);
  Array<BondType> bonds(Index a);
  [[deprecated("Use the non-const bonds() or graph().edges()")]] Array<BondType>
  bonds(Index a) const;
  /** @} */

  /**
   * @brief Add a mesh to the molecule.
   * @return The mesh object added to the molecule.
   */
  Mesh* addMesh();

  /**
   * @brief Add a mesh the caller already built to the molecule.
   *
   * An asynchronous producer can fill an object it owns and publish it with
   * this overload when the job is done.
   * @param mesh The mesh to add; the molecule takes ownership.
   * @return The mesh added, or nullptr (molecule unchanged) if @p mesh is null.
   */
  Mesh* addMesh(std::unique_ptr<Mesh> mesh);

  /**
   * @brief Replace the mesh at @p index with one the caller already built.
   *
   * An asynchronous producer can fill an object it owns and publish it with
   * this method when the job is done.
   * @param index The index of the mesh to replace.
   * @param mesh The new mesh; the molecule takes ownership.
   * @return False, leaving the molecule unchanged, if @p index is out of range
   * or @p mesh is null; true otherwise.
   */
  bool setMesh(Index index, std::unique_ptr<Mesh> mesh);

  /**
   * @brief Get a mutable mesh of the molecule.
   *
   * Copies of a molecule share their cubes and meshes. A non-const accessor
   * first gives this molecule a private copy of a shared one (a sole owner is
   * not copied), so a mutable pointer must not be held across a copy of the
   * molecule: take it again afterwards. Reading through a non-const molecule
   * can therefore cost a copy; prefer the const overloads or sharedMesh()
   * when only reading.
   * @return The mesh, or nullptr if @p index is out of range.
   */
  Mesh* mesh(Index index);
  const Mesh* mesh(Index index) const;

  /**
   * @brief A handle to the mesh at @p index that keeps it alive.
   *
   * For readers that outlive the call, e.g. a mesh generator on another
   * thread: the mesh stays valid for as long as the handle is held, even
   * after clearMeshes() or setMesh() replaces it in the molecule.
   * @return The mesh, or nullptr if @p index is out of range.
   */
  std::shared_ptr<const Mesh> sharedMesh(Index index) const;

  Index meshCount() const { return static_cast<Index>(m_meshes.size()); }

  void clearMeshes();

  /**
   * @brief Add a cube to the molecule.
   * @return The cube object added to the molecule.
   */
  Cube* addCube();

  /**
   * @brief Add a cube the caller already built to the molecule.
   *
   * An asynchronous producer can fill an object it owns and publish it with
   * this overload when the job is done.
   * @param cube The cube to add; the molecule takes ownership.
   * @return The cube added, or nullptr (molecule unchanged) if @p cube is null.
   */
  Cube* addCube(std::unique_ptr<Cube> cube);

  /**
   * @brief Replace the cube at @p index with one the caller already built.
   *
   * An asynchronous producer can fill an object it owns and publish it with
   * this method when the job is done. The active cube index is not changed.
   * @param index The index of the cube to replace.
   * @param cube The new cube; the molecule takes ownership.
   * @return False, leaving the molecule unchanged, if @p index is out of range
   * or @p cube is null; true otherwise.
   */
  bool setCube(Index index, std::unique_ptr<Cube> cube);

  /**
   * @brief Get a mutable cube of the molecule.
   *
   * Copies of a molecule share their cubes and meshes. A non-const accessor
   * first gives this molecule a private copy of a shared one (a sole owner is
   * not copied), so a mutable pointer must not be held across a copy of the
   * molecule: take it again afterwards. Reading through a non-const molecule
   * can therefore cost a copy; prefer the const overloads or sharedCube()
   * when only reading.
   * @return The cube, or nullptr if @p index is out of range.
   */
  Cube* cube(Index index);
  const Cube* cube(Index index) const;

  /**
   * @brief A handle to the cube at @p index that keeps it alive.
   *
   * For readers that outlive the call, e.g. a mesh generator on another
   * thread: the cube stays valid for as long as the handle is held, even
   * after clearCubes() or setCube() replaces it in the molecule.
   * @return The cube, or nullptr if @p index is out of range.
   */
  std::shared_ptr<const Cube> sharedCube(Index index) const;

  Index cubeCount() const { return static_cast<Index>(m_cubes.size()); }

  void clearCubes();

  /**
   * @brief Set the active cube index for volume rendering.
   * @param index The index of the cube to make active.
   * @return True if the index is valid and was set, false otherwise.
   */
  bool setActiveCubeIndex(Index index);

  /**
   * @brief Get the index of the active cube.
   * @return The active cube index, or 0 if no cubes exist.
   */
  Index activeCubeIndex() const { return m_activeCubeIndex; }

  /**
   * @brief Get the active cube for volume rendering.
   *
   * Copies of a molecule share their cubes and meshes. A non-const accessor
   * first gives this molecule a private copy of a shared one (a sole owner is
   * not copied), so a mutable pointer must not be held across a copy of the
   * molecule: take it again afterwards. Reading through a non-const molecule
   * can therefore cost a copy; prefer the const overloads or sharedCube()
   * when only reading.
   * @return A pointer to the active cube, or nullptr if no cubes exist.
   */
  Cube* activeCube();
  const Cube* activeCube() const;

  /**
   * @brief Get the cubes vector set (if present) for the molecule.
   *
   * The non-const overload detaches every shared cube, which can copy all of
   * them.
   * Copies of a molecule share their cubes and meshes. A non-const accessor
   * first gives this molecule a private copy of a shared one (a sole owner is
   * not copied), so a mutable pointer must not be held across a copy of the
   * molecule: take it again afterwards. Reading through a non-const molecule
   * can therefore cost a copy; prefer the const overloads or sharedCube()
   * when only reading.
   * @return The cube vector for the molecule
   */
  std::vector<Cube*> cubes();
  std::vector<const Cube*> cubes() const;

  /**
   * @return the chemical formula of the molecule.
   * @param delimiter Delimiter to insert between tokens, defaults to none.
   * @param showCountsOver Show atom counts above this (defaults to 1).
   */
  std::string formula(const std::string& delimiter = "",
                      int showCountsOver = 1) const;

  /**
   * @return The mass of the molecule obtained by summing constituent atomic
   * masses.
   */
  double mass() const;

  /**
   * @return the monoisotopic mass of the molecule obtained by summing
   * the isotopic masses of the atoms (including the most common isotope
   * if not specified).
   */
  double monoisotopicMass() const;

  /**
   * @return The center of geometry of the molecule obtained by summing the
   * coordinates of the atoms.
   */
  Vector3 centerOfGeometry() const;

  /**
   * @return The center of mass of the molecule obtained by summing the
   * coordinates of the atoms weighted by mass. If the total mass is not
   * positive (no atoms, or only dummy atoms), the center of geometry is
   * returned instead.
   */
  Vector3 centerOfMass() const;

  /**
   * @return The minimum radius of a sphere centered on centerOfGeometry
   * containing all the centers of the atoms.
   */
  double radius() const;

  /**
   * @return The (centroid, normal vector) pair of the best-fit plane of
   * the atoms of the molecule.
   */
  std::pair<Vector3, Vector3> bestFitPlane() const;

  /**
   * @return The normal vector of the best-fit plane of some specific atoms.
   */
  static std::pair<Vector3, Vector3> bestFitPlane(const Array<Vector3>& pos);

  /**
   * Set the basis set for the molecule. The molecule takes ownership of
   * @p basis and deletes the basis set it replaces. Passing the current
   * basis set is a no-op. Passing nullptr removes (and deletes) the
   * current one.
   */
  void setBasisSet(BasisSet* basis);

  /**
   * @brief Get the mutable basis set (if present) for the molecule.
   *
   * Copies of a molecule share their basis set. This accessor first gives
   * this molecule a private copy of a shared one (a sole owner is not
   * copied), and then points the basis set's molecule() back at this
   * molecule. A mutable pointer must therefore not be held across a copy of
   * the molecule: take it again afterwards. Reading through a non-const
   * molecule can cost a copy; prefer the const overload or sharedBasisSet()
   * when only reading.
   *
   * The molecule() of a basis set reached through the const overload or
   * sharedBasisSet() names some molecule that holds it, not necessarily this
   * one, and must not be relied on.
   * @return The basis set, or nullptr if there is none.
   */
  BasisSet* basisSet();
  const BasisSet* basisSet() const { return m_basisSet.get(); }

  /**
   * @brief A handle to the basis set that keeps it alive.
   *
   * For readers that outlive the call, e.g. a calculation on worker threads:
   * the basis set stays valid for as long as the handle is held, even after
   * setBasisSet() replaces it or a copy of the molecule detaches. While the
   * handle is held, the next mutable basisSet() gives the molecule a private
   * copy. Its molecule() must not be relied on (see basisSet()).
   * @return The basis set, or nullptr if there is none.
   */
  std::shared_ptr<const BasisSet> sharedBasisSet() const;

  /**
   * The unit cell for this molecule. May be nullptr for non-periodic
   * structures.
   * @{
   */
  void setUnitCell(UnitCell* uc);
  UnitCell* unitCell() { return m_unitCell.get(); }
  const UnitCell* unitCell() const { return m_unitCell.get(); }
  /** @} */

  /**
   * The space group for this molecule. It is updated after every
   * space group operation.
   *
   * Setting a Hall number other than 0 removes the entry that file readers
   * keep in the data map when they only know the international table number
   * of the space group (SpaceGroups::internationalNumberKey()): it is
   * superseded. It also removes the symmetry operations and the space group
   * name that a reader keeps there for a file whose operations match no table
   * entry (SpaceGroups::operationsKey(), SpaceGroups::fileNameKey()). Setting
   * 0 leaves the data map alone.
   * @{
   */
  void setHallNumber(unsigned short hallNumber);
  unsigned short hallNumber() const { return m_hallNumber; }
  /** @} */

  /**
   * Vibrational data (frequencies, intensities and normal mode displacements)
   * for one geometry. A calculation can produce a Hessian at every step of a
   * trajectory or reaction path, so this is stored per conformer rather than
   * once per molecule.
   */
  struct VibrationData
  {
    Array<double> frequencies;
    Array<double> irIntensities;
    Array<double> ramanIntensities;
    /** Normal mode displacements, indexed [mode][atom]. */
    Array<Array<Vector3>> lx;

    bool isEmpty() const { return frequencies.empty(); }
  };

  /**
   * Vibrational data for the active conformer (see coordinate3d()). Molecules
   * with no coordinate sets store their single set of vibrations under the
   * default active index, so these behave exactly as before for the common
   * one-geometry-one-Hessian case.
   *
   * Each getter returns an empty Array when the active conformer has no
   * vibrational data, or when @p mode is out of range.
   * @{
   */
  Array<double> vibrationFrequencies() const;
  void setVibrationFrequencies(const Array<double>& freq);
  Array<double> vibrationIRIntensities() const;
  void setVibrationIRIntensities(const Array<double>& intensities);
  Array<double> vibrationRamanIntensities() const;
  void setVibrationRamanIntensities(const Array<double>& intensities);
  Array<Vector3> vibrationLx(int mode) const;
  void setVibrationLx(const Array<Array<Vector3>>& lx);
  /** @} */

  /**
   * Vibrational data for a specific conformer, for files that carry a Hessian
   * at more than one geometry.
   * @{
   */
  Array<double> vibrationFrequencies(size_t conformerIndex) const;
  void setVibrationFrequencies(const Array<double>& freq,
                               size_t conformerIndex);
  Array<double> vibrationIRIntensities(size_t conformerIndex) const;
  void setVibrationIRIntensities(const Array<double>& intensities,
                                 size_t conformerIndex);
  Array<double> vibrationRamanIntensities(size_t conformerIndex) const;
  void setVibrationRamanIntensities(const Array<double>& intensities,
                                    size_t conformerIndex);
  Array<Vector3> vibrationLx(int mode, size_t conformerIndex) const;
  void setVibrationLx(const Array<Array<Vector3>>& lx, size_t conformerIndex);
  /** @} */

  /**
   * @return True if @p conformerIndex has vibrational data.
   */
  bool hasVibrations(size_t conformerIndex) const;

  /**
   * @return True if the active conformer has vibrational data.
   */
  bool hasVibrations() const;

  /**
   * @return The number of conformers carrying vibrational data. This is not
   * the number of conformers: most trajectories have a Hessian at only one
   * geometry, if any.
   */
  size_t vibrationConformerCount() const;

  /**
   * @return True if any conformer carries vibrational data. Cheaper than
   * vibrationConformerCount() > 0 because it builds no list.
   */
  bool hasAnyVibrations() const;

  /**
   * @return The indices of the conformers carrying vibrational data, in
   * increasing order.
   */
  Array<size_t> vibrationConformers() const;

  /**
   * Remove all vibrational data from every conformer.
   */
  void clearVibrations();

  /**
   * @return The vibrational data for @p conformerIndex, or nullptr when that
   * conformer has none. The per-field accessors above are thin wrappers over
   * this; new code that wants several fields at once should prefer it.
   */
  const VibrationData* vibrationData(size_t conformerIndex) const;

  /**
   * Store a whole set of vibrational data against @p conformerIndex, replacing
   * anything already there. Parsers that assemble a complete Hessian should
   * prefer this to the per-field setters: it is one lookup, and a new field
   * added to VibrationData needs no new call.
   */
  void setVibrationData(const VibrationData& data, size_t conformerIndex);

  /**
   * Perceives bonds in the molecule based on the 3D coordinates of the atoms.
   *  atoms are considered bonded if within the sum of covalent radii
   *  plus a small @p tolerance, except if they are closer than @p minimum.
   * @param tolerance How much further apart (in angstrom) than the sums of the
   * covalent radii a pair of atoms may be and yet still be perceived as bonded.
   * @param minimum How far apart (in angstrom) a pair of atoms must be to be
   * perceived as bonded.
   */
  void perceiveBondsSimple(const double tolerance = 0.45,
                           const double minimum = 0.32);

  /**
   * Perceives bonds in the molecule based on preset residue data.
   *
   * Use this if you have residue data available (e.g., reading PDB or MMTF
   * files) Otherwise consider @sa perceiveBondsSimple and @sa
   * perceiveBondOrders
   */
  void perceiveBondsFromResidueData();

  /**
   * Perceives bond orders from the connectivity (and, optionally, the
   * geometry) of the molecule. Bonds are assumed to be present already; only
   * bonds currently of order 1 are ever raised.
   *
   * Every non-metal atom has one target valence, from atomValence() for its
   * element, formal charge and current bond order sum. The atom's
   * unsaturation is that target minus the bond order sum it already has. The
   * task is then to give each candidate bond (a single bond between two
   * unsaturated atoms) an extra order of 0, 1 or 2 so that the extras at every
   * atom add up to exactly its unsaturation. This is a degree-constrained
   * subgraph problem; it is solved exactly by constraint propagation with
   * bounded backtracking, separately for each connected group of candidate
   * bonds. A group that can be solved is written back. For a group that cannot
   * (an unpaired electron, missing hydrogens, a dangling edge atom) the
   * demands are treated as upper bounds and a best-effort Kekule-like pattern
   * is written back instead: a greedy assignment improved by augmenting
   * paths, optimal for bipartite systems such as benzenoids and graphene and
   * a heuristic otherwise. Only the atoms it still could not satisfy are
   * reported, and success is false.
   *
   * Rules, all of them chemistry judgements for a reviewer to check:
   *  - No bond ends up above order 3, and a bond to hydrogen or a halogen
   *    stays single.
   *  - Bonds that already have an order above 1 are kept as they are, and
   *    count toward their atoms' valence.
   *  - Metal atoms (see Elements::isMetal()) are never given bond orders, and
   *    their bonds do not count toward their ligands' valence: a pyridine
   *    nitrogen bound to zinc is still a pyridine nitrogen.
   *  - With 3D coordinates in use, a period-2 atom with exactly two neighbors
   *    whose bond angle is below 150 degrees is sp2 and can carry at most one
   *    pi bond, so it is not offered a second one (a bare C6 ring becomes
   *    benzene, not a cumulene). A near-linear atom, and any atom of period 3
   *    or later, is not limited. The cap is also waived if at least one of
   *    the atom's bonds to a non-metal neighbor is closer to its ideal
   *    triple-bond length than to its ideal double-bond length
   *    (AtomUtilities::idealBondLength()), as in an aryne such as
   *    o-benzyne.
   *  - If the molecule has 3D coordinates and @p options asks for it, bond
   *    lengths decide which of several valid assignments is tried first. For
   *    a bond of length d the order k nearest to d, among the
   *    AtomUtilities::idealBondLength() values for k = 1, 2, 3, is the one
   *    preferred, and bonds that look most strongly multiple are branched on
   *    first. This only steers the search: the first valid assignment found
   *    is taken, with no attempt to find the best one overall.
   *
   * Limits: there is one fixed valence per atom, chosen by the sum of its
   * existing bond orders. Atoms whose valence depends on the answer
   * (hypervalent S and P, nitro groups, N-oxides), charged or radical atoms,
   * and heavy-atom-only structures with missing hydrogens will be reported as
   * failures instead of being assigned charges or implicit hydrogens.
   *
   * @return which atoms, if any, could not be satisfied.
   */
  BondOrderResult perceiveBondOrders(const BondOrderOptions& options);

  /**
   * Perceives bond orders with default options, ignoring the result.
   * @sa perceiveBondOrders(const BondOrderOptions&)
   */
  void perceiveBondOrders();

  /**
   * Perceives all-carbon-substituted onium ions of nitrogen, oxygen,
   * phosphorus, sulfur, arsenic and selenium.
   */
  void perceiveSubstitutedCations();

  size_t coordinate3dCount() const;
  bool setCoordinate3d(int coord);
  /** @return the index of the currently active coordinate set. */
  int coordinate3d() const;
  Array<Vector3> coordinate3d(size_t index) const;
  /**
   * @return the coordinate set at @p index without copying it, or an empty
   * array if there is no such set.
   *
   * coordinate3d() hands back a copy of every atom position in the set, which
   * is what reading a whole trajectory one set at a time should not pay for.
   */
  const Array<Vector3>& coordinate3dRef(size_t index) const;
  bool setCoordinate3d(const Array<Vector3>& coords, size_t index);

  /**
   * Clear coordinate sets (except the default set)
   */
  void clearCoordinate3d();

  /**
   * Estimate velocities from the coordinate sets and timesteps.
   *
   * Does nothing unless there is one timestep per coordinate set. The
   * timesteps are taken as they are stored, so a conventional dynamics
   * trajectory -- coordinates in Angstrom, timesteps in picoseconds -- gives
   * velocities in Angstrom per picosecond, which is what the derived
   * properties below assume.
   *
   * Alongside the per-atom velocities this fills three per-coordinate-set
   * properties, next to "energies" and "forces" in the data map:
   * - "velocities": the mean atomic speed, in Angstrom / picosecond
   * - "velocityDeviations": the standard deviation of those speeds
   * - "temperatures": the instantaneous temperature, in Kelvin
   */
  void estimateVelocities();

  /**
   * Estimate velocities taking the coordinate sets to be @p timeStep apart,
   * rather than reading the stored timesteps.
   *
   * Most trajectory files do not record when each frame was written, so the
   * spacing has to come from the caller instead. The stored timesteps are
   * left untouched; everything else behaves as the overload above.
   *
   * @param timeStep the interval between consecutive coordinate sets, in
   * picoseconds.
   */
  void estimateVelocities(double timeStep);

  /**
   * Get the velocities for the specified index.
   */
  Array<Vector3> velocities(int index) const;

  /**
   * Set the velocities for the specified index.
   *
   * Call updateVelocityProperties() once the last set is in to bring the
   * derived per-coordinate-set properties up to date with them.
   */
  bool setVelocities(const Array<Vector3>& velocities, int index);

  /**
   * Fill the per-coordinate-set properties derived from the velocities --
   * "velocities", "velocityDeviations" and "temperatures", described under
   * estimateVelocities() above.
   *
   * estimateVelocities() does this for the velocities it works out itself.
   * Anything that supplies velocities of its own, through setVelocities(),
   * should call this afterwards.
   */
  void updateVelocityProperties();

  /**
   * Clear all velocity sets.
   */
  void clearVelocities();

  /**
   * Timestep property is used when molecular dynamics trajectories are read
   */
  bool setTimeStep(double timestep, int index);
  double timeStep(int index, bool& status) const;

  /** @return a vector of forces for the atoms in the molecule. */
  const Array<Vector3>& forceVectors() const;

  /** \overload */
  Array<Vector3>& forceVectors();

  /**
   * Get the force of a single atom.
   * @param atomId The index of the atom.
   * @return The force vector of the atom, or Vector3::Zero() if no force
   * information has been set.
   */
  Vector3 forceVector(Index atomId) const;

  /**
   * Replace the current array of force vectors.
   * @param forces The new coordinate array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setForceVectors(const Core::Array<Vector3>& forces);

  /**
   * Set the 3D position of a single atom.
   * @param atomId The index of the atom to modify.
   * @param force The new position of the atom.
   * @return True on success, false otherwise.
   */
  bool setForceVector(Index atomId, const Vector3& force);

  Residue& addResidue(std::string& name, Index& number, char& id);
  void addResidue(Residue& residue);
  Residue& residue(Index index);
  const Residue& residue(Index index) const;

  Array<Residue>& residues() { return m_residues; }
  const Array<Residue>& residues() const { return m_residues; }

  /**
   * Remove residue @p residueIndex, keeping the order of the others: the
   * residues after it, their labels and their custom properties all move down
   * by one (nothing is swapped into the gap, since the cartoon and secondary
   * structure code walk the residues in order). The atoms the residue named
   * stay in the molecule, in no residue.
   * @return True on success, false if @p residueIndex is out of range.
   */
  bool removeResidue(Index residueIndex);

  /**
   * Insert @p residue at @p residueIndex, shifting the later residues, labels
   * and custom properties up by one. This undoes removeResidue(): pass the
   * residue, its residueLabel() and the properties saved with
   * residueProperties().slice(@p residueIndex, residueCount()) from before the
   * removal. The residue's atom proxies are pointed at this molecule and keep
   * their indices.
   * Restoring an empty label that was the last entry of the label array
   * leaves the array one entry shorter, which reads the same.
   * @return True on success, false if @p residueIndex is past residueCount().
   */
  bool insertResidue(Index residueIndex, const Residue& residue,
                     const std::string& label = std::string(),
                     const PropertyMap& properties = PropertyMap());

  /** @return The number of residues in the molecule. */
  Index residueCount() const;

  /**
   * @return Any custom label for the requested residue.
   * @param residueIndex The index of the residue.
   */
  std::string residueLabel(Index residueIndex) const;
  /**
   * Set the custom label of a single residue.
   * @param residueIndex The index of the residue to modify.
   * @param label The new label of the residue.
   * @return True on success, false otherwise.
   */
  bool setResidueLabel(Index residueIndex, const std::string& label);

  const Core::Array<std::string> residueLabels() const
  {
    return m_residueLabels;
  }

  /**
   * Set all the residue labels in the molecule.
   * @param label The new label array. Must be of length residueCount().
   * @return True on success, false otherwise.
   */
  bool setResidueLabels(const Core::Array<std::string>& label);

  /**  @return The number of atoms in the molecule. */
  Index atomCount() const;

  /**
   * @brief Get the number of atoms in the molecule that match atomicNumber.
   * @param atomicNumber The atomic number to match on.
   * @return The number of atoms with the supplied atomic number.
   */
  Index atomCount(unsigned char atomicNumber) const;
  /** @return the number of bonds in the molecule. */
  inline Index bondCount() const;

  // getters and setters
  /**
   * Get the set of bonded atoms corresponding to @a bondId.
   * @param bondId The index of the requested bond.
   * @return The bonded atom pair, represented as a pair of atom indices.
   */
  inline std::pair<Index, Index> bondPair(Index bondId) const;

  /**
   * Replace the current array of bonded atoms.
   * @param pairs The array.
   * @return True on success, false on failure.
   * @note The bonded atoms are represented as a pair of bond indices.
   * @note If needed, the elements in @a pairs will be modified to ensure that
   * the first atom index is less than the second.
   */
  bool setBondPairs(const Array<std::pair<Index, Index>>& pairs);

  /** @return a vector of pairs of atom indices of the bonds in the molecule. */
  inline const Array<std::pair<Index, Index>>& bondPairs() const;

  /** @return a vector of the bond orders for the bonds in the molecule. */
  inline const Array<unsigned char>& bondOrders() const;

  /** @return the graph for the molecule. */
  inline const Graph& graph() const;

  /** @return a vector of atomic numbers for the atoms in the molecule. */
  inline const Array<unsigned char>& atomicNumbers() const;

  /**
   * Get the atomic number for the requested atom.
   * @param atomId The index of the atom.
   * @return The atomic number of the atom indexed at @a atomId, or
   * Avogadro::InvalidElement if @a atomId is invalid.
   */
  unsigned char atomicNumber(Index atomId) const;

  /**
   * Replace the current array of bond orders.
   * @param orders The new array.
   * @return True on success, false on failure.
   */
  bool setBondOrders(const Array<unsigned char>& orders);

  /**
   * Set the order of a bond in the molecule.
   * @param bondId The bond's index.
   * @param order The new order of the bond.
   * @return True on success, false on failure.
   */
  bool setBondOrder(Index bondId, unsigned char order);
  /**
   * @return True if custom elements exist in the molecule.
   * @note Custom element atomic numbers lie between CustomElementMin and
   * CustomElementMax.
   */
  bool hasCustomElements() const;

  /**
   * Set the bonded atoms for a bond.
   * @param bondId The bond to modify.
   * @param pair The new bond pair.
   * @return True on success, false otherwise.
   * @note If needed, @a pair will be modified to ensure that the first atom
   * index is less than the second.
   */
  bool setBondPair(Index bondId, const std::pair<Index, Index>& pair);

  /**
   * Get the order of a bond.
   * @param bondId The id of the bond.
   * @return The bond order.
   */
  unsigned char bondOrder(Index bondId) const;
  /**
   * Replace the current array of atomic numbers.
   * @param nums The new atomic number array. Must be of length atomCount().
   * @return True on success, false otherwise.
   */
  bool setAtomicNumbers(const Core::Array<unsigned char>& nums);

  /**
   * Set the atomic number of a single atom.
   * @param atomId The index of the atom to modify.
   * @param atomicNumber The new atomic number.
   * @return True on success, false otherwise.
   */
  bool setAtomicNumber(Index atomId, unsigned char atomicNumber);

  /** @name Constraints
   * Methods for distance, angle, torsion, etc. constraints
   */
  ///@{
  void addConstraint(Real Value, Index a, Index b, Index c = MaxIndex,
                     Index d = MaxIndex);
  void addConstraint(Constraint& c) { m_constraints.push_back(c); }

  void removeConstraint(Index a, Index b, Index c = MaxIndex,
                        Index d = MaxIndex);
  void clearConstraints() { m_constraints.clear(); }
  void setConstraints(const std::vector<Core::Constraint>& constraints)
  {
    m_constraints = constraints;
  }
  std::vector<Core::Constraint>& constraints() { return m_constraints; };
  const std::vector<Core::Constraint>& constraints() const
  {
    return m_constraints;
  }

  /**
   * Freeze or unfreeze an atom for optimization
   */
  void setFrozenAtom(Index atomId, bool frozen);

  /**
   * @return whether the specified atom is frozen
   */
  bool frozenAtom(Index atomId) const;
  /**
   * @param atomId The index of the atom to check
   * @param axis The axis to check (0 = x, 1 = y, 2 = z)
   * @return whether the specified axis of the specified atom is frozen
   */
  bool frozenAtomAxis(Index atomId, int axis) const;

  /**
   * Freeze or unfreeze X, Y, or Z coordinate of an atom for optimization
   * @param atomId The index of the atom to modify.
   * @param axis The axis to freeze (0, 1, or 2 for X, Y, or Z)
   * @param frozen True to freeze, false to unfreeze
   */
  void setFrozenAtomAxis(Index atomId, int axis, bool frozen);

  /**
   * @return the frozen status of atoms (i.e., 3*N array of 1.0 or 0.0)
   * 0.0 means the atom is frozen, 1.0 means the atom is not frozen.
   * (i.e., multiply this mask with gradients to freeze atoms)
   */
  Eigen::VectorXd frozenAtomMask() const
  {
    return m_atomState.frozenMask.storage();
  }
  ///@} end of constraint methods

  /** @name Scan coordinates
   * Distances, angles and torsions worth following across the coordinate
   * sets, such as the coordinate a relaxed scan stepped through. Unlike
   * constraints these are only ever measured, never enforced, so an optimizer
   * ignores them. They live in the property map, which already travels
   * through CJSON, rather than in a member of their own.
   */
  ///@{
  /**
   * @return the scan coordinates, skipping any malformed entry
   */
  std::vector<Constraint> scanCoordinates() const;

  /**
   * Replace the scan coordinates.
   * @param coordinates The coordinates to store. Only the atom indices are
   * kept: a scan coordinate has no target value or force constant.
   */
  void setScanCoordinates(const std::vector<Constraint>& coordinates);

  /**
   * Add one scan coordinate, ignoring it if an equivalent one is already
   * stored.
   * @param coordinate The coordinate to add
   */
  void addScanCoordinate(const Constraint& coordinate);
  ///@}

  /**
   * @return a map of components and count.
   */
  std::map<unsigned char, size_t> composition() const;

  /**
   * @return a map of element symbols (including isotopes like D, T, 13C) to
   * their count. Handles unit cell fractional contributions for atoms at
   * corners (1/8), edges (1/4), and faces (1/2).
   */
  std::map<std::string, size_t> formulaComposition() const;

  /**
   * @return the atom pairs for all bonds to the atom indexed at @a index.
   */
  Array<std::pair<Index, Index>> getAtomBonds(Index index) const;
  /**
   * @return the bond orders for all bonds to the atom indexed at @a index.
   */
  Array<unsigned char> getAtomOrders(Index index) const;

  inline static std::pair<Index, Index> makeBondPair(const Index& a,
                                                     const Index& b);
  /** Remove bonds to @a atom */
  bool removeBonds(Index atom);

  void addBonds(const Array<std::pair<Index, Index>>& bonds,
                const Array<unsigned char>& orders);

  // change the bond index position
  void swapBond(Index a, Index b);
  // change the Atom index position
  virtual void swapAtom(Index a, Index b);

  /**
   * How many atoms each of the optional position arrays covers: the active
   * positions, the forces, and every coordinate set and set of velocities.
   * swapAtom() pads one that reaches only one of the two atoms out to the
   * other, with zeros, and swapping back cannot take the padding off again.
   */
  struct AtomArrayLengths
  {
    size_t positions = 0;
    size_t forces = 0;
    std::vector<size_t> coordinates;
    std::vector<size_t> velocities;
  };

  /** @return the lengths to give to trimAtomArrays() once swaps are undone. */
  AtomArrayLengths atomArrayLengths() const;

  /**
   * Cut every array swapAtom() has padded back to @p lengths. An array that
   * is no longer than that, or that is not in @p lengths, is left alone.
   */
  void trimAtomArrays(const AtomArrayLengths& lengths);

  /**
   * Drop everything that was calculated from the structure -- partial
   * charges, forces, velocities, normal modes and spectra. Call this from
   * any edit that changes which atoms or bonds exist: those results describe
   * the molecule as it was, and after such an edit it is not that molecule.
   *
   * Reindexing them instead would keep the arrays the right length while the
   * numbers went on describing something that no longer exists, which is the
   * worse failure because nothing looks wrong.
   */
  void clearCalculatedResults();

  std::list<Index> getAtomsAtLayer(size_t layer);

  Layer& layer();
  const Layer& layer() const;

  /**
   * Copy which display types are on (and their settings) from @p other, e.g.
   * to keep Ball and Stick showing when this molecule is replaced by one
   * freshly read from a file or script that has no display state of its own.
   *
   * Copies the per-plugin enable flags, settings and loaded set, cloning the
   * settings as the copy constructor does. The per-layer vectors are then
   * fitted to this molecule's layer count: extra layers are dropped, and
   * missing ones take the first layer's value so that every layer shows what
   * the user had switched on. Layer assignment, visibility and locks are
   * not touched.
   */
  void copyDisplayStateFrom(const Molecule& other);

  /**
   * @return this molecule's layer state, shared with anything that needs it to
   * outlive a single operation. Never null.
   */
  std::shared_ptr<MoleculeInfo> layerInfo() const
  {
    ensureLayerInfo();
    return m_layerInfo;
  }

  /**
   * Calculate and return bounding box of the whole molecule or selected atoms
   * only.
   * @param boxMin [out] the minimum corner (first end of the box diagonal)
   * @param boxMax [out] the maximum corner (second end of the box diagonal)
   * @param radius [in] radius of a single sphere
   */
  void boundingBox(Vector3& boxMin, Vector3& boxMax,
                   const double radius = 1.0) const;

protected:
  VariantMap m_data;
  std::map<std::string, MatrixX>
    m_partialCharges; //!< Sets of atomic partial charges

  std::map<std::string, MatrixX> m_spectra; //!< Sets of spectra
  PropertyMap m_residueProperties;          //!< Custom per-residue properties
  PropertyMap m_conformerProperties;        //!< Custom per-conformer properties
  CustomElementMap m_customElementMap;
  ElementMask m_elements; //!< Which elements this molecule contains (e.g., for
                          //!< force fields)
  // The optional per-atom columns that Molecule never indexes directly: 2D
  // positions, labels, hybridizations, formal charges, isotopes, occupancies,
  // disorder labels, colors,
  // selection, the frozen mask and the custom properties. See atomstate.h.
  AtomState m_atomState;
  Array<Vector3> m_positions3d;
  Array<std::string> m_residueLabels;
  Array<Array<Vector3>> m_coordinates3d; //!< Store conformers/trajectories.
  int m_coordinate3dIndex = 0;           //!< Active coordinate set index.
  Array<Array<Vector3>> m_velocities;    //!< Store velocities.
  Array<double> m_timesteps;
  Array<Vector3> m_forceVectors;
  // Vibration data if available, keyed by conformer index. Sparse: a
  // trajectory usually has a Hessian at one geometry, if any. A molecule with
  // no coordinate sets keys its vibrations at 0, which is also the default
  // active index, so the single-geometry case is unchanged.
  std::map<size_t, VibrationData> m_vibrations;

  // Shared between copies of the molecule; the non-const accessors detach a
  // shared element before handing it out (copy on write).
  std::vector<std::shared_ptr<Mesh>> m_meshes;
  std::vector<std::shared_ptr<Cube>> m_cubes;
  Index m_activeCubeIndex = 0;

  // Shared between copies of the molecule; the non-const basisSet() detaches
  // a shared one before handing it out (copy on write).
  std::shared_ptr<BasisSet> m_basisSet;
  std::unique_ptr<UnitCell> m_unitCell;
  Array<Residue> m_residues;

  // This will be stored from the last space group operation
  unsigned short m_hallNumber = 0;

  std::vector<Core::Constraint> m_constraints;

private:
  /**
   * Fill m_velocities and the derived per-coordinate-set properties, taking
   * coordinate set @c i to be @c intervals[i] after the one before it.
   */
  void estimateVelocities(const std::vector<double>& intervals);

  /**
   * @return the instantaneous temperature, in Kelvin, of a molecule whose
   * atoms have @p velocities in Angstrom / picosecond.
   *
   * From equipartition, T = 2 KE / (N_df k_B), with the kinetic energy taken
   * in the center-of-mass frame and N_df = 3N - 3 -- the three removed being
   * the center-of-mass translation that was subtracted out.
   */
  double temperature(const Array<Vector3>& velocities) const;

  /**
   * Take every data member except the layer state from @p other, leaving it
   * equivalent to a default-constructed Molecule. Shared by the move
   * constructor and move assignment; the caller must already have released
   * this molecule's meshes, cubes, basis set and unit cell. noexcept but may
   * allocate small empty containers; an allocation failure terminates.
   */
  void takeContentsFrom(Molecule& other) noexcept;

  /**
   * Replace the mesh / cube at @p index with a private copy if another
   * molecule or handle shares it, then return it. nullptr if out of range.
   */
  Mesh* detachMesh(Index index);
  Cube* detachCube(Index index);

  /**
   * Residues name their atoms through Atom proxies that carry a molecule
   * pointer. After m_residues has been copied or taken from @p source, point
   * the proxies that referred to it at this molecule, keeping their indices.
   */
  void repointResidueAtoms(const Molecule& source);

  /**
   * Make every residue that names atom @p from name atom @p to instead, under
   * the same atom name. Only those residues are written to.
   */
  void moveResidueReferences(Index from, Index to);

  mutable Graph m_graph; // A transformation of the molecule to a graph.
  // edge information: orders, labels and custom properties
  BondState m_bondState;
  // vertex information
  Array<unsigned char> m_atomicNumbers;
  /**
   * This molecule's layer state. Owned here rather than in a registry, so it
   * lives exactly as long as the molecule and anything (an undo command, say)
   * still holding on to it.
   */
  mutable std::shared_ptr<MoleculeInfo> m_layerInfo;

  /**
   * @return this molecule's layer state, creating it if this molecule has been
   * moved from.
   *
   * A moved-from molecule is left with no layer state rather than sharing the
   * moved-to molecule's: sharing would let a write through the moved-from
   * object corrupt the moved-to one. Creating it here rather than in the move
   * keeps layer state out of the move.
   */
  MoleculeInfo& ensureLayerInfo() const
  {
    if (!m_layerInfo)
      m_layerInfo = std::make_shared<MoleculeInfo>();
    return *m_layerInfo;
  }
};

class AVOGADROCORE_EXPORT Atom : public AtomTemplate<Molecule>
{
public:
  Atom() = default;
  Atom(Molecule* m, Index i) : AtomTemplate<Molecule>(m, i) {}
};

class AVOGADROCORE_EXPORT Bond : public BondTemplate<Molecule>
{
public:
  Bond() = default;
  Bond(Molecule* m, Index i) : BondTemplate<Molecule>(m, i) {}
};

inline AtomHybridization Molecule::hybridization(Index atomId) const
{
  return m_atomState.hybridizations.value(atomId, HybridizationUnknown);
}

inline bool Molecule::setHybridizations(
  const Core::Array<AtomHybridization>& hybs)
{
  return m_atomState.hybridizations.setAll(hybs, atomCount(), false);
}

inline bool Molecule::setHybridization(Index atomId, AtomHybridization hyb)
{
  return m_atomState.hybridizations.set(atomId, hyb, atomCount(),
                                        HybridizationUnknown);
}

inline signed char Molecule::formalCharge(Index atomId) const
{
  return m_atomState.formalCharges.value(atomId, 0);
}

inline bool Molecule::setFormalCharges(const Core::Array<signed char>& charges)
{
  return m_atomState.formalCharges.setAll(charges, atomCount(), false);
}

inline bool Molecule::setFormalCharge(Index atomId, signed char charge)
{
  return m_atomState.formalCharges.set(atomId, charge, atomCount(), 0);
}

inline unsigned short Molecule::isotope(Index atomId) const
{
  return m_atomState.isotopes.value(atomId, 0);
}

inline bool Molecule::setIsotopes(const Core::Array<unsigned short>& isotopes)
{
  return m_atomState.isotopes.setAll(isotopes, atomCount(), false);
}

inline bool Molecule::setIsotope(Index atomId, unsigned short isotope)
{
  return m_atomState.isotopes.set(atomId, isotope, atomCount(), 0);
}

inline double Molecule::occupancy(Index atomId) const
{
  return m_atomState.occupancies.value(atomId, 1.0);
}

inline bool Molecule::setOccupancies(const Core::Array<double>& occupancies)
{
  for (double value : occupancies) {
    if (!std::isfinite(value) || value < 0.0)
      return false;
  }
  return m_atomState.occupancies.setAll(occupancies, atomCount(), false);
}

inline bool Molecule::setOccupancy(Index atomId, double occupancy)
{
  if (!std::isfinite(occupancy) || occupancy < 0.0)
    return false;
  return m_atomState.occupancies.set(atomId, occupancy, atomCount(), 1.0);
}

inline std::string Molecule::disorderAssembly(Index atomId) const
{
  return m_atomState.disorderAssemblies.value(atomId, std::string());
}

inline std::string Molecule::disorderGroup(Index atomId) const
{
  return m_atomState.disorderGroups.value(atomId, std::string());
}

inline bool Molecule::setDisorders(const Core::Array<std::string>& assemblies,
                                   const Core::Array<std::string>& groups)
{
  // check both before changing either
  const Index count = atomCount();
  if ((!assemblies.empty() && assemblies.size() != count) ||
      (!groups.empty() && groups.size() != count))
    return false;
  // Copy first: the arguments may be this molecule's own columns, which the
  // first setAll() would overwrite before the second one reads them.
  const Core::Array<std::string> assemblyCopy = assemblies;
  const Core::Array<std::string> groupCopy = groups;
  m_atomState.disorderAssemblies.setAll(assemblyCopy, count, true);
  m_atomState.disorderGroups.setAll(groupCopy, count, true);
  return true;
}

inline bool Molecule::setDisorder(Index atomId, const std::string& assembly,
                                  const std::string& group)
{
  if (atomId >= atomCount())
    return false;
  m_atomState.disorderAssemblies.set(atomId, assembly, atomCount());
  m_atomState.disorderGroups.set(atomId, group, atomCount());
  return true;
}

inline bool Molecule::areDisorderAlternatives(Index atomA, Index atomB) const
{
  const Array<std::string>& groups = m_atomState.disorderGroups.array();
  if (atomA >= groups.size() || atomB >= groups.size() ||
      groups[atomA].empty() || groups[atomB].empty() ||
      groups[atomA] == groups[atomB])
    return false;
  return disorderAssembly(atomA) == disorderAssembly(atomB);
}

inline bool Molecule::hasDisorder() const
{
  return !m_atomState.disorderGroups.empty();
}

inline void Molecule::copySiteProperties(Index atomId, const Molecule& source,
                                         Index sourceIndex)
{
  // read the values first: source may be this molecule and be reallocated
  if (!source.m_atomState.formalCharges.empty()) {
    const signed char charge = source.formalCharge(sourceIndex);
    setFormalCharge(atomId, charge);
  }
  if (!source.m_atomState.isotopes.empty()) {
    const unsigned short isotope = source.isotope(sourceIndex);
    setIsotope(atomId, isotope);
  }
  if (!source.m_atomState.occupancies.empty()) {
    const double occupancy = source.occupancy(sourceIndex);
    setOccupancy(atomId, occupancy);
  }
  if (source.hasDisorder()) {
    const std::string assembly = source.disorderAssembly(sourceIndex);
    const std::string group = source.disorderGroup(sourceIndex);
    setDisorder(atomId, assembly, group);
  }
}

inline const Molecule::ElementMask Molecule::elements() const
{
  return m_elements;
}

inline Vector3ub Molecule::color(Index atomId) const
{
  if (atomId >= atomCount())
    return Vector3ub(0, 0, 0);

  // Not colors.value(): the element fallback would be built on every call,
  // and the renderers call this once per atom.
  if (m_atomState.colors.hasEntry(atomId))
    return m_atomState.colors.array()[atomId];
  return Vector3ub(Elements::color(atomicNumber(atomId)));
}

inline bool Molecule::setColors(const Core::Array<Vector3ub>& colors)
{
  return m_atomState.colors.setAll(colors, atomCount(), false);
}

inline bool Molecule::setColor(Index atomId, Vector3ub color)
{
  return m_atomState.colors.set(atomId, color, atomCount(),
                                AtomState::ColorFill{ &m_atomicNumbers });
}

inline size_t Molecule::layer(Index atomId) const
{
  return ensureLayerInfo().layer.getLayerID(atomId);
}

inline bool Molecule::setLayer(Index atomId, size_t layer)
{
  if (atomId < atomCount()) {
    ensureLayerInfo().layer.addAtom(layer, atomId);
    return true;
  }
  return false;
}

inline Vector2 Molecule::atomPosition2d(Index atomId) const
{
  return m_atomState.positions2d.value(atomId, Vector2(Vector2::Zero()));
}

inline bool Molecule::setAtomPositions2d(const Core::Array<Vector2>& pos)
{
  return m_atomState.positions2d.setAll(pos, atomCount(), true);
}

inline bool Molecule::setAtomPosition2d(Index atomId, const Vector2& pos)
{
  return m_atomState.positions2d.set(atomId, pos, atomCount(),
                                     Vector2(Vector2::Zero()));
}

inline Vector3 Molecule::atomPosition3d(Index atomId) const
{
  return atomId < m_positions3d.size() ? m_positions3d[atomId]
                                       : Vector3::Zero();
}

inline bool Molecule::setAtomPositions3d(const Core::Array<Vector3>& pos)
{
  if (pos.size() == atomCount() || pos.empty()) {
    m_positions3d = pos;
    return true;
  }
  return false;
}

inline bool Molecule::setAtomPosition3d(Index atomId, const Vector3& pos)
{
  if (atomId < atomCount()) {
    if (atomId >= m_positions3d.size())
      m_positions3d.resize(atomCount(), Vector3::Zero());
    m_positions3d[atomId] = pos;
    return true;
  }
  return false;
}

inline std::string Molecule::atomLabel(Index atomId) const
{
  return m_atomState.labels.value(atomId, std::string());
}

inline bool Molecule::setAtomLabels(const Core::Array<std::string>& labels)
{
  return m_atomState.labels.setAll(labels, atomCount(), true);
}

inline bool Molecule::setAtomLabel(Index atomId, const std::string& label)
{
  return m_atomState.labels.set(atomId, label, atomCount(), std::string());
}

inline void Molecule::setAtomSelected(Index atomId, bool selected)
{
  m_atomState.selection.set(atomId, selected ? 1 : 0, atomCount());
}

inline bool Molecule::atomSelected(Index atomId) const
{
  return m_atomState.selection.value(atomId, 0) != 0;
}

inline bool Molecule::isSelectionEmpty() const
{
  const auto& flags = m_atomState.selection.array();
  for (Index i = 0; i < flags.size(); ++i) {
    if (flags[i] != 0)
      return false;
  }
  return true;
}

inline std::vector<Index> Molecule::selectedAtoms() const
{
  std::vector<Index> selected;
  for (Index i = 0; i < atomCount(); ++i) {
    if (atomSelected(i))
      selected.push_back(i);
  }
  return selected;
}

inline Vector3 Molecule::forceVector(Index atomId) const
{
  return atomId < m_forceVectors.size() ? m_forceVectors[atomId]
                                        : Vector3::Zero();
}

inline bool Molecule::setForceVectors(const Core::Array<Vector3>& forces)
{
  if (forces.size() == atomCount() || forces.empty()) {
    m_forceVectors = forces;
    return true;
  }
  return false;
}

inline bool Molecule::setForceVector(Index atomId, const Vector3& force)
{
  if (atomId < atomCount()) {
    if (atomId >= m_forceVectors.size())
      m_forceVectors.resize(atomCount(), Vector3::Zero());
    m_forceVectors[atomId] = force;
    return true;
  }
  return false;
}

// Make an std::pair where the lower index is always first in the pair. This
// offers us the guarantee that any given pair of atoms will always result in
// a pair that is the same no matter what the order of the atoms given.
std::pair<Index, Index> Molecule::makeBondPair(const Index& a, const Index& b)
{
  return a < b ? std::make_pair(a, b) : std::make_pair(b, a);
}

inline Index Molecule::bondCount() const
{
  assert(m_graph.edgeCount() == m_bondState.orders.size());
  return m_graph.edgeCount();
}

inline const Array<std::pair<Index, Index>>& Molecule::bondPairs() const
{
  return m_graph.edgePairs();
}

inline const Array<unsigned char>& Molecule::bondOrders() const
{
  return m_bondState.orders.array();
}

inline std::string Molecule::bondLabel(Index bondId) const
{
  return m_bondState.labels.value(bondId, std::string());
}

inline bool Molecule::setBondLabels(const Core::Array<std::string>& labels)
{
  return m_bondState.labels.setAll(labels, bondCount(), true);
}

inline bool Molecule::setBondLabel(Index bondId, const std::string& label)
{
  return m_bondState.labels.set(bondId, label, bondCount());
}

inline const Graph& Molecule::graph() const
{
  return m_graph;
}

inline const Array<unsigned char>& Molecule::atomicNumbers() const
{
  return m_atomicNumbers;
}

inline std::pair<Index, Index> Molecule::bondPair(Index bondId) const
{
  return bondId < bondCount() ? m_graph.endpoints(bondId)
                              : std::make_pair(MaxIndex, MaxIndex);
}

inline Index Molecule::atomCount() const
{
  return static_cast<Index>(m_atomicNumbers.size());
}

inline unsigned char Molecule::atomicNumber(Index atomId) const
{
  return atomId < m_atomicNumbers.size() ? m_atomicNumbers[atomId]
                                         : InvalidElement;
}

} // namespace Avogadro::Core

#endif // AVOGADRO_CORE_MOLECULE_H
