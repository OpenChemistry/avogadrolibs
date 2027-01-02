/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "molecule.h"

#include "atomutilities.h"
#include "basisset.h"
#include "bondordersolver_p.h"
#include "cube.h"
#include "elements.h"
#include "layermanager.h"
#include "mdlvalence_p.h"
#include "mesh.h"
#include "neighborperceiver.h"
#include "residue.h"
#include "spacegroups.h"
#include "unitcell.h"

#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstddef>
#include <iostream>
#include <memory>
#include <utility>

namespace Avogadro::Core {

namespace {

// The bit of m_elements for an atomic number. Custom elements share a single
// bit (element_count - 1, as addAtom() sets), since std::bitset::set() throws
// for anything past it; removeAtom() has to test and reset the clamped bit too.
unsigned char elementBit(unsigned char number)
{
  return number < element_count ? number
                                : static_cast<unsigned char>(element_count - 1);
}

} // namespace

Molecule::Molecule()
  : m_unitCell(nullptr), m_layerInfo(std::make_shared<MoleculeInfo>())
{
  m_elements.reset();
}

Molecule::Molecule(const Molecule& other)
  : m_data(other.m_data), m_partialCharges(other.m_partialCharges),
    m_spectra(other.m_spectra), m_residueProperties(other.m_residueProperties),
    m_conformerProperties(other.m_conformerProperties),
    m_customElementMap(other.m_customElementMap), m_elements(other.m_elements),
    m_atomState(other.m_atomState), m_positions3d(other.m_positions3d),
    m_residueLabels(other.m_residueLabels),
    m_coordinates3d(other.m_coordinates3d),
    m_coordinate3dIndex(other.m_coordinate3dIndex),
    m_velocities(other.m_velocities), m_timesteps(other.m_timesteps),
    m_forceVectors(other.m_forceVectors), m_vibrations(other.m_vibrations),
    m_basisSet(other.m_basisSet),
    m_unitCell(other.m_unitCell ? std::make_unique<UnitCell>(*other.m_unitCell)
                                : nullptr),
    m_residues(other.m_residues), m_hallNumber(other.m_hallNumber),
    m_constraints(other.m_constraints), m_graph(other.m_graph),
    m_bondState(other.m_bondState), m_atomicNumbers(other.m_atomicNumbers),
    m_layerInfo(std::make_shared<MoleculeInfo>(other.ensureLayerInfo()))
{
  // Share the meshes and cubes; a mutable access detaches (see detachMesh)
  m_meshes = other.m_meshes;
  m_cubes = other.m_cubes;
  m_activeCubeIndex = other.m_activeCubeIndex;

  // The basis set is shared too; its molecule() still names other, and the
  // mutable basisSet() repoints it when this molecule first writes.
  repointResidueAtoms(other);

  // Make sure all the atoms are in the active layer
  if (other.ensureLayerInfo().layer.maxLayer() == 0) {
    for (Index i = 0; i < atomCount(); ++i)
      ensureLayerInfo().layer.addAtomToActiveLayer(i);
  }
}

void Molecule::readProperties(const Molecule& other)
{
  m_atomState.labels = other.m_atomState.labels;
  m_bondState.labels = other.m_bondState.labels;
  m_residueLabels = other.m_residueLabels;
  m_atomState.colors = other.m_atomState.colors;
  // merge data maps by iterating through other's map
  for (auto it = other.m_data.constBegin(); it != other.m_data.constEnd();
       ++it) {
    // even if we have the same key, we want to overwrite
    m_data.setValue(it->first, it->second);
  }
  // merge partial charge maps
  for (auto it = other.m_partialCharges.cbegin();
       it != other.m_partialCharges.cend(); ++it) {
    m_partialCharges[it->first] = it->second;
  }

  // copy spectra
  m_spectra = other.m_spectra;

  // merge custom property maps
  m_atomState.properties = other.m_atomState.properties;
  m_bondState.properties = other.m_bondState.properties;
  m_residueProperties = other.m_residueProperties;
  m_conformerProperties = other.m_conformerProperties;

  // share orbital information, replacing any we already had; the mutable
  // basisSet() detaches and repoints it when this molecule first writes
  if (other.m_basisSet != nullptr)
    m_basisSet = other.m_basisSet;

  // copy over spectra information
  if (!other.m_vibrations.empty())
    m_vibrations = other.m_vibrations;

  // Share the meshes and cubes; a mutable access detaches (see detachMesh)
  m_meshes.insert(m_meshes.end(), other.m_meshes.begin(), other.m_meshes.end());
  m_cubes.insert(m_cubes.end(), other.m_cubes.begin(), other.m_cubes.end());
}

Molecule::Molecule(Molecule&& other) noexcept
  : m_basisSet(nullptr), m_unitCell(nullptr),
    m_layerInfo(std::move(other.m_layerInfo))
{
  // Leave the moved-from molecule with no layer state rather than sharing
  // ours: sharing would let a write through the moved-from object reach this
  // one. It recreates its own on first use.
  other.m_layerInfo.reset();

  takeContentsFrom(other);
}

Molecule& Molecule::operator=(const Molecule& other)
{
  if (this != &other) {
    m_data = other.m_data;
    m_partialCharges = other.m_partialCharges;
    m_spectra = other.m_spectra;
    m_atomState = other.m_atomState;
    m_residueProperties = other.m_residueProperties;
    m_conformerProperties = other.m_conformerProperties;
    m_customElementMap = other.m_customElementMap;
    m_elements = other.m_elements;
    m_positions3d = other.m_positions3d;
    m_residueLabels = other.m_residueLabels;
    m_coordinates3d = other.m_coordinates3d;
    m_coordinate3dIndex = other.m_coordinate3dIndex;
    m_velocities = other.m_velocities;
    m_timesteps = other.m_timesteps;
    m_forceVectors = other.m_forceVectors;
    m_vibrations = other.m_vibrations;
    m_residues = other.m_residues;
    repointResidueAtoms(other);
    m_graph = other.m_graph;
    m_bondState = other.m_bondState;
    m_atomicNumbers = other.m_atomicNumbers;
    m_hallNumber = other.m_hallNumber;
    m_constraints = other.m_constraints;

    clearMeshes();

    // Share the meshes and cubes; a mutable access detaches
    m_meshes = other.m_meshes;

    clearCubes();
    m_cubes = other.m_cubes;
    m_activeCubeIndex = other.m_activeCubeIndex;

    // Shared; the mutable basisSet() detaches and repoints it
    m_basisSet = other.m_basisSet;
    m_unitCell = other.m_unitCell
                   ? std::make_unique<UnitCell>(*other.m_unitCell)
                   : nullptr;

    // Assign into the existing MoleculeInfo rather than replacing the handle,
    // so anything already sharing it (an undo command, say) sees the update.
    ensureLayerInfo() = other.ensureLayerInfo();
  }

  return *this;
}

void Molecule::copyDisplayStateFrom(const Molecule& other)
{
  if (this == &other)
    return;

  // Go through a copy so the settings are cloned rather than shared.
  const MoleculeInfo& source(other.ensureLayerInfo());
  MoleculeInfo& info = ensureLayerInfo();
  info.enable = source.enable;
  info.settings = source.settings;
  info.loaded = source.loaded;

  const size_t layers = info.layer.layerCount();
  for (auto& entry : info.enable) {
    auto& flags = entry.second;
    if (!flags.empty() && flags.size() < layers)
      flags.resize(layers, flags.front());
    else if (flags.size() > layers)
      flags.resize(layers);
  }
  // The plugins create missing settings on demand, so only trim.
  for (auto& entry : info.settings) {
    if (entry.second.size() > layers)
      entry.second.resize(layers);
  }
}

Molecule& Molecule::operator=(Molecule&& other) noexcept
{
  if (this != &other) {
    // Free what this molecule owns; none of it goes to the source.
    clearMeshes();
    clearCubes();
    m_basisSet.reset();
    m_unitCell.reset();

    takeContentsFrom(other);

    // Assign into the existing MoleculeInfo where there is one, so anything
    // already sharing it (an undo command, say) sees the update. Taking the
    // handle is the fallback. Either way the source is left with no layer
    // state, and recreates default state on first use.
    if (m_layerInfo && other.m_layerInfo)
      *m_layerInfo = std::move(*other.m_layerInfo);
    else
      m_layerInfo = std::move(other.m_layerInfo);
    other.m_layerInfo.reset();
  }

  return *this;
}

void Molecule::repointResidueAtoms(const Molecule& source)
{
  // Residues sharing their container with the source detach on this first
  // write, so the source's own proxies are left alone.
  for (auto& residue : m_residues) {
    for (auto& entry : residue.m_atomNameMap) {
      if (entry.second.molecule() == &source)
        entry.second = AtomType(this, entry.second.index());
    }
  }
}

void Molecule::takeContentsFrom(Molecule& other) noexcept
{
  // Every data member except m_layerInfo, which the move constructor and move
  // assignment handle differently. Afterwards the source must be observably
  // equivalent to a default-constructed Molecule: a member left behind here
  // would describe atoms the source's graph no longer has.
  // Pointer-owning members (meshes, cubes, basis set, unit cell) must already
  // be released by the caller.
  m_data = std::move(other.m_data);
  other.m_data.clear();
  m_partialCharges = std::move(other.m_partialCharges);
  other.m_partialCharges.clear();
  m_spectra = std::move(other.m_spectra);
  other.m_spectra.clear();
  m_atomState.takeFrom(other.m_atomState);
  m_residueProperties = std::move(other.m_residueProperties);
  other.m_residueProperties.clear();
  m_conformerProperties = std::move(other.m_conformerProperties);
  other.m_conformerProperties.clear();
  m_customElementMap = std::move(other.m_customElementMap);
  other.m_customElementMap.clear();
  m_elements = other.m_elements;
  other.m_elements.reset();

  m_positions3d.takeFrom(other.m_positions3d);
  m_residueLabels.takeFrom(other.m_residueLabels);
  m_coordinates3d.takeFrom(other.m_coordinates3d);
  m_coordinate3dIndex = std::exchange(other.m_coordinate3dIndex, 0);
  m_velocities.takeFrom(other.m_velocities);
  m_timesteps.takeFrom(other.m_timesteps);
  m_forceVectors.takeFrom(other.m_forceVectors);

  m_vibrations = std::move(other.m_vibrations);
  other.m_vibrations.clear();

  m_meshes = std::move(other.m_meshes);
  other.m_meshes.clear();
  m_cubes = std::move(other.m_cubes);
  other.m_cubes.clear();
  m_activeCubeIndex = std::exchange(other.m_activeCubeIndex, 0);

  m_basisSet = std::move(other.m_basisSet);
  other.m_basisSet.reset();
  // The basis set points back at its molecule, which is now this one.
  if (m_basisSet != nullptr && m_basisSet->molecule() == &other)
    m_basisSet->setMolecule(this);
  m_unitCell = std::move(other.m_unitCell);

  m_residues.takeFrom(other.m_residues);
  repointResidueAtoms(other);
  m_hallNumber = std::exchange(other.m_hallNumber, 0);
  m_constraints = std::move(other.m_constraints);
  other.m_constraints.clear();

  // Graph has no swap, and its defaulted moves copy its edge Array; resetting
  // the source afterwards leaves it empty and unshared.
  m_graph = std::move(other.m_graph);
  other.m_graph = Graph();
  m_bondState.takeFrom(other.m_bondState);
  m_atomicNumbers.takeFrom(other.m_atomicNumbers);
}

Molecule::~Molecule()
{
  // LayerManager::deleteMolecule(this);
  clearMeshes();
  clearCubes();
}

Layer& Molecule::layer()
{
  return ensureLayerInfo().layer;
}
const Layer& Molecule::layer() const
{
  return ensureLayerInfo().layer;
}

void Molecule::setPartialCharges(const std::string& type, const MatrixX& value)
{
  if (static_cast<Index>(value.size()) != atomCount())
    return;

  m_partialCharges[type] = value;
}

void Molecule::removePartialCharges(const std::string& type)
{
  m_partialCharges.erase(type);
}

MatrixX Molecule::partialCharges(const std::string& type) const
{
  auto search = m_partialCharges.find(type);
  if (search != m_partialCharges.end()) {
    return search->second; // value from the map
  } else {
    MatrixX charges(atomCount(), 1);
    charges.fill(0.0);
    return charges;
  }
}

std::set<std::string> Molecule::partialChargeTypes() const
{
  std::set<std::string> types;
  for (const auto& it : m_partialCharges)
    types.insert(it.first);
  return types;
}

PropertyMap& Molecule::atomProperties()
{
  return m_atomState.properties;
}

const PropertyMap& Molecule::atomProperties() const
{
  return m_atomState.properties;
}

PropertyMap& Molecule::bondProperties()
{
  return m_bondState.properties;
}

const PropertyMap& Molecule::bondProperties() const
{
  return m_bondState.properties;
}

PropertyMap& Molecule::residueProperties()
{
  return m_residueProperties;
}

const PropertyMap& Molecule::residueProperties() const
{
  return m_residueProperties;
}

PropertyMap& Molecule::conformerProperties()
{
  return m_conformerProperties;
}

const PropertyMap& Molecule::conformerProperties() const
{
  return m_conformerProperties;
}

std::set<std::string> Molecule::spectraTypes() const
{
  std::set<std::string> types;
  for (const auto& it : m_spectra)
    types.insert(it.first);
  return types;
}

void Molecule::setSpectra(const std::string& type, const MatrixX& value)
{
  m_spectra[type] = value;
}

MatrixX Molecule::spectra(const std::string& type) const
{
  MatrixX value;

  auto search = m_spectra.find(type);
  if (search != m_spectra.end()) {
    value = search->second; // value from the map
  }

  return value;
}

void Molecule::addConstraint(Real value, Index a, Index b, Index c, Index d)
{
  Constraint newConstraint(a, b, c, d, value);
  m_constraints.push_back(newConstraint);
}

void Molecule::removeConstraint(Index a, Index b, Index c, Index d)
{
  // Remove all constraints matching the atoms, regardless of ordering
  m_constraints.erase(
    std::remove_if(m_constraints.begin(), m_constraints.end(),
                   [a, b, c, d](const Constraint& constraint) {
                     return constraint.matches(a, b, c, d);
                   }),
    m_constraints.end());
}

namespace {

// The key the scan coordinates travel under, both in the property map and in
// CJSON's "properties" object.
const char* scanCoordinateKey = "scanCoordinates";

// Atom indices travel as doubles here, and MaxIndex has no exact double
// representation, so "no atom" is written as -1 instead.
double indexToValue(Index index)
{
  return (index == MaxIndex) ? -1.0 : static_cast<double>(index);
}

Index valueToIndex(double value)
{
  // -1 is the "no atom" sentinel; everything else has to be a whole number an
  // Index can hold. Above 2^53 a double cannot represent consecutive integers
  // at all, so nothing that large is a meaningful atom index.
  constexpr double maxExactInteger = 9007199254740992.0; // 2^53
  // Both comparisons are written so that NaN, which compares false against
  // everything, and infinity fail them rather than reaching the cast below,
  // where they would be undefined behavior.
  if (!(value >= 0.0) || !(value <= maxExactInteger))
    return MaxIndex;

  // A fractional value did not come from setScanCoordinates(), so rounding it
  // would silently measure some unrelated atom. Reject it instead.
  if (value != std::floor(value))
    return MaxIndex;

  return static_cast<Index>(value);
}

bool sameAtoms(const Constraint& a, const Constraint& b)
{
  return a.aIndex() == b.aIndex() && a.bIndex() == b.bIndex() &&
         a.cIndex() == b.cIndex() && a.dIndex() == b.dIndex();
}

} // namespace

std::vector<Constraint> Molecule::scanCoordinates() const
{
  std::vector<Constraint> coordinates;
  if (!hasData(scanCoordinateKey))
    return coordinates;

  const Variant stored = data(scanCoordinateKey);
  if (stored.type() != Variant::Matrix)
    return coordinates;

  const MatrixX& matrix = stored.toMatrixRef();
  if (matrix.cols() < 2)
    return coordinates;

  for (Eigen::Index row = 0; row < matrix.rows(); ++row) {
    const Index a = valueToIndex(matrix(row, 0));
    const Index b = valueToIndex(matrix(row, 1));
    // Anything shorter than a distance is not a coordinate at all.
    if (a == MaxIndex || b == MaxIndex)
      continue;

    const Index c =
      (matrix.cols() > 2) ? valueToIndex(matrix(row, 2)) : MaxIndex;
    const Index d =
      (matrix.cols() > 3) ? valueToIndex(matrix(row, 3)) : MaxIndex;
    // A torsion cannot be missing its third atom.
    if (c == MaxIndex && d != MaxIndex)
      continue;

    coordinates.emplace_back(a, b, c, d);
  }

  return coordinates;
}

void Molecule::setScanCoordinates(const std::vector<Constraint>& coordinates)
{
  // One row per coordinate, always four columns: the reader cannot handle
  // rows of different lengths, and padding is cheaper than a second key.
  MatrixX matrix(static_cast<Eigen::Index>(coordinates.size()), 4);
  for (size_t i = 0; i < coordinates.size(); ++i) {
    const auto row = static_cast<Eigen::Index>(i);
    matrix(row, 0) = indexToValue(coordinates[i].aIndex());
    matrix(row, 1) = indexToValue(coordinates[i].bIndex());
    matrix(row, 2) = indexToValue(coordinates[i].cIndex());
    matrix(row, 3) = indexToValue(coordinates[i].dIndex());
  }

  setData(scanCoordinateKey, matrix);
}

void Molecule::addScanCoordinate(const Constraint& coordinate)
{
  std::vector<Constraint> coordinates = scanCoordinates();
  for (const auto& existing : coordinates) {
    if (sameAtoms(existing, coordinate))
      return;
  }

  coordinates.push_back(coordinate);
  setScanCoordinates(coordinates);
}

void Molecule::setFrozenAtom(Index atomId, bool frozen)
{
  if (atomId >= m_atomicNumbers.size())
    return;

  auto& mask = m_atomState.frozenMask.storage();
  Eigen::Index size = mask.rows();
  auto newSize = static_cast<Eigen::Index>(3 * m_atomicNumbers.size());

  if (mask.rows() != newSize)
    mask.conservativeResize(newSize);

  if (mask.rows() > size)
    for (Eigen::Index i = size; i < mask.rows(); ++i)
      mask[i] = 1.0f;

  float value = frozen ? 0.0f : 1.0f;
  auto base = static_cast<Eigen::Index>(atomId * 3);
  if (base <= mask.rows() - 3) {
    mask[base] = value;
    mask[base + 1] = value;
    mask[base + 2] = value;
  }
}

bool Molecule::frozenAtom(Index atomId) const
{
  const auto& mask = m_atomState.frozenMask.storage();
  if (atomId >= static_cast<Index>(mask.rows() / 3))
    return false;

  auto base = static_cast<Eigen::Index>(atomId * 3);
  if (base <= mask.rows() - 3) {
    return (mask[base] == 0.0 && mask[base + 1] == 0.0 &&
            mask[base + 2] == 0.0);
  }
  return false;
}

bool Molecule::frozenAtomAxis(Index atomId, int axis) const
{
  const auto& mask = m_atomState.frozenMask.storage();
  if (axis < 0 || axis >= 3 || atomId >= static_cast<Index>(mask.rows() / 3))
    return false;

  auto base = static_cast<Eigen::Index>(atomId * 3);
  if (base <= mask.rows() - 3) {
    return (mask[base + axis] == 0.0);
  }
  return false;
}

void Molecule::setFrozenAtomAxis(Index atomId, int axis, bool frozen)
{
  if (axis < 0 || axis >= 3 || atomId >= m_atomicNumbers.size())
    return;

  auto& mask = m_atomState.frozenMask.storage();
  Eigen::Index size = mask.rows();
  auto newSize = static_cast<Eigen::Index>(3 * m_atomicNumbers.size());

  if (mask.rows() != newSize)
    mask.conservativeResize(newSize);

  if (mask.rows() > size)
    for (Eigen::Index i = size; i < mask.rows(); ++i)
      mask[i] = 1.0f;

  float value = frozen ? 0.0f : 1.0f;
  auto base = static_cast<Eigen::Index>(atomId * 3);
  if (axis >= 0 && axis < 3 && base <= mask.rows() - 3) {
    mask[base + axis] = value;
  }
}

void Molecule::setHallNumber(unsigned short hallNumber)
{
  m_hallNumber = hallNumber;
  if (hallNumber != 0) {
    m_data.remove(SpaceGroups::internationalNumberKey());
    m_data.remove(SpaceGroups::operationsKey());
    m_data.remove(SpaceGroups::fileNameKey());
  }
}

void Molecule::setData(const std::string& name, const Variant& value)
{
  m_data.setValue(name, value);
}

Variant Molecule::data(const std::string& name) const
{
  return m_data.value(name);
}

bool Molecule::hasData(const std::string& name) const
{
  return m_data.hasValue(name);
}

void Molecule::setDataMap(const VariantMap& map)
{
  m_data = map;
}

const VariantMap& Molecule::dataMap() const
{
  return m_data;
}

VariantMap& Molecule::dataMap()
{
  return m_data;
}

Array<AtomHybridization>& Molecule::hybridizations()
{
  return m_atomState.hybridizations.array();
}

const Array<AtomHybridization>& Molecule::hybridizations() const
{
  return m_atomState.hybridizations.array();
}

Array<unsigned short>& Molecule::isotopes()
{
  return m_atomState.isotopes.array();
}

const Array<unsigned short>& Molecule::isotopes() const
{
  return m_atomState.isotopes.array();
}

Array<double>& Molecule::occupancies()
{
  return m_atomState.occupancies.array();
}

const Array<double>& Molecule::occupancies() const
{
  return m_atomState.occupancies.array();
}

Array<std::string>& Molecule::disorderAssemblies()
{
  return m_atomState.disorderAssemblies.array();
}

const Array<std::string>& Molecule::disorderAssemblies() const
{
  return m_atomState.disorderAssemblies.array();
}

Array<std::string>& Molecule::disorderGroups()
{
  return m_atomState.disorderGroups.array();
}

const Array<std::string>& Molecule::disorderGroups() const
{
  return m_atomState.disorderGroups.array();
}

Array<signed char>& Molecule::formalCharges()
{
  return m_atomState.formalCharges.array();
}

const Array<signed char>& Molecule::formalCharges() const
{
  return m_atomState.formalCharges.array();
}

signed char Molecule::totalCharge() const
{
  signed char charge = 0;

  // check the data map first
  if (m_data.hasValue("totalCharge")) {
    charge = m_data.value("totalCharge").toInt();
  } else if (!m_atomState.formalCharges.empty()) {
    const auto& charges = m_atomState.formalCharges.array();
    for (Index i = 0; i < charges.size(); ++i)
      charge += charges[i];
    return charge;
  }
  return charge; // should be zero
}

char Molecule::totalSpinMultiplicity() const
{
  char spin = 1;

  // check the data map first
  if (m_data.hasValue("totalSpinMultiplicity")) {
    spin = m_data.value("totalSpinMultiplicity").toInt();
  } else {
    // add up the electrons
    unsigned long electrons = 0;
    for (Index i = 0; i < m_atomicNumbers.size(); ++i)
      electrons += m_atomicNumbers[i];

    // adjust by the total charge
    electrons -= totalCharge();

    // if there are an even number of electrons, the spin is 1
    // if there are an odd number of electrons, the spin is 2
    // (might not be true, but a good default for many molecules)
    // %todo - adjust for inorganic / organometallics
    if (electrons % 2 == 0)
      spin = 1;
    else
      spin = 2;
  }

  return spin; // should be zero
}

Array<Vector3ub>& Molecule::colors()
{
  return m_atomState.colors.array();
}

const Array<Vector3ub>& Molecule::colors() const
{
  return m_atomState.colors.array();
}

Array<Vector2>& Molecule::atomPositions2d()
{
  return m_atomState.positions2d.array();
}

const Array<Vector2>& Molecule::atomPositions2d() const
{
  return m_atomState.positions2d.array();
}

Array<Vector3>& Molecule::atomPositions3d()
{
  return m_positions3d;
}

const Array<Vector3>& Molecule::atomPositions3d() const
{
  return m_positions3d;
}

const Molecule::CustomElementMap& Molecule::customElementMap() const
{
  return m_customElementMap;
}

void Molecule::setCustomElementMap(const Molecule::CustomElementMap& map)
{
  m_customElementMap = map;
}

namespace {

// Make room for the atom about to become @p newAtom in every frame that has an
// entry for each of the atoms before it. Frames of any other length are left
// alone, the rule removeAtomEntryFrames() applies in the other direction, so
// that adding and then removing an atom restores every frame exactly.
template <typename T, typename Fill>
void addAtomEntryFrames(Array<Array<T>>& frames, Index newAtom, Fill fill)
{
  for (auto& frame : frames) {
    if (frame.size() == newAtom)
      frame.push_back(fill(newAtom));
  }
}

} // namespace

Molecule::AtomType Molecule::addAtom(unsigned char number)
{
  m_graph.addVertex();
  m_atomicNumbers.push_back(number);
  // we're not going to easily handle custom elements
  m_elements.set(elementBit(number));

  // The new atom's position, if addAtom(number, position) has just stored it.
  addAtomEntryFrames(m_coordinates3d, atomCount() - 1, [this](Index i) {
    return m_positions3d.size() == atomCount() ? m_positions3d[i]
                                               : Vector3::Zero();
  });

  ensureLayerInfo().layer.addAtomToActiveLayer(atomCount() - 1);
  // The calculated results are per-atom, so a new atom invalidates them just
  // as a removed atom does (see removeAtom()).
  clearCalculatedResults();
  m_atomState.addEntry(atomCount());
  return AtomType(this, static_cast<Index>(atomCount() - 1));
}

Molecule::AtomType Molecule::addAtom(unsigned char number, Vector3 position3d)
{
  if (m_positions3d.size() == atomCount()) {
    m_positions3d.push_back(position3d);
  }
  return addAtom(number); // Use virtual dispatch
}

namespace {

// Every member touched below is indexed by atom, kept in step with
// m_atomicNumbers and m_graph. Molecule::swapAtom(), Molecule::removeAtom(),
// and Molecule::clearAtoms() must each handle every atom-indexed member, and
// atomSnapshot() and restoreAtomSnapshot() must save and put back whatever
// removeAtom() drops or moves: a
// member that is added to the class but missed in one of the three is a
// real bug (e.g. a label silently ending up on the wrong atom after a
// removal). The helpers below let each member cost one line per function,
// so the three function bodies can be written as parallel lists and a
// member missing from one of them is visible by inspection. When a new
// atom-indexed member is added to Molecule, add it to all three. The
// optional columns in m_atomState are the exception: each goes into
// AtomState::forEachColumn() alone, which the three functions call once.
//
// "Handle" is not always "reindex". swapAtom() reindexes everything, since
// swapping two indices relabels the same structure. removeAtom() changes the
// structure, so anything computed *from* the structure -- forces, velocities,
// normal modes, partial charges -- is dropped there instead; see the comment
// in removeAtom(). Deciding which of the two a new member is, is the part
// that needs thought.
//
// A member does not have to be atom-indexed to hold an atom index, and those
// are the ones this list is apt to miss. m_residues is residue-indexed but
// the Atom proxies in its name maps store atom indices; m_constraints names
// up to four atoms per constraint; and m_basisSet records the atom each basis
// function is centered on. All three need reindexing all the same, and
// swapAtom() handles them explicitly at its end. So do the scan coordinates,
// which name atoms as constraints do but live in the property map rather than
// in a member of their own. removeAtom() handles the constraints and the scan
// coordinates too, dropping an entry that loses an atom rather than reindexing
// it, and clearAtoms() clears both.
//
// removeAtom() handles the residues too. Dropping a hydrogen from a residue
// is just an erase, but dropping a backbone atom arguably invalidates the
// residue altogether, so the rule is the blunt one: a residue that loses an
// atom is removed whole (its other atoms stay, in no residue), and the
// residues that name the last atom follow it into the hole.

// Plain Array<T>, one entry per atom. An optional array can be shorter than
// atomCount() -- an atom added after the array was last set has no entry --
// so a swap has three cases: both atoms have an entry (plain swap); only the
// lower index does (grow to cover the higher index, filling the new tail by
// calling fill() for each newly-covered atom, indexed in the pre-swap
// numbering, so the data travels with its atom instead of being stranded);
// or neither does (nothing to do). @p fill lets callers whose T() is not a
// sensible default -- an Eigen fixed-size vector is left uninitialized by
// T(), not zeroed -- supply the right value instead; the overload below
// covers the common case where T() is fine.
template <typename T, typename Fill>
void swapAtomEntry(Array<T>& values, Index a, Index b, Index max, Fill fill)
{
  using std::swap;
  const Index lo = a < b ? a : b;
  if (values.size() > max) {
    swap(values[a], values[b]);
  } else if (values.size() > lo) {
    for (Index i = values.size(); i <= max; ++i)
      values.push_back(fill(i));
    swap(values[a], values[b]);
  }
}

template <typename T>
void swapAtomEntry(Array<T>& values, Index a, Index b, Index max)
{
  swapAtomEntry(values, a, b, max, [](Index) { return T(); });
}

// Same three cases as swapAtomEntry(), but for a swap-and-pop removal: if the
// array covers every atom it reindexes exactly like the required members
// do; if it is short but still reaches index, the atom swapped into index
// (the former last atom) has no entry of its own, so the stale value at
// index is reset by calling fill() for that atom -- atomCount() - 1, in the
// pre-removal numbering -- rather than left behind; otherwise index was
// never covered and there is nothing to do. See swapAtomEntry() above for
// why @p fill exists instead of always using T().
template <typename T, typename Fill>
void removeAtomEntry(Array<T>& values, Index index, Index atomCount, Fill fill)
{
  if (values.size() == atomCount) {
    values.swapAndPop(index);
  } else if (index < values.size()) {
    values[index] = fill(atomCount - 1);
  }
}

template <typename T>
void removeAtomEntry(Array<T>& values, Index index, Index atomCount)
{
  removeAtomEntry(values, index, atomCount, [](Index) { return T(); });
}

// Nested Array<Array<T>>: the outer index is a conformer/trajectory frame
// or a normal mode, the inner index is one entry per atom. Frames may
// legitimately be empty or a different length than atomCount() (e.g. not
// yet populated), so each frame is guarded individually rather than
// assuming they all match, using the same rule -- and the same @p fill
// parameter -- as swapAtomEntry()/removeAtomEntry() above.
template <typename T, typename Fill>
void swapAtomEntryFrames(Array<Array<T>>& frames, Index a, Index b, Index max,
                         Fill fill)
{
  using std::swap;
  const Index lo = a < b ? a : b;
  for (auto& frame : frames) {
    if (frame.size() > max) {
      swap(frame[a], frame[b]);
    } else if (frame.size() > lo) {
      for (Index i = frame.size(); i <= max; ++i)
        frame.push_back(fill(i));
      swap(frame[a], frame[b]);
    }
  }
}

template <typename T>
void swapAtomEntryFrames(Array<Array<T>>& frames, Index a, Index b, Index max)
{
  swapAtomEntryFrames(frames, a, b, max, [](Index) { return T(); });
}

template <typename T, typename Fill>
void removeAtomEntryFrames(Array<Array<T>>& frames, Index index,
                           Index atomCount, Fill fill)
{
  for (auto& frame : frames) {
    if (frame.size() == atomCount) {
      frame.swapAndPop(index);
    } else if (index < frame.size()) {
      frame[index] = fill(atomCount - 1);
    }
  }
}

template <typename T>
void removeAtomEntryFrames(Array<Array<T>>& frames, Index index,
                           Index atomCount)
{
  removeAtomEntryFrames(frames, index, atomCount, [](Index) { return T(); });
}

// Normal mode displacements, keyed by conformer. Each conformer holds one
// Array<Vector3> per mode, and those inner arrays are indexed by atom.
void swapAtomEntryVibrations(std::map<size_t, Molecule::VibrationData>& vibs,
                             Index a, Index b, Index max)
{
  for (auto& entry : vibs)
    swapAtomEntryFrames(entry.second.lx, a, b, max,
                        [](Index) { return Vector3::Zero(); });
}

// std::map<std::string, MatrixX>: one per-atom charge column per model.
// removeAtom() deliberately clears this map instead of reindexing it, since
// removing an atom invalidates any cached partial charges anyway.
void swapAtomEntry(std::map<std::string, MatrixX>& models, Index a, Index b,
                   Index max)
{
  using std::swap;
  for (auto& model : models) {
    if (static_cast<Index>(model.second.size()) > max)
      swap(model.second(static_cast<Eigen::Index>(a), 0),
           model.second(static_cast<Eigen::Index>(b), 0));
  }
}

// Constraints and scan coordinates both name up to four atoms by index, so
// both follow the same rule when those atoms move. @p reindex maps an old atom
// index to its new one, or to MaxIndex for an atom that is going away; an
// entry that loses an atom is dropped rather than shortened, since a torsion
// becoming an angle is a different thing than the one that was asked for.
// swapAtom() only relabels, so nothing is dropped there; removeAtom() does
// both.
template <typename Reindex>
bool losesAtom(const Constraint& entry, Reindex reindex)
{
  // An unused reference is MaxIndex before and after, so comparing against
  // the old value is what separates "was never set" from "just lost its
  // atom".
  return reindex(entry.aIndex()) == MaxIndex ||
         reindex(entry.bIndex()) == MaxIndex ||
         (reindex(entry.cIndex()) == MaxIndex && entry.cIndex() != MaxIndex) ||
         (reindex(entry.dIndex()) == MaxIndex && entry.dIndex() != MaxIndex);
}

template <typename Reindex>
void remapAtomReferences(std::vector<Constraint>& entries, Reindex reindex)
{
  for (auto it = entries.begin(); it != entries.end();) {
    if (losesAtom(*it, reindex)) {
      it = entries.erase(it);
      continue;
    }

    const Index a = reindex(it->aIndex());
    const Index b = reindex(it->bIndex());
    const Index c = reindex(it->cIndex());
    const Index d = reindex(it->dIndex());

    // set() keeps the force constant and re-infers only a type that was not
    // set explicitly, and that inference asks which references are MaxIndex --
    // which this cannot have changed.
    it->set(a, b, c, d, it->value());
    ++it;
  }
}

// The scan coordinates live in the property map rather than in a member, so
// they are read out, remapped by the same rule, and written back.
template <typename Reindex>
void remapScanCoordinates(Molecule& molecule, Reindex reindex)
{
  std::vector<Constraint> coordinates = molecule.scanCoordinates();
  if (coordinates.empty())
    return;

  remapAtomReferences(coordinates, reindex);
  molecule.setScanCoordinates(coordinates);
}

} // namespace

void Molecule::swapBond(Index a, Index b)
{
  // See swapEdgeIndices(): the callers are undo commands holding indices from
  // before the edit they reverse, so an index can name a bond that no longer
  // exists. The bond orders would be indexed out of bounds below.
  if (a >= bondCount() || b >= bondCount())
    return;

  // Allow Argument Dependent Lookup for swap
  using std::swap;

  m_graph.swapEdgeIndices(a, b);
  m_bondState.swapEntries(a, b);
}

void Molecule::swapAtom(Index a, Index b)
{
  // As in swapBond(): a stale index from an undo command must not reach the
  // atom-indexed arrays below.
  if (a >= atomCount() || b >= atomCount())
    return;

  Index max = a > b ? a : b;

  // Atom-indexed members -- see the comment above the helpers in the
  // anonymous namespace at the top of this file. Keep this list parallel
  // with removeAtom(), clearAtoms() and restoreAtomSnapshot(). m_atomState
  // holds the rest of the optional per-atom columns and handles them all in
  // one call. It reads m_atomicNumbers for the color fill, so it runs before
  // they are swapped.
  m_atomState.swapEntries(a, b, m_atomicNumbers);
  swapAtomEntry(m_positions3d, a, b, max,
                [](Index) { return Vector3::Zero(); });
  swapAtomEntry(m_forceVectors, a, b, max,
                [](Index) { return Vector3::Zero(); });
  swapAtomEntryFrames(m_coordinates3d, a, b, max,
                      [](Index) { return Vector3::Zero(); });
  swapAtomEntryFrames(m_velocities, a, b, max,
                      [](Index) { return Vector3::Zero(); });
  swapAtomEntryVibrations(m_vibrations, a, b, max);
  swapAtomEntry(m_partialCharges, a, b, max);

  // Allow Argument Dependent Lookup for swap
  using std::swap;
  swap(m_atomicNumbers[a], m_atomicNumbers[b]);
  m_graph.swapVertexIndices(a, b);
  ensureLayerInfo().layer.swapLayer(a, b);

  // Residues are not an atom-indexed member and so are reached by none of the
  // helpers above: the array is residue-indexed, and it is the Atom proxies
  // inside each residue's name map that carry an atom index. Left alone, a
  // residue's atom names go on pointing at indices that now hold different
  // atoms -- the residue silently adopts its neighbors.
  for (auto& residue : m_residues) {
    for (auto& entry : residue.m_atomNameMap) {
      const Index index = entry.second.index();
      if (index == a)
        entry.second = AtomType(entry.second.molecule(), b);
      else if (index == b)
        entry.second = AtomType(entry.second.molecule(), a);
    }
  }

  // Constraints are not atom-indexed either, but each names up to four atoms
  // by index. Unused references are MaxIndex, which never matches a real
  // atom, so they are left alone. Constraint::set() re-infers a cached type
  // that was not set explicitly, and that inference only asks which indices
  // are MaxIndex -- something a swap cannot change.
  auto reindex = [a, b](Index index) {
    if (index == a)
      return b;
    if (index == b)
      return a;
    return index;
  };
  remapAtomReferences(m_constraints, reindex);
  remapScanCoordinates(*this, reindex);

  // A basis set records which atom each basis function is centered on. Only
  // those recorded indices move: the basis functions keep their order, so
  // molecular orbital coefficients, which are indexed by basis function,
  // remain valid.
  if (m_basisSet != nullptr)
    basisSet()->swapAtomIndices(a, b);
}

Molecule::AtomArrayLengths Molecule::atomArrayLengths() const
{
  AtomArrayLengths lengths;
  lengths.positions = m_positions3d.size();
  lengths.forces = m_forceVectors.size();
  lengths.coordinates.reserve(m_coordinates3d.size());
  for (const auto& frame : m_coordinates3d)
    lengths.coordinates.push_back(frame.size());
  lengths.velocities.reserve(m_velocities.size());
  for (const auto& frame : m_velocities)
    lengths.velocities.push_back(frame.size());
  return lengths;
}

void Molecule::trimAtomArrays(const AtomArrayLengths& lengths)
{
  if (m_positions3d.size() > lengths.positions)
    m_positions3d.resize(lengths.positions);
  if (m_forceVectors.size() > lengths.forces)
    m_forceVectors.resize(lengths.forces);
  const size_t sets =
    std::min(m_coordinates3d.size(), lengths.coordinates.size());
  for (size_t i = 0; i < sets; ++i) {
    if (m_coordinates3d[i].size() > lengths.coordinates[i])
      m_coordinates3d[i].resize(lengths.coordinates[i]);
  }
  const size_t velocities =
    std::min(m_velocities.size(), lengths.velocities.size());
  for (size_t i = 0; i < velocities; ++i) {
    if (m_velocities[i].size() > lengths.velocities[i])
      m_velocities[i].resize(lengths.velocities[i]);
  }
}

bool Molecule::removeAtom(Index index)
{
  if (index >= atomCount())
    return false;

  // Atom-indexed members -- see the comment above the helpers in the
  // anonymous namespace at the top of this file. Keep this list parallel
  // with swapAtom(), clearAtoms() and restoreAtomSnapshot(). m_atomState
  // holds the rest of the optional per-atom columns and handles them all in
  // one call. These must all run before m_atomicNumbers (and therefore
  // atomCount()) is updated below; the color fill reads it.
  m_atomState.removeEntry(index, atomCount(), m_atomicNumbers);
  removeAtomEntry(m_positions3d, index, atomCount(),
                  [](Index) { return Vector3::Zero(); });
  removeAtomEntryFrames(m_coordinates3d, index, atomCount(),
                        [](Index) { return Vector3::Zero(); });

  // Constraints and scan coordinates name atoms by index without being
  // atom-indexed themselves, so neither the helpers above nor atomCount()
  // changing below reaches them, and both have to be handled while atomCount()
  // still describes the old molecule. The atom being removed is gone; the last
  // atom follows it into the hole that swap-and-pop leaves below, or whatever
  // named it would silently name the atom that lands there instead.
  const Index lastAtom = atomCount() - 1;
  auto follow = [index, lastAtom](Index atom) {
    if (atom == index)
      return MaxIndex;
    if (atom == lastAtom)
      return index;
    return atom;
  };

  remapAtomReferences(m_constraints, follow);
  remapScanCoordinates(*this, follow);

  // Residues name atoms by index through their proxies, so they get the same
  // treatment, with one difference: a residue that names the removed atom is
  // not left without it, it is removed (R14). removeResidue() keeps the order
  // of the others, so go from the back to keep the indices still to visit
  // valid. Then the last atom's proxies follow it into the hole.
  const auto& constResidues = std::as_const(m_residues);
  for (Index r = residueCount(); r > 0; --r) {
    if (constResidues[r - 1].hasAtomByIndex(index))
      removeResidue(r - 1);
  }
  if (lastAtom != index)
    moveResidueReferences(lastAtom, index);

  // Losing an atom makes this a different molecule, so anything calculated
  // from the old one goes rather than being reindexed. Contrast the members
  // above, which are either the structure itself or user state about it
  // (labels, colors, selection, frozen atoms) and do follow their atoms.
  //
  // swapAtom() reindexes instead, and is right to: swapping two indices
  // relabels the same structure rather than changing it.
  clearCalculatedResults();
  removeBonds(index);

  // before we remove, check if there's any other atom of this element
  // (e.g., we removed the last oxygen). Compare the clamped bits, so that a
  // different custom element still holding the shared bit is found.
  const unsigned char bitToRemove = elementBit(m_atomicNumbers[index]);
  bool foundAnother = false;
  // Scan from the back: removing atoms from there is otherwise quadratic.
  for (Index i = atomCount(); i > 0; --i) {
    if (i - 1 == index)
      continue;

    if (elementBit(m_atomicNumbers[i - 1]) == bitToRemove) {
      foundAnother = true;
      break; // we're done
    }
  }
  if (!foundAnother)
    m_elements.reset(bitToRemove);

  m_atomicNumbers.swapAndPop(index);
  m_graph.removeVertex(index);

  ensureLayerInfo().layer.removeAtom(index);

  return true;
}

void Molecule::moveResidueReferences(Index from, Index to)
{
  const auto& constResidues = std::as_const(m_residues);
  for (Index r = 0; r < residueCount(); ++r) {
    // Only a residue that names @p from is written to, so only that one
    // detaches from a copy that shares the array.
    if (!constResidues[r].hasAtomByIndex(from))
      continue;
    for (auto& entry : m_residues[r].m_atomNameMap) {
      if (entry.second.index() == from)
        entry.second = AtomType(entry.second.molecule(), to);
    }
  }
}

bool Molecule::removeAtom(const AtomType& atom_)
{
  return removeAtom(atom_.index());
}

AtomSnapshot Molecule::atomSnapshot(Index atomId) const
{
  AtomSnapshot snapshot;
  const Index count = atomCount();
  if (atomId >= count)
    return snapshot;

  snapshot.m_count = count;
  snapshot.m_atomId = atomId;
  snapshot.m_atomicNumber = m_atomicNumbers[atomId];
  snapshot.m_state = m_atomState.slice(atomId, count);

  // The three position arrays follow removeAtomEntry()'s rule: an array that
  // covers every atom is swap-and-popped, a different length that reaches the
  // atom has the entry overwritten by the fill, and one that does not reach it
  // is left alone.
  auto slicePositions = [atomId, count](const Array<Vector3>& values,
                                        Vector3& value) {
    using Removal = AtomSnapshot::PositionRemoval;
    if (values.size() == count) {
      value = values[atomId];
      return Removal::SwapAndPop;
    }
    if (atomId < values.size()) {
      value = values[atomId];
      return Removal::Overwritten;
    }
    return Removal::None;
  };
  snapshot.m_position.removal =
    slicePositions(m_positions3d, snapshot.m_position.value);
  snapshot.m_frameValues.resize(m_coordinates3d.size(), Vector3::Zero());
  snapshot.m_frameRemovals.reserve(m_coordinates3d.size());
  for (size_t i = 0; i < m_coordinates3d.size(); ++i) {
    snapshot.m_frameRemovals.push_back(
      slicePositions(m_coordinates3d[i], snapshot.m_frameValues[i]));
  }

  const Layer& atomLayers = layer();
  snapshot.m_layerCount = atomLayers.atomCount();
  snapshot.m_layer = atomLayers.getLayerID(atomId);
  snapshot.m_lastLayer = atomLayers.getLayerID(snapshot.m_layerCount - 1);

  // The same mapping removeAtom() applies to them.
  const Index lastAtom = count - 1;
  auto follow = [atomId, lastAtom](Index atom) {
    if (atom == atomId)
      return MaxIndex;
    if (atom == lastAtom)
      return atomId;
    return atom;
  };
  for (size_t i = 0; i < m_constraints.size(); ++i) {
    if (losesAtom(m_constraints[i], follow))
      snapshot.m_constraints.push_back({ i, m_constraints[i] });
  }
  const std::vector<Constraint> scanned = scanCoordinates();
  for (size_t i = 0; i < scanned.size(); ++i) {
    if (losesAtom(scanned[i], follow))
      snapshot.m_scanCoordinates.push_back({ i, scanned[i] });
  }

  // The residues go from the back, as removeAtom() removes them.
  for (Index r = residueCount(); r > 0; --r) {
    if (!m_residues[r - 1].hasAtomByIndex(atomId))
      continue;
    AtomSnapshot::DroppedResidue dropped;
    dropped.index = r - 1;
    dropped.residue = m_residues[r - 1];
    dropped.label = residueLabel(r - 1);
    dropped.properties = m_residueProperties.slice(r - 1, residueCount());
    snapshot.m_residues.push_back(std::move(dropped));
  }

  // removeAtom() removes the first of the atom's bonds until none is left. Each
  // removal moves the last bond into the hole, so the index of the next one
  // (and what is at it) depends on the removals before it. Run that on the
  // list of the atom's bonds and a copy of the bond columns, without touching
  // the graph: the same rules as Graph::removeEdge() and the columns'
  // removeEntry().
  std::vector<size_t> incident = m_graph.edges(atomId);
  if (!incident.empty()) {
    BondState scratch = m_bondState;
    // Where a bond that moved came from: current index -> index before any of
    // the removals.
    std::map<size_t, size_t> original;
    auto originalOf = [&original](size_t index) {
      const auto found = original.find(index);
      return found == original.end() ? index : found->second;
    };
    Index bonds = static_cast<Index>(m_graph.edgeCount());
    while (!incident.empty() && bonds > 0) {
      const size_t bondId = incident.front();
      if (bondId >= bonds)
        break; // the graph and the bond columns disagree; take what we have
      AtomSnapshot::DroppedBond dropped;
      dropped.id = static_cast<Index>(bondId);
      BondSnapshot& bond = dropped.bond;
      const auto pair = m_graph.endpoints(originalOf(bondId));
      bond.m_pair = std::make_pair(static_cast<Index>(pair.first),
                                   static_cast<Index>(pair.second));
      bond.m_state = scratch.slice(bondId, bonds);
      bond.m_count = bonds;
      snapshot.m_bonds.push_back(std::move(dropped));

      scratch.removeEntry(bondId, bonds);
      // The removed edge leaves the atom's own list by swap-and-pop too.
      incident.front() = incident.back();
      incident.pop_back();
      const size_t lastBond = bonds - 1;
      if (bondId != lastBond) {
        for (auto& entry : incident) {
          if (entry == lastBond)
            entry = bondId;
        }
        original[bondId] = originalOf(lastBond);
      }
      --bonds;
    }
  }

  return snapshot;
}

bool Molecule::restoreAtomSnapshot(Index atomId, const AtomSnapshot& snapshot)
{
  // Every saved entry belongs at the index the snapshot was taken at; restored
  // anywhere else, each would land in the wrong slot.
  if (snapshot.isEmpty() || snapshot.m_count != atomCount() + 1 ||
      atomId != snapshot.m_atomId)
    return false;

  const Index count = snapshot.m_count;
  const Index lastAtom = count - 1;

  // Everything is checked before anything is changed. The layer array is
  // swap-and-popped within its own length, which is not always the atom count.
  Layer& atomLayers = layer();
  const Index layerCount = snapshot.m_layerCount;
  const bool layerTouched = atomId < layerCount;
  if (atomLayers.atomCount() != (layerTouched ? layerCount - 1 : layerCount))
    return false;

  // The bonds go back in the opposite order to their removal, each into the
  // state the one after it left.
  Index bonds = bondCount();
  for (auto it = snapshot.m_bonds.rbegin(); it != snapshot.m_bonds.rend();
       ++it) {
    const BondSnapshot& bond = it->bond;
    if (bond.isEmpty() || bond.m_count != bonds + 1 ||
        bond.m_pair.first >= count || bond.m_pair.second >= count ||
        bond.m_pair.first == bond.m_pair.second)
      return false;
    ++bonds;
  }

  // The reverse of the removal, last step first.
  if (layerTouched) {
    if (atomId != layerCount - 1)
      atomLayers.addAtom(snapshot.m_lastLayer, layerCount - 1);
    atomLayers.addAtom(snapshot.m_layer, atomId);
  }

  if (atomId == lastAtom) {
    m_atomicNumbers.push_back(snapshot.m_atomicNumber);
  } else {
    m_atomicNumbers.push_back(m_atomicNumbers[atomId]);
    m_atomicNumbers[atomId] = snapshot.m_atomicNumber;
  }
  m_elements.set(elementBit(snapshot.m_atomicNumber));

  // The new vertex is at the end with no edges; the atom that took atomId's
  // place goes back to the end, as removeVertex() moved it.
  m_graph.addVertex();
  if (atomId != lastAtom)
    m_graph.swapVertexIndices(atomId, lastAtom);

  for (auto it = snapshot.m_bonds.rbegin(); it != snapshot.m_bonds.rend();
       ++it) {
    // Checked above, and none of them can be a duplicate: the atom has no
    // bonds yet and every one of these joins it to a different atom.
    restoreBondSnapshot(it->id, it->bond);
  }

  // Everything below is the atom's and the user's state, in the reverse of
  // the order removeAtom() takes it. The residues that named the last atom
  // were repointed at atomId; they go back, and the same goes for the
  // constraints and scan coordinates.
  if (atomId != lastAtom) {
    auto unfollow = [atomId, lastAtom](Index atom) {
      return atom == atomId ? lastAtom : atom;
    };
    moveResidueReferences(atomId, lastAtom);
    remapAtomReferences(m_constraints, unfollow);
    remapScanCoordinates(*this, unfollow);
  }
  // Removed from the back, so back in from the front.
  for (auto it = snapshot.m_residues.rbegin(); it != snapshot.m_residues.rend();
       ++it)
    insertResidue(it->index, it->residue, it->label, it->properties);

  for (const auto& dropped : snapshot.m_constraints) {
    const size_t position = std::min(dropped.position, m_constraints.size());
    m_constraints.insert(m_constraints.begin() + position, dropped.constraint);
  }
  if (!snapshot.m_scanCoordinates.empty()) {
    std::vector<Constraint> coordinates = scanCoordinates();
    for (const auto& dropped : snapshot.m_scanCoordinates) {
      const size_t position = std::min(dropped.position, coordinates.size());
      coordinates.insert(coordinates.begin() + position, dropped.constraint);
    }
    setScanCoordinates(coordinates);
  }

  // The position arrays, as Column::restore() does for the columns. After a
  // swap-and-pop, the last atom's position is the one at atomId (unless the
  // atom was the last), and it goes back to the end.
  auto restorePositions = [atomId,
                           count](Array<Vector3>& values, const Vector3& value,
                                  AtomSnapshot::PositionRemoval removal) {
    using Removal = AtomSnapshot::PositionRemoval;
    if (removal == Removal::SwapAndPop) {
      if (values.size() != count - 1)
        return;
      if (atomId == count - 1) {
        values.push_back(value);
      } else {
        values.push_back(values[atomId]);
        values[atomId] = value;
      }
    } else if (removal == Removal::Overwritten && atomId < values.size()) {
      values[atomId] = value;
    }
  };
  restorePositions(m_positions3d, snapshot.m_position.value,
                   snapshot.m_position.removal);
  const size_t frames =
    std::min(m_coordinates3d.size(), snapshot.m_frameRemovals.size());
  for (size_t i = 0; i < frames; ++i) {
    restorePositions(m_coordinates3d[i], snapshot.m_frameValues[i],
                     snapshot.m_frameRemovals[i]);
  }

  m_atomState.restore(atomId, snapshot.m_state, count, m_atomicNumbers);

  // Same reason as in addAtom(): the results are not about this structure.
  clearCalculatedResults();
  return true;
}

BondSnapshot Molecule::bondSnapshot(Index bondId) const
{
  BondSnapshot snapshot;
  if (bondId >= bondCount())
    return snapshot;

  const auto pair = m_graph.endpoints(bondId);
  snapshot.m_pair = std::make_pair(static_cast<Index>(pair.first),
                                   static_cast<Index>(pair.second));
  snapshot.m_state = m_bondState.slice(bondId, bondCount());
  snapshot.m_count = bondCount();
  return snapshot;
}

bool Molecule::restoreBondSnapshot(Index bondId, const BondSnapshot& snapshot)
{
  if (snapshot.isEmpty() || snapshot.m_count != bondCount() + 1 ||
      bondId >= snapshot.m_count)
    return false;

  const Index a = snapshot.m_pair.first;
  const Index b = snapshot.m_pair.second;
  if (a >= atomCount() || b >= atomCount() || a == b || bond(a, b).isValid())
    return false;

  // The edge goes in at the end, the columns take their entries back as
  // removeEntry() left them, and then the edge moves into place: the bond that
  // the removal moved into bondId goes back to the end.
  m_graph.addEdge(a, b);
  m_bondState.restore(bondId, snapshot.m_state, snapshot.m_count);
  if (bondId != snapshot.m_count - 1)
    m_graph.swapEdgeIndices(bondId, snapshot.m_count - 1);

  // As in addBond(): the charges depend on the bonds. Nothing else a removal
  // discards is brought back.
  m_partialCharges.clear();
  return true;
}

void Molecule::clearAtoms()
{
  // Atom-indexed members -- see the comment above the helpers in the
  // anonymous namespace at the top of this file. Keep this list parallel
  // with swapAtom(), removeAtom() and restoreAtomSnapshot().
  m_atomState.clear();
  m_positions3d.clear();
  m_forceVectors.clear();
  m_coordinates3d.clear();

  // With no atoms left there is nothing for any calculated result to be about,
  // nor for a scan coordinate to name.
  clearCalculatedResults();
  m_constraints.clear();
  setScanCoordinates({});

  m_atomicNumbers.clear();
  m_bondState.clear();
  m_residueLabels.clear();
  m_graph.clear();
  m_residues.clear();
  m_residueProperties.clear();
  m_conformerProperties.clear();
  m_timesteps.clear();
  ensureLayerInfo().layer.clear();
  m_elements.reset();
}

Molecule::AtomType Molecule::atom(Index index) const
{
  // Not assert(): NDEBUG removes it, and callers such as the Python bindings
  // can pass any index. Return an invalid proxy instead.
  if (index >= atomCount())
    return AtomType();
  return AtomType(const_cast<Molecule*>(this), index);
}

Molecule::BondType Molecule::addBond(Index atom1, Index atom2,
                                     unsigned char order)
{
  // See bond(): a released build has no assert, so refuse the bond rather
  // than corrupting the graph. An atom bonded to itself is refused as well:
  // the graph has no self-edges, and setBondPair(), RWMolecule::addBond() and
  // restoreBondSnapshot() all refuse one.
  if (atom1 >= m_atomicNumbers.size() || atom2 >= m_atomicNumbers.size() ||
      atom1 == atom2)
    return BondType();
  Index index = bond(atom1, atom2).index();
  if (index >= bondCount()) {
    m_graph.addEdge(atom1, atom2);
    // Not bondCount(): it asserts the graph and the orders agree, and the
    // edge is already in the graph while its order is not.
    m_bondState.addEntry(m_graph.edgeCount(), order);
    index = static_cast<Index>(m_graph.edgeCount() - 1);
  } else {
    m_bondState.orders.array()[index] = order;
  }
  // Any existing charges are invalidated, but deliberately *not*
  // clearCalculatedResults(): perceiveBondsSimple() adds bonds one at a time,
  // and the player tool re-perceives connectivity on every animation frame
  // when dynamic bonding is on (see clearBonds()).
  m_partialCharges.clear();
  return BondType(this, index);
}

Molecule::BondType Molecule::addBond(const AtomType& a, const AtomType& b,
                                     unsigned char order)
{
  assert(a.isValid() && a.molecule() == this);
  assert(b.isValid() && b.molecule() == this);

  return addBond(a.index(), b.index(), order);
}

size_t calcNlogN(size_t n)
{
  size_t aproxLog = 1;
  auto aux = static_cast<float>(n);
  while (aux > 2.0f) {
    aux /= 2.0f;
    ++aproxLog;
  }
  return n * aproxLog;
}

void Molecule::clearCalculatedResults()
{
  m_partialCharges.clear();
  m_forceVectors.clear();
  // Not m_velocities.clear(): the mean speeds and temperatures derived from
  // them are properties of their own, and have to go at the same time.
  clearVelocities();
  m_vibrations.clear();
  m_spectra.clear();
}

bool Molecule::removeBond(Index index)
{
  if (index >= bondCount())
    return false;
  // Every per-bond column has to go before m_graph.removeEdge() changes
  // bondCount().
  m_bondState.removeEntry(index, bondCount());
  m_graph.removeEdge(index);
  // Connectivity is part of what was calculated from, so a bond going away
  // invalidates the results just as an atom going away does.
  clearCalculatedResults();
  return true;
}

bool Molecule::removeBond(const BondType& bond_)
{
  return removeBond(bond_.index());
}

bool Molecule::removeBond(Index a, Index b)
{
  return removeBond(bond(a, b).index());
}

bool Molecule::removeBond(const AtomType& a, const AtomType& b)
{
  return removeBond(bond(a, b).index());
}

void Molecule::clearBonds()
{
  m_bondState.clear();
  m_graph.removeEdges();
  m_graph.setSize(atomCount());

  // Deliberately *not* clearCalculatedResults(), unlike removeBond(). This is
  // used as "re-perceive connectivity" rather than as a structural edit: the
  // player tool calls it with perceiveBondsSimple() on every animation frame
  // when dynamic bonding is on, so dropping the vibrations here would destroy
  // the normal modes being animated. Partial charges are cleared because they
  // depend directly on bond orders and are cheap to recompute.
  m_partialCharges.clear();
}

Molecule::BondType Molecule::bond(Index index) const
{
  // See atom(): refuse an out-of-range index rather than build a proxy that
  // reads past the end of the bond arrays.
  if (index >= bondCount())
    return BondType();

  return BondType(const_cast<Molecule*>(this), index);
}

Molecule::BondType Molecule::bond(const AtomType& a, const AtomType& b) const
{
  assert(a.isValid() && a.molecule() == this);
  assert(b.isValid() && b.molecule() == this);

  return bond(a.index(), b.index());
}

Molecule::BondType Molecule::bond(Index atomId1, Index atomId2) const
{
  // Not assert(): NDEBUG removes it, and an out-of-range index from a file
  // reader then indexes the graph's edge map out of bounds instead.
  // No atom is bonded to itself, and the search below would otherwise answer
  // with any bond of atomId1, since every one of them has it as an endpoint.
  if (atomId1 >= atomCount() || atomId2 >= atomCount() || atomId1 == atomId2)
    return BondType();

  const std::vector<Index>& edgeIndices = m_graph.edges(atomId1);
  for (unsigned long index : edgeIndices) {
    const std::pair<Index, Index>& pair = m_graph.endpoints(index);
    if (pair.first == atomId2 || pair.second == atomId2)
      return BondType(const_cast<Molecule*>(this), index);
  }
  return BondType();
}

Array<Molecule::BondType> Molecule::bonds(const AtomType& a)
{
  if (!a.isValid())
    return Array<BondType>();

  return bonds(a.index());
}

Array<Molecule::BondType> Molecule::bonds(Index a) const
{
  Array<BondType> atomBonds;
  if (a < atomCount()) {
    const std::vector<Index>& edgeIndices = m_graph.edges(a);
    for (unsigned long index : edgeIndices) {
      if (m_graph.endpoints(index).first == a ||
          m_graph.endpoints(index).second == a) {
        // work around to consult bonds without breaking constantness
        atomBonds.push_back(BondType(const_cast<Molecule*>(this), index));
      }
    }
  }

  std::sort(atomBonds.begin(), atomBonds.end(),
            [](const BondType& ba, const BondType& bb) {
              return ba.index() < bb.index();
            });
  return atomBonds;
}

Array<Molecule::BondType> Molecule::bonds(Index a)
{
  Array<BondType> atomBonds;
  if (a < atomCount()) {
    const std::vector<Index>& edgeIndices = m_graph.edges(a);
    for (unsigned long index : edgeIndices) {
      auto bond = bondPair(index);
      if (bond.first == a || bond.second == a)
        atomBonds.push_back(BondType(this, index));
    }
  }

  std::sort(atomBonds.begin(), atomBonds.end(),
            [](BondType& ba, BondType& bb) { return ba.index() < bb.index(); });
  return atomBonds;
}

Mesh* Molecule::addMesh()
{
  m_meshes.push_back(std::make_shared<Mesh>());
  return m_meshes.back().get();
}

Mesh* Molecule::addMesh(std::unique_ptr<Mesh> mesh)
{
  if (!mesh)
    return nullptr;
  m_meshes.push_back(std::shared_ptr<Mesh>(std::move(mesh)));
  return m_meshes.back().get();
}

bool Molecule::setMesh(Index index, std::unique_ptr<Mesh> mesh)
{
  if (!mesh || index >= static_cast<Index>(m_meshes.size()))
    return false;
  m_meshes[index] = std::shared_ptr<Mesh>(std::move(mesh));
  return true;
}

Mesh* Molecule::detachMesh(Index index)
{
  if (index >= static_cast<Index>(m_meshes.size()))
    return nullptr;
  auto& slot = m_meshes[index];
  if (slot.use_count() > 1)
    slot = std::make_shared<Mesh>(*slot);
  return slot.get();
}

Cube* Molecule::detachCube(Index index)
{
  if (index >= static_cast<Index>(m_cubes.size()))
    return nullptr;
  auto& slot = m_cubes[index];
  if (slot.use_count() > 1)
    slot = std::make_shared<Cube>(*slot);
  return slot.get();
}

Mesh* Molecule::mesh(Index index)
{
  return detachMesh(index);
}

const Mesh* Molecule::mesh(Index index) const
{
  if (index < static_cast<Index>(m_meshes.size()))
    return m_meshes[index].get();
  else
    return nullptr;
}

std::shared_ptr<const Mesh> Molecule::sharedMesh(Index index) const
{
  if (index < static_cast<Index>(m_meshes.size()))
    return m_meshes[index];
  return nullptr;
}

void Molecule::clearMeshes()
{
  m_meshes.clear();
}

Cube* Molecule::addCube()
{
  m_cubes.push_back(std::make_shared<Cube>());
  return m_cubes.back().get();
}

Cube* Molecule::addCube(std::unique_ptr<Cube> cube)
{
  if (!cube)
    return nullptr;
  m_cubes.push_back(std::shared_ptr<Cube>(std::move(cube)));
  return m_cubes.back().get();
}

bool Molecule::setCube(Index index, std::unique_ptr<Cube> cube)
{
  if (!cube || index >= static_cast<Index>(m_cubes.size()))
    return false;
  m_cubes[index] = std::shared_ptr<Cube>(std::move(cube));
  return true;
}

std::vector<Cube*> Molecule::cubes()
{
  std::vector<Cube*> result;
  result.reserve(m_cubes.size());
  for (Index i = 0; i < static_cast<Index>(m_cubes.size()); ++i)
    result.push_back(detachCube(i));
  return result;
}

std::vector<const Cube*> Molecule::cubes() const
{
  std::vector<const Cube*> result;
  result.reserve(m_cubes.size());
  for (const auto& c : m_cubes)
    result.push_back(c.get());
  return result;
}

Cube* Molecule::cube(Index index)
{
  return detachCube(index);
}

const Cube* Molecule::cube(Index index) const
{
  if (index < static_cast<Index>(m_cubes.size()))
    return m_cubes[index].get();
  else
    return nullptr;
}

std::shared_ptr<const Cube> Molecule::sharedCube(Index index) const
{
  if (index < static_cast<Index>(m_cubes.size()))
    return m_cubes[index];
  return nullptr;
}

void Molecule::clearCubes()
{
  m_cubes.clear();
  m_activeCubeIndex = 0;
}

bool Molecule::setActiveCubeIndex(Index index)
{
  if (index < static_cast<Index>(m_cubes.size())) {
    m_activeCubeIndex = index;
    return true;
  }
  return false;
}

Cube* Molecule::activeCube()
{
  if (m_activeCubeIndex < static_cast<Index>(m_cubes.size()))
    return detachCube(m_activeCubeIndex);
  else if (!m_cubes.empty())
    return detachCube(0);
  return nullptr;
}

const Cube* Molecule::activeCube() const
{
  if (m_activeCubeIndex < static_cast<Index>(m_cubes.size()))
    return m_cubes[m_activeCubeIndex].get();
  else if (!m_cubes.empty())
    return m_cubes[0].get();
  return nullptr;
}

std::string Molecule::formula(const std::string& delimiter, int over) const
{
  // A map of element symbols (including isotopes) to their quantity.
  std::map<std::string, size_t> componentsCount = formulaComposition();

  std::stringstream result;
  std::map<std::string, size_t>::iterator iter;

  // Carbons first
  iter = componentsCount.find("C");
  if (iter != componentsCount.end()) {
    result << "C";
    if (iter->second > static_cast<size_t>(over))
      result << delimiter << iter->second;
    componentsCount.erase(iter);

    // If carbon is present, hydrogens are next (including D and T).
    iter = componentsCount.find("H");
    if (iter != componentsCount.end()) {
      result << delimiter << "H";
      if (iter->second > static_cast<size_t>(over))
        result << delimiter << iter->second;
      componentsCount.erase(iter);
    }
    iter = componentsCount.find("D");
    if (iter != componentsCount.end()) {
      result << delimiter << "D";
      if (iter->second > static_cast<size_t>(over))
        result << delimiter << iter->second;
      componentsCount.erase(iter);
    }
    iter = componentsCount.find("T");
    if (iter != componentsCount.end()) {
      result << delimiter << "T";
      if (iter->second > static_cast<size_t>(over))
        result << delimiter << iter->second;
      componentsCount.erase(iter);
    }
  }

  // The rest (alphabetically, since std::map<std::string> sorts by key):
  iter = componentsCount.begin();
  while (iter != componentsCount.end()) {
    result << delimiter << iter->first;
    if (iter->second > static_cast<size_t>(over))
      result << delimiter << iter->second;
    ++iter;
  }

  return result.str();
}

void Molecule::setBasisSet(BasisSet* basis)
{
  if (basis == m_basisSet.get())
    return;
  m_basisSet.reset(basis);
}

BasisSet* Molecule::basisSet()
{
  if (m_basisSet == nullptr)
    return nullptr;
  if (m_basisSet.use_count() > 1)
    m_basisSet.reset(m_basisSet->clone());
  // Even a sole owner may still point back at the molecule it was copied,
  // assigned or moved from, which may be gone by now.
  m_basisSet->setMolecule(this);
  return m_basisSet.get();
}

std::shared_ptr<const BasisSet> Molecule::sharedBasisSet() const
{
  return m_basisSet;
}

void Molecule::setUnitCell(UnitCell* uc)
{
  if (uc != m_unitCell.get())
    m_unitCell.reset(uc);
}

double Molecule::mass() const
{
  double m(0.0);
  for (Index i = 0; i < atomCount(); ++i) {
    if (isotope(i) > 0)
      m += Elements::isotopeMass(m_atomicNumbers[i], isotope(i));
    else
      m += Elements::mass(m_atomicNumbers[i]);
  }
  return m;
}

double Molecule::monoisotopicMass() const
{
  double m(0.0);
  for (Index i = 0; i < atomCount(); ++i)
    // default will be the most common isotope
    m += Elements::isotopeMass(m_atomicNumbers[i], isotope(i));
  return m;
}

Vector3 Molecule::centerOfGeometry() const
{
  Vector3 center(0.0, 0.0, 0.0);
  if (atomCount() == 0)
    return center;
  for (Index i = 0; i < atomCount(); ++i)
    center += atom(i).position3d();
  return center / static_cast<Real>(atomCount());
}

Vector3 Molecule::centerOfMass() const
{
  Vector3 center(0.0, 0.0, 0.0);
  Real totalMass = 0.0;
  for (Index i = 0; i < atomCount(); ++i) {
    AtomType curr_atom = atom(i);
    auto mass = Elements::mass(m_atomicNumbers[i]);
    if (isotope(i) > 0)
      mass = Elements::isotopeMass(m_atomicNumbers[i], isotope(i));

    center += (curr_atom.position3d() * mass);
    totalMass += mass;
  }
  // No mass at all (no atoms, or only dummy atoms): fall back to the
  // geometric center, which is zero for an empty molecule.
  if (!(totalMass > 0.0))
    return centerOfGeometry();
  center /= totalMass;
  return center;
}

double Molecule::radius() const
{
  // The largest distance of any atom center from the center of geometry.
  double radius = 0.0;
  if (atomCount() > 0) {
    const Vector3 center = centerOfGeometry();
    for (Index i = 0; i < atomCount(); ++i)
      radius = std::max(radius, (atom(i).position3d() - center).norm());
  }
  return radius;
}

std::pair<Vector3, Vector3> Molecule::bestFitPlane() const
{
  return bestFitPlane(atomPositions3d());
}

std::pair<Vector3, Vector3> Molecule::bestFitPlane(const Array<Vector3>& pos)
{
  // copy coordinates to matrix in Eigen format
  size_t num_atoms = pos.size();

  // A plane is not determined by fewer than three points. Return the
  // centroid with an arbitrary (but perpendicular, where possible) normal.
  if (num_atoms < 3) {
    Vector3 centroid = Vector3::Zero();
    for (size_t i = 0; i < num_atoms; ++i)
      centroid += pos[i];
    if (num_atoms > 0)
      centroid /= static_cast<Real>(num_atoms);

    Vector3 normal = Vector3::UnitZ();
    if (num_atoms == 2) {
      const Vector3 axis = pos[1] - pos[0];
      if (axis.norm() > 1.0e-10) {
        // Cross with the Cartesian axis least aligned with the bond.
        Index least = 0;
        axis.cwiseAbs().minCoeff(&least);
        const Vector3 perp = axis.cross(Vector3::Unit(least));
        if (perp.norm() > 1.0e-10)
          normal = perp.normalized();
      }
    }
    return std::make_pair(centroid, normal);
  }
  Eigen::Matrix<Vector3::Scalar, Eigen::Dynamic, Eigen::Dynamic> coord(
    3, num_atoms);
  for (size_t i = 0; i < num_atoms; ++i) {
    coord.col(i) = pos[i];
  }

  // calculate centroid
  Vector3 centroid = coord.rowwise().mean();

  // subtract centroid
  coord.colwise() -= centroid;

  // we only need the left-singular matrix
  Eigen::JacobiSVD<MatrixX> svd(coord,
                                Eigen::ComputeThinU | Eigen::ComputeThinV);
  Vector3 plane_normal = svd.matrixU().rightCols<1>();

  return std::make_pair(centroid, plane_normal);
}

namespace {

// The active conformer index as a map key. m_coordinate3dIndex is only
// negative if something has set it out of range; treat that as conformer 0
// rather than wrapping to a huge key.
size_t vibrationKey(int coordinateIndex)
{
  return coordinateIndex > 0 ? static_cast<size_t>(coordinateIndex) : 0;
}

} // namespace

Array<double> Molecule::vibrationFrequencies() const
{
  return vibrationFrequencies(vibrationKey(m_coordinate3dIndex));
}

void Molecule::setVibrationFrequencies(const Array<double>& freq)
{
  setVibrationFrequencies(freq, vibrationKey(m_coordinate3dIndex));
}

Array<double> Molecule::vibrationIRIntensities() const
{
  return vibrationIRIntensities(vibrationKey(m_coordinate3dIndex));
}

void Molecule::setVibrationIRIntensities(const Array<double>& intensities)
{
  setVibrationIRIntensities(intensities, vibrationKey(m_coordinate3dIndex));
}

Array<double> Molecule::vibrationRamanIntensities() const
{
  return vibrationRamanIntensities(vibrationKey(m_coordinate3dIndex));
}

void Molecule::setVibrationRamanIntensities(const Array<double>& intensities)
{
  setVibrationRamanIntensities(intensities, vibrationKey(m_coordinate3dIndex));
}

Array<Vector3> Molecule::vibrationLx(int mode) const
{
  return vibrationLx(mode, vibrationKey(m_coordinate3dIndex));
}

void Molecule::setVibrationLx(const Array<Array<Vector3>>& lx)
{
  setVibrationLx(lx, vibrationKey(m_coordinate3dIndex));
}

const Molecule::VibrationData* Molecule::vibrationData(
  size_t conformerIndex) const
{
  auto match = m_vibrations.find(conformerIndex);
  return match == m_vibrations.end() ? nullptr : &match->second;
}

void Molecule::setVibrationData(const VibrationData& data,
                                size_t conformerIndex)
{
  m_vibrations[conformerIndex] = data;
}

Array<double> Molecule::vibrationFrequencies(size_t conformerIndex) const
{
  const VibrationData* data = vibrationData(conformerIndex);
  return data ? data->frequencies : Array<double>();
}

void Molecule::setVibrationFrequencies(const Array<double>& freq,
                                       size_t conformerIndex)
{
  m_vibrations[conformerIndex].frequencies = freq;
}

Array<double> Molecule::vibrationIRIntensities(size_t conformerIndex) const
{
  const VibrationData* data = vibrationData(conformerIndex);
  return data ? data->irIntensities : Array<double>();
}

void Molecule::setVibrationIRIntensities(const Array<double>& intensities,
                                         size_t conformerIndex)
{
  m_vibrations[conformerIndex].irIntensities = intensities;
}

Array<double> Molecule::vibrationRamanIntensities(size_t conformerIndex) const
{
  const VibrationData* data = vibrationData(conformerIndex);
  return data ? data->ramanIntensities : Array<double>();
}

void Molecule::setVibrationRamanIntensities(const Array<double>& intensities,
                                            size_t conformerIndex)
{
  m_vibrations[conformerIndex].ramanIntensities = intensities;
}

Array<Vector3> Molecule::vibrationLx(int mode, size_t conformerIndex) const
{
  const VibrationData* data = vibrationData(conformerIndex);
  if (data == nullptr || mode < 0 || mode >= static_cast<int>(data->lx.size()))
    return Array<Vector3>();
  return data->lx[mode];
}

void Molecule::setVibrationLx(const Array<Array<Vector3>>& lx,
                              size_t conformerIndex)
{
  m_vibrations[conformerIndex].lx = lx;
}

bool Molecule::hasVibrations(size_t conformerIndex) const
{
  const VibrationData* data = vibrationData(conformerIndex);
  return data != nullptr && !data->isEmpty();
}

bool Molecule::hasVibrations() const
{
  return hasVibrations(vibrationKey(m_coordinate3dIndex));
}

bool Molecule::hasAnyVibrations() const
{
  return std::any_of(m_vibrations.begin(), m_vibrations.end(),
                     [](const auto& entry) { return !entry.second.isEmpty(); });
}

size_t Molecule::vibrationConformerCount() const
{
  return vibrationConformers().size();
}

Array<size_t> Molecule::vibrationConformers() const
{
  Array<size_t> indices;
  // std::map iterates in increasing key order.
  for (const auto& entry : m_vibrations) {
    if (!entry.second.isEmpty())
      indices.push_back(entry.first);
  }
  return indices;
}

void Molecule::clearVibrations()
{
  m_vibrations.clear();
}

namespace {

/** The ceiling on any bond order that perception will assign. */
constexpr unsigned char MaxPerceivedOrder = 3;

bool isHalogen(unsigned char atomicNumber)
{
  return atomicNumber == 9 || atomicNumber == 17 || atomicNumber == 35 ||
         atomicNumber == 53 || atomicNumber == 85;
}

/**
 * The highest bond order perception may give a bond between two elements.
 *
 * TODO(review): chemistry. Hydrogen and the halogens are held to single
 * bonds. That forbids real but rare cases (the higher-valent halogen oxides,
 * for instance, which are written with double bonds in some conventions) and
 * is what stops a heavy-atom-only structure from being handed a bond order
 * of 4 by pushing all of its missing valence onto one bond.
 */
unsigned char maxBondOrder(unsigned char atomicNumber1,
                           unsigned char atomicNumber2)
{
  if (atomicNumber1 == 1 || atomicNumber2 == 1 || isHalogen(atomicNumber1) ||
      isHalogen(atomicNumber2))
    return 1;
  return MaxPerceivedOrder;
}

struct GeometricPreference
{
  unsigned char preferred; //!< Extra order to try first (order - 1).
  double score;            //!< cost(1) - cost(2): how double the bond looks.
};

/**
 * cost(k) is how far the measured length @a distance is from the ideal
 * length of an order-k bond between the two elements, for k = 1 to
 * capacity + 1. The order with the lowest cost (the lowest k of equals) is
 * the one tried first. The bonds whose cost falls most on going from single
 * to double are branched on first (score = cost(1) - cost(2)).
 *
 * Ideal lengths come from AtomUtilities::idealBondLength()
 * Nothing here is about periodic images, so a bond across a cell
 * boundary is measured the long way round. The first valid assignment
 * found is kept; no attempt is made to find the one with the lowest
 * total cost. (TODO)
 */
GeometricPreference geometricPreference(Real distance,
                                        unsigned char atomicNumber1,
                                        unsigned char atomicNumber2,
                                        unsigned char capacity)
{
  unsigned char bestOrder = 1;
  Real bestCost = 0.0;
  Real costSingle = 0.0;
  Real costDouble = 0.0;
  for (unsigned char order = 1; order <= capacity + 1; ++order) {
    const Real cost =
      std::abs(distance - AtomUtilities::idealBondLength(atomicNumber1,
                                                         atomicNumber2, order));
    if (order == 1)
      costSingle = cost;
    if (order == 2)
      costDouble = cost;
    if (order == 1 || cost < bestCost) {
      bestOrder = order;
      bestCost = cost;
    }
  }
  return { static_cast<unsigned char>(bestOrder - 1), costSingle - costDouble };
}

/**
 * Neighbors of a two-coordinate atom that make a smaller angle than this are
 * bent (sp2 or sp3), and cannot be linear (sp) as two double bonds require.
 */
constexpr Real MaxBentAngleDegrees = 150.0;

/** Worded like kekulizeFailureMessage(). */
std::string bondOrderFailureMessage(Index culprit, std::size_t failedAtoms,
                                    bool oddUnsaturation)
{
  if (oddUnsaturation) {
    return "Could not perceive bond orders: an odd number of unpaired "
           "valences remains in a connected group of atoms, so no "
           "arrangement of bonds can satisfy it (a radical or charged site "
           "is likely), leaving " +
           std::to_string(failedAtoms) +
           (failedAtoms == 1 ? " atom" : " atoms") + " unsatisfied.";
  }
  std::string message =
    "Could not perceive bond orders: no valid arrangement of multiple bonds "
    "exists";
  // MaxIndex means the search ran out of steps rather than hitting one atom.
  if (culprit != MaxIndex)
    message += " that satisfies atom " + std::to_string(culprit);
  else
    message += " that the search could find within its step limit";
  message += ", leaving " + std::to_string(failedAtoms) +
             (failedAtoms == 1 ? " atom" : " atoms") + " unsatisfied.";
  return message;
}

} // namespace

BondOrderResult Molecule::perceiveBondOrders(const BondOrderOptions& options)
{
  BondOrderResult result;
  const Index atoms = atomCount();
  const Index bondTotal = bondCount();
  if (atoms < 2 || bondTotal == 0)
    return result;

  const bool haveGeometry =
    options.useGeometry && m_positions3d.size() == atoms;

  // Step 1: the unsaturation of every atom. The order sum handed to
  // atomValence() is a sum of bond orders and not a bond count, as in
  // kekulize(): it is what selects among the valences an element has (the
  // 3 or 5 of nitrogen, the 2, 4 or 6 of sulfur).
  //
  // For now: Metals are skipped (unsaturation 0, never a
  // candidate), and a bond to a metal is left out of the order sum of the
  // atom on the other end, so that a ligand is judged as if it were free: the
  // nitrogen of pyridine bound to Zn has a sum of 2 and a target of 3, and
  // comes out aromatic, while the N-Zn bond stays single. Dative bonds and
  // metal-ligand multiple bonds (carbonyls, carbenes) are therefore never
  // perceived. (TODO)
  //
  // An atom whose bonds all go to metals (chloride on PtCl4,
  // or the terminal ligand atoms of a simple complex) has no
  // non-metal bond to take valence from. It gets unsaturation 0 and is never
  // a failure. An atom with both kinds of bond is still held to its full
  // valence from its non-metal bonds. An atom with no bonds at all is not
  // covered by this rule, and fails if its element wants any valence.
  std::vector<char> metal(atoms, 0);
  for (Index atom = 0; atom < atoms; ++atom)
    metal[atom] = Elements::isMetal(m_atomicNumbers[atom]) ? 1 : 0;

  std::vector<unsigned int> orderSum(atoms, 0);
  // Read-only until step 4, which takes its own mutable reference.
  const Array<unsigned char>& orders = bondOrders();
  std::vector<char> hasMetalBond(atoms, 0);
  std::vector<char> hasNonMetalBond(atoms, 0);
  for (Index bond = 0; bond < bondTotal; ++bond) {
    const Index a = m_graph.endpoints(bond).first;
    const Index b = m_graph.endpoints(bond).second;
    if (metal[a] || metal[b]) {
      hasMetalBond[a] = 1;
      hasMetalBond[b] = 1;
      continue;
    }
    hasNonMetalBond[a] = 1;
    hasNonMetalBond[b] = 1;
    orderSum[a] += orders[bond];
    orderSum[b] += orders[bond];
  }

  BondOrderProblem problem;
  problem.demand.assign(atoms, 0);
  // Check to see if we have a demand for increased bond orders
  bool anyDemand = false;
  for (Index atom = 0; atom < atoms; ++atom) {
    // skip metals
    if (metal[atom])
      continue;
    if (hasMetalBond[atom] && !hasNonMetalBond[atom])
      continue; // Bonded only to metals: satisfied.

    const unsigned int target =
      atomValence(m_atomicNumbers[atom], formalCharge(atom), orderSum[atom]);
    // An overbonded atom has no room left: zero
    const unsigned int unsaturation =
      target > orderSum[atom] ? target - orderSum[atom] : 0;

    // If we have unsaturation, there's a demand (i.e., this atom needs more
    // bonds)
    unsigned int demand =
      std::min(unsaturation, static_cast<unsigned int>(MaxPerceivedOrder));

    // Hybridization from geometry. A period-2 atom with exactly two
    // neighbors and a demand of two or more could be sp (two pi bonds,
    // cumulene-like, linear) or sp2 (one pi bond and a lone pair or radical,
    // bent). Connectivity cannot tell them apart, and without this a bare
    // C6 ring (no hydrogens) is handed six double bonds, an all-cumulene
    // ring. A bent atom has at most one pi bond, so its demand is capped at
    // one; only a near-linear atom keeps its full demand. This is not applied
    // beyond period 2, where S in SO2 is bent with two double bonds, and it
    // needs coordinates, so it only applies when the geometry is in use.
    //
    // The exception is a bent atom with a bond that measures closer to a
    // triple bond than to a double one (an aryne such as o-benzyne, or a
    // reconstructed armchair edge): the length shows it is not a radical, so
    // it keeps its full demand.
    if (haveGeometry && demand >= 2) {
      const unsigned char z = m_atomicNumbers[atom];
      if (z >= 3 && z <= 10 && m_graph.degree(atom) == 2) {
        const std::vector<size_t> neighbors = m_graph.neighbors(atom);
        bool looksTriple = false;
        for (size_t neighbor : neighbors) {
          const unsigned char zn = m_atomicNumbers[neighbor];
          if (Elements::isMetal(zn))
            continue;
          const Real length =
            (m_positions3d[neighbor] - m_positions3d[atom]).norm();
          const Real toDouble =
            std::abs(length - AtomUtilities::idealBondLength(z, zn, 2));
          const Real toTriple =
            std::abs(length - AtomUtilities::idealBondLength(z, zn, 3));
          looksTriple = looksTriple || toTriple < toDouble;
        }
        const Vector3 u = m_positions3d[neighbors[0]] - m_positions3d[atom];
        const Vector3 w = m_positions3d[neighbors[1]] - m_positions3d[atom];
        const Real lengths = u.norm() * w.norm();
        if (!looksTriple && lengths > 0.0) {
          const Real cosine = u.dot(w) / lengths;
          if (cosine > std::cos(MaxBentAngleDegrees * DEG_TO_RAD))
            demand = 1;
        }
      }
    }
    problem.demand[atom] = static_cast<unsigned char>(demand);
    anyDemand = anyDemand || problem.demand[atom] != 0;
  }

  // Step 2: the candidate bonds. Only single bonds between two unsaturated
  // non-metal atoms can be raised; existing multiple bonds are fixed.
  std::vector<Index> bondOfEdge;
  for (Index bond = 0; bond < bondTotal; ++bond) {
    if (orders[bond] != 1)
      continue;
    const Index a = m_graph.endpoints(bond).first;
    const Index b = m_graph.endpoints(bond).second;
    if (problem.demand[a] == 0 || problem.demand[b] == 0)
      continue;
    const unsigned char ceiling =
      maxBondOrder(m_atomicNumbers[a], m_atomicNumbers[b]);
    const unsigned char capacity = static_cast<unsigned char>(
      std::min<unsigned int>({ static_cast<unsigned int>(ceiling - 1),
                               problem.demand[a], problem.demand[b] }));
    if (capacity == 0)
      continue;

    BondOrderProblem::Edge edge;
    edge.a = a;
    edge.b = b;
    edge.capacity = capacity;

    // Geometry only orders the search; see geometricPreference().
    if (haveGeometry) {
      const GeometricPreference preference =
        geometricPreference((m_positions3d[a] - m_positions3d[b]).norm(),
                            m_atomicNumbers[a], m_atomicNumbers[b], capacity);
      edge.preferred = preference.preferred;
      edge.score = preference.score;
    } else {
      edge.preferred = capacity; // Highest order first, in edge order.
    }
    problem.edges.push_back(edge);
    bondOfEdge.push_back(bond);
  }

  // Nothing to raise and nothing wanted: a saturated molecule, say. Skip the
  // solver and its allocations altogether.
  if (problem.edges.empty() && !anyDemand)
    return result;

  // Step 3: solve each connected component of candidates on its own.
  const BondOrderSolution solution =
    solveBondOrders(problem, options.stepBudgetPerComponent, true);

  // Step 4: commit what was found. A component that failed still gets the
  // best-effort partial assignment (see solveBondOrders()), and the atoms it
  // could not satisfy are reported.
  auto& mutableOrders = m_bondState.orders.array();
  for (std::size_t edge = 0; edge < bondOfEdge.size(); ++edge) {
    if (solution.extra[edge] > 0) {
      mutableOrders[bondOfEdge[edge]] = static_cast<unsigned char>(
        mutableOrders[bondOfEdge[edge]] + solution.extra[edge]);
    }
  }

  if (solution.success())
    return result;

  result.success = false;
  for (const ComponentFailure& failure : solution.failures) {
    result.failedAtoms.insert(result.failedAtoms.end(),
                              failure.vertices.begin(), failure.vertices.end());
  }
  std::sort(result.failedAtoms.begin(), result.failedAtoms.end());
  result.message = bondOrderFailureMessage(
    solution.failures.front().culprit, result.failedAtoms.size(),
    solution.failures.front().reason == BondOrderFailure::OddUnsaturation);
  return result;
}

void Molecule::perceiveBondOrders()
{
  perceiveBondOrders(BondOrderOptions());
}

void Molecule::perceiveBondsSimple(const double tolerance, const double minimum)
{
  // check for coordinates
  if (m_positions3d.size() != atomCount() || m_positions3d.size() < 2)
    return;

  // cache atomic radii
  std::vector<double> radii(atomCount());
  double max_radius = 0.0;
  for (size_t i = 0; i < radii.size(); i++) {
    radii[i] = Elements::radiusCovalent(atomicNumber(i));
    if (radii[i] <= 0.0)
      radii[i] = 2.0;
    if (radii[i] > max_radius)
      max_radius = radii[i];
  }

  float maxDistance = 2.0 * max_radius + tolerance;
  auto neighborPerceiver = NeighborPerceiver(m_positions3d, maxDistance);

  // check for bonds
  // O(n) average-case, O(n^2) worst-case
  // note that the "worst case" here would need to be an invalid molecule
  //
  // The neighborhood relation and the bond criteria are both symmetric, so
  // each pair only needs to be considered once, at min(i, j).
  const Array<Vector3>& positions = m_positions3d; // avoid copy-on-write checks
  Array<Index> neighbors;
  // atoms in different disorder groups are alternatives and are never bonded;
  // nothing is checked unless the molecule has some disorder
  const bool anyDisorder = hasDisorder();
  // compare squared distances to avoid an expensive square root per pair
  const double minsq = minimum * minimum;
  for (Index i = 0; i < atomCount(); i++) {
    // Don't automatically bond nobel gases to anything
    const unsigned char iNumber = atomicNumber(i);
    switch (iNumber) {
      case 2:  // He
      case 10: // Ne
      case 18: // Ar
      case 36: // Kr
        continue;
      default:
        break;
    }

    const Vector3 ipos = positions[i];
    neighborPerceiver.getNeighborsInclusiveInPlace(neighbors, ipos);
    for (unsigned long j : neighbors) {
      if (j <= i)
        continue;

      const unsigned char jNumber = atomicNumber(j);
      switch (jNumber) {
        case 2:  // He
        case 10: // Ne
        case 18: // Ar
        case 36: // Kr
          continue;
        default:
          break;
      }

      double cutoff = radii[i] + radii[j] + tolerance;
      Vector3 diff = positions[j] - ipos;

      if (std::fabs(diff[0]) > cutoff || std::fabs(diff[1]) > cutoff ||
          std::fabs(diff[2]) > cutoff || (iNumber == 1 && jNumber == 1))
        continue;

      // check radius and add bond if needed
      double cutoffSq = cutoff * cutoff;
      double diffsq = diff.squaredNorm();
      if (diffsq < cutoffSq && diffsq > minsq) {
        if (anyDisorder && areDisorderAlternatives(i, j))
          continue;
        addBond(atom(i), atom(j), 1);
      }
    }
  }
}

void Molecule::perceiveBondsFromResidueData()
{
  for (auto& m_residue : m_residues) {
    m_residue.resolveResidueBonds(*this);
  }
}

size_t Molecule::coordinate3dCount() const
{
  return m_coordinates3d.size();
}

bool Molecule::setCoordinate3d(int coord)
{
  if (coord >= 0 && coord < static_cast<int>(m_coordinates3d.size())) {
    m_positions3d = m_coordinates3d[coord];
    m_coordinate3dIndex = coord;
    return true;
  }
  return false;
}

int Molecule::coordinate3d() const
{
  return m_coordinate3dIndex;
}

void Molecule::clearCoordinate3d()
{
  // Flattening the trajectory keeps the geometry that is on screen, so keep
  // the vibrations that go with it and drop the rest. The surviving set moves
  // to key 0 to stay with the active index, which is reset below.
  std::map<size_t, VibrationData> kept;
  auto active = m_vibrations.find(vibrationKey(m_coordinate3dIndex));
  if (active != m_vibrations.end())
    kept[0] = std::move(active->second);
  m_vibrations.swap(kept);

  m_coordinates3d.clear();
  m_conformerProperties.clear();
  m_coordinate3dIndex = 0;
}

Array<Vector3> Molecule::coordinate3d(size_t index) const
{
  return m_coordinates3d[index];
}

const Array<Vector3>& Molecule::coordinate3dRef(size_t index) const
{
  static const Array<Vector3> empty;
  if (index >= m_coordinates3d.size())
    return empty;

  return m_coordinates3d[index];
}

bool Molecule::setCoordinate3d(const Array<Vector3>& coords, size_t index)
{
  if (m_coordinates3d.size() <= index)
    m_coordinates3d.resize(index + 1);
  m_coordinates3d[index] = coords;
  return true;
}

namespace {

// Boltzmann's constant in the units the velocities here are expressed in:
// 1.380649e-23 J/K over 1 amu A^2/ps^2, which is 1.66053906660e-23 J. It is
// the gas constant in kJ/(mol K) under another name, since one amu A^2/ps^2
// is exactly 0.01 kJ/mol.
constexpr double BoltzmannAmuAngstrom2PerPs2PerKelvin = 0.831446261815324;

// Mean and population standard deviation of the atomic speeds in @p velocities.
std::pair<double, double> speedStatistics(const Array<Vector3>& velocities)
{
  if (velocities.empty())
    return { 0.0, 0.0 };

  double sum = 0.0;
  for (const auto& velocity : velocities)
    sum += velocity.norm();
  const double mean = sum / velocities.size();

  double variance = 0.0;
  for (const auto& velocity : velocities) {
    const double deviation = velocity.norm() - mean;
    variance += deviation * deviation;
  }

  return { mean, std::sqrt(variance / velocities.size()) };
}

} // namespace

void Molecule::estimateVelocities()
{
  // A timestep for every coordinate set is all this needs; a file that
  // recorded more of them than it has geometries still says when each
  // geometry was written.
  if (m_timesteps.size() < m_coordinates3d.size())
    return;

  // Timesteps need not be evenly spaced -- a trajectory written every n steps
  // of a variable-timestep integrator is not -- so each set gets its own
  // interval. The first has nothing before it, and borrows the second's.
  std::vector<double> intervals(m_coordinates3d.size(), 0.0);
  for (size_t i = 1; i < intervals.size(); ++i)
    intervals[i] = m_timesteps[i] - m_timesteps[i - 1];
  if (intervals.size() > 1)
    intervals[0] = intervals[1];

  estimateVelocities(intervals);
}

void Molecule::estimateVelocities(double timeStep)
{
  estimateVelocities(std::vector<double>(m_coordinates3d.size(), timeStep));
}

void Molecule::estimateVelocities(const std::vector<double>& intervals)
{
  m_velocities.clear();

  // One coordinate set is a geometry, not a trajectory: there is nothing to
  // difference, and the derived properties below end up cleared rather than
  // left stale.
  const size_t sets = std::min(m_coordinates3d.size(), intervals.size());
  if (sets >= 2) {
    m_velocities.resize(sets);

    for (size_t i = 0; i < sets; ++i) {
      const double dt = intervals[i];
      // A repeated timestep says nothing about how fast the atoms moved, so
      // that set keeps its zero velocities rather than a division by zero.
      if (std::abs(dt) < 1e-12)
        continue;

      // Backward difference everywhere but the first set, which has nothing
      // before it and so takes a forward difference instead.
      const Array<Vector3>& later =
        (i > 0) ? m_coordinates3d[i] : m_coordinates3d[1];
      const Array<Vector3>& earlier =
        (i > 0) ? m_coordinates3d[i - 1] : m_coordinates3d[0];

      // The sets should all describe the same atoms, but a malformed
      // trajectory can hold a short one -- go only as far as both of them do.
      const size_t count =
        std::min(atomCount(), std::min(later.size(), earlier.size()));

      m_velocities[i].resize(count);
      for (size_t j = 0; j < count; ++j)
        m_velocities[i][j] = (later[j] - earlier[j]) / dt;
    }
  }

  updateVelocityProperties();
}

void Molecule::updateVelocityProperties()
{
  // No velocities means no properties, rather than empty lists that a file
  // writer would have to know to skip.
  if (m_velocities.empty()) {
    m_data.remove("velocities");
    m_data.remove("velocityDeviations");
    m_data.remove("temperatures");
    return;
  }

  std::vector<double> speeds(m_velocities.size(), 0.0);
  std::vector<double> deviations(m_velocities.size(), 0.0);
  std::vector<double> temperatures(m_velocities.size(), 0.0);

  for (size_t i = 0; i < m_velocities.size(); ++i) {
    const auto [mean, deviation] = speedStatistics(m_velocities[i]);
    speeds[i] = mean;
    deviations[i] = deviation;
    temperatures[i] = temperature(m_velocities[i]);
  }

  // One scalar per coordinate set belongs with the other trajectory
  // properties -- "energies", "forces" -- so that anything able to plot one
  // of those can plot these without knowing about velocities at all.
  setData("velocities", speeds);
  setData("velocityDeviations", deviations);
  setData("temperatures", temperatures);
}

bool Molecule::isWaterOxygen(Index atomId) const
{
  if (atomId >= atomCount() || atomId >= m_graph.size() ||
      atomicNumber(atomId) != 8)
    return false;

  const std::vector<size_t> neighbors = m_graph.neighbors(atomId);
  return neighbors.size() == 2 && atomicNumber(neighbors[0]) == 1 &&
         atomicNumber(neighbors[1]) == 1;
}

double Molecule::atomMass(Index atomId) const
{
  // A labeled atom weighs what its isotope weighs, which is the difference
  // between a C-H and a C-D stretch -- and, here, between the right
  // temperature and one several percent out. Same rule as mass().
  if (isotope(atomId) > 0)
    return Elements::isotopeMass(m_atomicNumbers[atomId], isotope(atomId));
  return Elements::mass(m_atomicNumbers[atomId]);
}

double Molecule::temperature(const Array<Vector3>& velocities) const
{
  // Three degrees of freedom go to the center-of-mass translation removed
  // below, so two atoms are the fewest that leave any motion to measure.
  const size_t count = std::min(atomCount(), velocities.size());
  if (count < 2)
    return 0.0;

  Vector3 momentum = Vector3::Zero();
  double totalMass = 0.0;
  for (size_t j = 0; j < count; ++j) {
    const double mass = atomMass(j);
    momentum += mass * velocities[j];
    totalMass += mass;
  }
  if (totalMass <= 0.0)
    return 0.0;
  const Vector3 centerOfMassVelocity = momentum / totalMass;

  // Kinetic energy in the center-of-mass frame, in amu A^2/ps^2. Drift of the
  // molecule as a whole is not thermal motion, and velocities differenced
  // from a trajectory pick it up readily, so it comes out rather than being
  // counted as heat.
  double kineticEnergy = 0.0;
  for (size_t j = 0; j < count; ++j) {
    const Vector3 thermal = velocities[j] - centerOfMassVelocity;
    kineticEnergy += atomMass(j) * thermal.squaredNorm();
  }
  kineticEnergy *= 0.5;

  // Equipartition: T = 2 KE / (N_df k_B). Bond constraints (SHAKE and the
  // like) take away further degrees of freedom, but nothing in a trajectory
  // records them, so a constrained run reads low here.
  const double degreesOfFreedom = 3.0 * count - 3.0;
  return 2.0 * kineticEnergy /
         (degreesOfFreedom * BoltzmannAmuAngstrom2PerPs2PerKelvin);
}

Array<Vector3> Molecule::velocities(int index) const
{
  if (index >= 0 && index < static_cast<int>(m_velocities.size()))
    return m_velocities[index];
  return Array<Vector3>();
}

bool Molecule::setVelocities(const Array<Vector3>& velocities, int index)
{
  if (index < 0)
    return false;

  if (static_cast<int>(m_velocities.size()) <= index)
    m_velocities.resize(index + 1);
  m_velocities[index] = velocities;
  return true;
}

void Molecule::clearVelocities()
{
  m_velocities.clear();
  updateVelocityProperties();
}

double Molecule::timeStep(int index, bool& status) const
{
  if (static_cast<int>(m_timesteps.size()) <= index) {
    status = false;
    return 0.0;
  }
  status = true;
  return m_timesteps[index];
}

bool Molecule::setTimeStep(double timestep, int index)
{
  if (static_cast<int>(m_timesteps.size()) <= index)
    m_timesteps.resize(index + 1);
  m_timesteps[index] = timestep;
  return true;
}

Array<Vector3>& Molecule::forceVectors()
{
  return m_forceVectors;
}

const Array<Vector3>& Molecule::forceVectors() const
{
  return m_forceVectors;
}

Residue& Molecule::addResidue(std::string& name, Index& number, char& id)
{
  Residue newResidue(name, number, id);
  m_residues.push_back(newResidue);
  return m_residues[m_residues.size() - 1];
}

void Molecule::addResidue(Residue& residue)
{
  m_residues.push_back(residue);
}

Residue& Molecule::residue(Index index)
{
  return m_residues[index];
}

const Residue& Molecule::residue(Index index) const
{
  return m_residues[index];
}

Index Molecule::residueCount() const
{
  return static_cast<Index>(m_residues.size());
}

bool Molecule::removeResidue(Index residueIndex)
{
  const Index count = residueCount();
  if (residueIndex >= count)
    return false;

  m_residues.erase(m_residues.begin() + residueIndex);
  // The labels array may be shorter than the residue array.
  if (residueIndex < m_residueLabels.size())
    m_residueLabels.erase(m_residueLabels.begin() + residueIndex);
  m_residueProperties.eraseEntry(residueIndex, count);
  return true;
}

bool Molecule::insertResidue(Index residueIndex, const Residue& residue,
                             const std::string& label,
                             const PropertyMap& properties)
{
  const Index count = residueCount();
  if (residueIndex > count)
    return false;

  m_residues.insert(m_residues.begin() + residueIndex, residue);
  for (auto& entry : m_residues[residueIndex].m_atomNameMap)
    entry.second = AtomType(this, entry.second.index());
  // A label is stored only if there is one, or if later residues have theirs.
  if (!label.empty() || m_residueLabels.size() > residueIndex) {
    if (m_residueLabels.size() < residueIndex)
      m_residueLabels.resize(residueIndex, std::string());
    m_residueLabels.insert(m_residueLabels.begin() + residueIndex, label);
  }
  m_residueProperties.insertEntry(residueIndex, properties, count + 1);
  return true;
}

std::string Molecule::residueLabel(Index residueId) const
{
  return residueId < m_residueLabels.size() ? m_residueLabels[residueId] : "";
}

bool Molecule::setResidueLabels(const Core::Array<std::string>& labels)
{
  if (labels.size() == residueCount() || labels.empty()) {
    m_residueLabels = labels;
    return true;
  }
  return false;
}

bool Molecule::setResidueLabel(Index residueId, const std::string& label)
{
  if (residueId < residueCount()) {
    if (residueId >= m_residueLabels.size())
      m_residueLabels.resize(residueCount(), "");
    m_residueLabels[residueId] = label;
    return true;
  }
  return false;
}

bool Molecule::setBondPairs(const Array<std::pair<Index, Index>>& pairs)
{
  if (pairs.size() != bondCount())
    return false;
  Array<std::pair<size_t, size_t>> graphPairs;
  graphPairs.reserve(pairs.size());
  for (const auto& pair : pairs)
    graphPairs.push_back(std::pair<size_t, size_t>(pair.first, pair.second));
  return m_graph.editEdgesInPlace(graphPairs);
}

bool Molecule::setBondPair(Index bondId, const std::pair<Index, Index>& pair)
{
  if (bondId < bondCount())
    return m_graph.editEdgeInPlace(bondId, pair.first, pair.second);
  return false;
}

unsigned char Molecule::bondOrder(Index bondId) const
{
  return m_bondState.orders.value(bondId, 0);
}

bool Molecule::setBondOrders(const Array<unsigned char>& orders)
{
  return m_bondState.orders.setAll(orders, bondCount(), false);
}

bool Molecule::setBondOrder(Index bondId, unsigned char order)
{
  if (bondId < bondCount()) {
    m_bondState.orders.array()[bondId] = order;
    return true;
  }
  return false;
}

Index Molecule::atomCount(unsigned char number) const
{
  Index count(0);
  for (unsigned char m_atomicNumber : m_atomicNumbers) {
    if (m_atomicNumber == number)
      ++count;
  }
  return count;
}

bool Molecule::setAtomicNumbers(const Core::Array<unsigned char>& nums)
{
  if (nums.size() == atomCount()) {
    m_atomicNumbers = nums;

    // update element mask, with the same clamp for custom elements as
    // addAtom() and setAtomicNumber()
    m_elements.reset();
    for (unsigned char atomicNumber : m_atomicNumbers)
      m_elements.set(elementBit(atomicNumber));
    // update colors too
    auto& colors = m_atomState.colors.array();
    if (nums.size() == colors.size()) {
      for (Index i = 0; i < nums.size(); ++i)
        colors[i] = Vector3ub(Elements::color(m_atomicNumbers[i]));
    }

    return true;
  }
  return false;
}

bool Molecule::setAtomicNumber(Index atomId, unsigned char number)
{
  if (atomId < atomCount()) {
    m_atomicNumbers[atomId] = number;

    // recalculate the element mask
    m_elements.reset();
    // elementBit() clamps custom elements; std::bitset::set() throws for them
    // otherwise.
    for (unsigned char atomicNumber : m_atomicNumbers)
      m_elements.set(elementBit(atomicNumber));

    // update colors too
    auto& colors = m_atomState.colors.array();
    if (atomId < colors.size())
      colors[atomId] = Vector3ub(Elements::color(number));

    return true;
  }
  return false;
}

bool Molecule::hasCustomElements() const
{
  for (unsigned char m_atomicNumber : m_atomicNumbers) {
    if (Core::isCustomElement(m_atomicNumber))
      return true;
  }
  return false;
}

std::map<unsigned char, size_t> Molecule::composition() const
{
  const double tolerance = 1.0e-3;

  // A map of atomic numbers to their quantity (using double for fractional
  // contributions when there's a unit cell)
  std::map<unsigned char, double> compositionDouble;

  // Check if we have a unit cell - if so, we need to account for fractional
  // atoms at corners, edges, and faces
  if (m_unitCell != nullptr) {
    for (Index i = 0; i < atomCount(); ++i) {
      unsigned char atomicNum = m_atomicNumbers[i];
      Vector3 fracCoords = m_unitCell->toFractional(m_positions3d[i]);

      // Count how many coordinates are at boundaries (0 or 1)
      int boundaryCount = 0;
      for (int j = 0; j < 3; ++j) {
        double coord = fracCoords[j];
        // Check if close to 0 or 1
        if (std::fabs(coord) < tolerance ||
            std::fabs(coord - 1.0) < tolerance) {
          ++boundaryCount;
        }
      }

      // Calculate fractional contribution based on boundary count
      // Corner atoms (3 boundaries): 1/8
      // Edge atoms (2 boundaries): 1/4
      // Face atoms (1 boundary): 1/2
      // Interior atoms (0 boundaries): 1
      double weight = 1.0;
      if (boundaryCount == 3) {
        weight = 1.0 / 8.0;
      } else if (boundaryCount == 2) {
        weight = 1.0 / 4.0;
      } else if (boundaryCount == 1) {
        weight = 1.0 / 2.0;
      }

      compositionDouble[atomicNum] += weight;
    }
  } else {
    // No unit cell, just count atoms normally
    for (unsigned char atomicNum : m_atomicNumbers) {
      compositionDouble[atomicNum] += 1.0;
    }
  }

  // Convert to size_t by rounding to nearest integer
  std::map<unsigned char, size_t> composition;
  for (const auto& pair : compositionDouble) {
    size_t roundedCount = static_cast<size_t>(std::round(pair.second));
    if (roundedCount > 0) {
      composition[pair.first] = roundedCount;
    }
  }

  return composition;
}

std::map<std::string, size_t> Molecule::formulaComposition() const
{
  const double tolerance = 1.0e-3;

  // A map of element symbols (with isotopes) to their quantity
  // Using double to accumulate fractional contributions from unit cells
  std::map<std::string, double> compositionDouble;

  for (Index i = 0; i < atomCount(); ++i) {
    unsigned char atomicNum = m_atomicNumbers[i];
    std::string atomSymbol(Elements::symbol(atomicNum));

    // Handle isotopes
    unsigned short iso = isotope(i);
    if (iso > 0) {
      if (atomicNum == 1 && iso == 1)
        atomSymbol = "H";
      else if (atomicNum == 1 && iso == 2)
        atomSymbol = "D";
      else if (atomicNum == 1 && iso == 3)
        atomSymbol = "T";
      else
        // e.g., 13C
        atomSymbol = std::to_string(iso) + atomSymbol;
    }

    // Calculate fractional contribution for unit cells
    double weight = 1.0;
    if (m_unitCell != nullptr) {
      Vector3 fracCoords = m_unitCell->toFractional(m_positions3d[i]);

      // Count how many coordinates are at boundaries (0 or 1)
      int boundaryCount = 0;
      for (int j = 0; j < 3; ++j) {
        double coord = fracCoords[j];
        if (std::fabs(coord) < tolerance ||
            std::fabs(coord - 1.0) < tolerance) {
          ++boundaryCount;
        }
      }

      // Corner atoms (3 boundaries): 1/8
      // Edge atoms (2 boundaries): 1/4
      // Face atoms (1 boundary): 1/2
      if (boundaryCount == 3) {
        weight = 1.0 / 8.0;
      } else if (boundaryCount == 2) {
        weight = 1.0 / 4.0;
      } else if (boundaryCount == 1) {
        weight = 1.0 / 2.0;
      }
    }

    compositionDouble[atomSymbol] += weight;
  }

  // Convert to size_t by rounding to nearest integer
  std::map<std::string, size_t> composition;
  for (const auto& pair : compositionDouble) {
    size_t roundedCount = static_cast<size_t>(std::round(pair.second));
    if (roundedCount > 0) {
      composition[pair.first] = roundedCount;
    }
  }

  return composition;
}

bool Molecule::removeBonds(Index atom)
{
  if (atom >= atomCount())
    return false;

  while (true) {
    const std::vector<size_t>& bondList = m_graph.edges(atom);
    if (bondList.empty())
      break;
    size_t bond = bondList[0];
    // removeBond() returns false without removing anything when the index is
    // past bondCount(), which means the graph's edge list and the bond arrays
    // disagree. Ignoring that spun here forever: the edge list never shrinks,
    // so the loop never reaches its only exit. Stop instead, and say that not
    // every bond could be removed.
    if (!removeBond(bond))
      return false;
  }
  return true;
}

Array<std::pair<Index, Index>> Molecule::getAtomBonds(Index index) const
{
  Array<std::pair<Index, Index>> result;
  const std::vector<Index>& edgeIndices = m_graph.edges(index);
  for (unsigned long edgeIndice : edgeIndices) {
    result.push_back(m_graph.endpoints(edgeIndice));
  }
  return result;
}

Array<unsigned char> Molecule::getAtomOrders(Index index) const
{
  Array<unsigned char> result;
  const std::vector<Index>& edgeIndices = m_graph.edges(index);
  for (unsigned long edgeIndice : edgeIndices) {
    result.push_back(m_bondState.orders.array()[edgeIndice]);
  }
  return result;
}

void Molecule::addBonds(const Array<std::pair<Index, Index>>& bonds,
                        const Array<unsigned char>& orders)
{
  Index i = 0;
  for (auto p : bonds) {
    addBond(p.first, p.second, orders[i]);
    ++i;
  }
}

std::list<Index> Molecule::getAtomsAtLayer(size_t layer)
{
  std::list<Index> result;
  // get the index in decreasing order so deleting won't corrupt data
  for (Index i = atomCount(); i > 0; --i) {
    if (ensureLayerInfo().layer.getLayerID(i - 1) == layer) {
      result.push_back(i - 1);
    }
  }
  return result;
}

void Molecule::boundingBox(Vector3& boxMin, Vector3& boxMax,
                           const double radius) const
{
  boxMin.setConstant(std::numeric_limits<double>::max());
  boxMax.setConstant(-std::numeric_limits<double>::max());

  const bool noSelection = isSelectionEmpty();

  for (uint32_t i = 0; i < atomCount(); i++) {
    if (noSelection || atomSelected(i)) {

      const Vector3 boxMinBuffer = atom(i).position3d().array() - radius;
      const Vector3 boxMaxBuffer = atom(i).position3d().array() + radius;

      boxMin.x() = std::min(boxMinBuffer.x(), boxMin.x());
      boxMin.y() = std::min(boxMinBuffer.y(), boxMin.y());
      boxMin.z() = std::min(boxMinBuffer.z(), boxMin.z());

      boxMax.x() = std::max(boxMaxBuffer.x(), boxMax.x());
      boxMax.y() = std::max(boxMaxBuffer.y(), boxMax.y());
      boxMax.z() = std::max(boxMaxBuffer.z(), boxMax.z());
    }
  }
}

} // namespace Avogadro::Core
