/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "hiddenatoms.h"

#include "molecule.h"
#include "moleculeinfo.h"
#include "unitcell.h"

#include <algorithm>

namespace Avogadro::Core {

namespace {

// True if any layer is flagged invisible.
bool anyLayerHidden(const MoleculeInfo& info)
{
  return std::find(info.visible.begin(), info.visible.end(), false) !=
         info.visible.end();
}

// True if the molecule has layers and any of them is flagged invisible.
bool hasHiddenLayer(const Molecule& molecule)
{
  const auto info = molecule.layerInfo();
  return info && anyLayerHidden(*info);
}

// True if any layer is flagged locked.
bool anyLayerLocked(const MoleculeInfo& info)
{
  return std::find(info.locked.begin(), info.locked.end(), true) !=
         info.locked.end();
}

bool layerLocked(const MoleculeInfo& info, size_t layer)
{
  return layer < info.locked.size() && info.locked[layer];
}

bool layerHidden(const MoleculeInfo& info, size_t layer)
{
  return layer < info.visible.size() && !info.visible[layer];
}

// Two atoms closer than this (in Angstrom) once a lattice translation is
// taken out are the same atom. Absolute, so it does not grow with the cell:
// far below any bond, well above the rounding in coordinate files.
constexpr Real periodicImageTolerance = 0.01;

// One flag per atom, true for an atom that is a lattice translation of an
// earlier atom of the same element. All false if any atom lacks a position:
// a missing coordinate cannot show that two atoms are images.
std::vector<bool> periodicImageMask(const Molecule& molecule)
{
  const Index count = molecule.atomCount();
  std::vector<bool> image(count, false);
  const UnitCell* cell = molecule.unitCell();
  const Array<Vector3>& positions = molecule.atomPositions3d();
  if (cell == nullptr || positions.size() != count)
    return image;

  std::vector<Vector3> fractional(count);
  for (Index i = 0; i < count; ++i)
    fractional[i] = cell->toFractional(positions[i]);

  // Rounding the fractional difference takes out a lattice translation
  // exactly. It may not find the shortest image in a skewed cell, but it never
  // reports a distance shorter than the real one, so distinct atoms stay.
  const Real toleranceSquared = periodicImageTolerance * periodicImageTolerance;
  std::vector<Index> kept;
  for (Index i = 0; i < count; ++i) {
    const unsigned char element = molecule.atomicNumber(i);
    for (const Index j : kept) {
      if (molecule.atomicNumber(j) != element)
        continue;
      const Vector3 offset = cell->toCartesian(
        UnitCell::minimumImageFractional(fractional[i] - fractional[j]));
      if (offset.squaredNorm() < toleranceSquared) {
        image[i] = true;
        break;
      }
    }
    if (!image[i])
      kept.push_back(i);
  }
  return image;
}

// The copy still carries the data entries of the whole molecule. Charge and
// spin are the ones that describe the atoms, so they have to follow them.
void adjustChargeAndSpin(const Molecule& full, const std::vector<bool>& hidden,
                         Molecule* copy)
{
  if (full.hasData("totalCharge")) {
    long hiddenCharge = 0;
    for (Index i = 0; i < hidden.size(); ++i) {
      if (hidden[i])
        hiddenCharge += full.formalCharge(i);
    }
    const long charge =
      static_cast<long>(full.data("totalCharge").toInt()) - hiddenCharge;
    copy->setData("totalCharge", static_cast<int>(charge));
  }

  dropMisfitSpin(*copy);
}

} // namespace

void dropMisfitSpin(Molecule& molecule)
{
  if (molecule.hasData("totalSpinMultiplicity")) {
    long electrons = 0;
    for (Index i = 0; i < molecule.atomCount(); ++i)
      electrons += molecule.atomicNumber(i);
    electrons -= molecule.totalCharge();
    const long multiplicity = molecule.data("totalSpinMultiplicity").toInt();
    // An even number of electrons needs an odd multiplicity and vice versa.
    const bool fits =
      multiplicity >= 1 && (multiplicity - 1) % 2 == ((electrons % 2) + 2) % 2;
    if (!fits)
      molecule.dataMap().remove("totalSpinMultiplicity");
  }
}

bool isAtomHidden(const Molecule& molecule, Index atom)
{
  const auto info = molecule.layerInfo();
  if (!info)
    return false;
  return layerHidden(*info, info->layer.getLayerID(atom));
}

bool isAtomLocked(const Molecule& molecule, Index atom)
{
  const auto info = molecule.layerInfo();
  if (!info || !anyLayerLocked(*info))
    return false;
  return layerLocked(*info, info->layer.getLayerID(atom));
}

std::vector<bool> lockedAtomMask(const Molecule& molecule)
{
  const Index count = molecule.atomCount();
  std::vector<bool> mask(count, false);
  const auto info = molecule.layerInfo();
  if (!info || !anyLayerLocked(*info))
    return mask;
  for (Index i = 0; i < count; ++i)
    mask[i] = layerLocked(*info, info->layer.getLayerID(i));
  return mask;
}

Eigen::VectorXd frozenCoordinateMask(const Molecule& molecule)
{
  const Index count = molecule.atomCount();
  const auto size = static_cast<Eigen::Index>(3 * count);
  Eigen::VectorXd mask = molecule.frozenAtomMask();
  if (mask.rows() != size)
    mask = Eigen::VectorXd::Ones(size);
  const std::vector<bool> locked = lockedAtomMask(molecule);
  for (Index i = 0; i < count; ++i) {
    if (locked[i])
      mask.segment<3>(static_cast<Eigen::Index>(3 * i)).setZero();
  }
  return mask;
}

bool hasHiddenAtoms(const Molecule& molecule)
{
  const auto info = molecule.layerInfo();
  if (!info || !anyLayerHidden(*info))
    return false;
  const Index count = molecule.atomCount();
  for (Index i = 0; i < count; ++i) {
    if (layerHidden(*info, info->layer.getLayerID(i)))
      return true;
  }
  return false;
}

std::vector<bool> hiddenAtomMask(const Molecule& molecule)
{
  const Index count = molecule.atomCount();
  std::vector<bool> mask(count, false);
  const auto info = molecule.layerInfo();
  if (!info || !anyLayerHidden(*info))
    return mask;
  for (Index i = 0; i < count; ++i)
    mask[i] = layerHidden(*info, info->layer.getLayerID(i));
  return mask;
}

Eigen::VectorXd activeCoordinateMask(const Molecule& molecule)
{
  Eigen::VectorXd mask = frozenCoordinateMask(molecule);
  if (!hasHiddenLayer(molecule))
    return mask;
  const std::vector<bool> hidden = hiddenAtomMask(molecule);
  const Index count = molecule.atomCount();
  for (Index i = 0; i < count; ++i) {
    if (hidden[i])
      mask.segment<3>(static_cast<Eigen::Index>(3 * i)).setZero();
  }
  return mask;
}

Array<Vector3> scatterPositions(const Array<Vector3>& visible,
                                Array<Vector3> full,
                                const std::vector<Index>& indexMap)
{
  for (size_t i = 0; i < indexMap.size() && i < visible.size(); ++i) {
    if (indexMap[i] < full.size())
      full[indexMap[i]] = visible[i];
  }
  return full;
}

Eigen::VectorXd scatterCoordinates(const Eigen::VectorXd& reduced,
                                   Eigen::VectorXd full,
                                   const std::vector<Index>& indexMap)
{
  const auto reducedAtoms = static_cast<size_t>(reduced.size() / 3);
  const auto fullAtoms = static_cast<size_t>(full.size() / 3);
  for (size_t i = 0; i < indexMap.size() && i < reducedAtoms; ++i) {
    if (indexMap[i] < fullAtoms) {
      full.segment<3>(static_cast<Eigen::Index>(3 * indexMap[i])) =
        reduced.segment<3>(static_cast<Eigen::Index>(3 * i));
    }
  }
  return full;
}

Eigen::VectorXd gatherCoordinates(const Eigen::VectorXd& full,
                                  const std::vector<Index>& indexMap)
{
  const auto fullAtoms = static_cast<size_t>(full.size() / 3);
  Eigen::VectorXd reduced =
    Eigen::VectorXd::Zero(static_cast<Eigen::Index>(3 * indexMap.size()));
  for (size_t i = 0; i < indexMap.size(); ++i) {
    if (indexMap[i] < fullAtoms) {
      reduced.segment<3>(static_cast<Eigen::Index>(3 * i)) =
        full.segment<3>(static_cast<Eigen::Index>(3 * indexMap[i]));
    }
  }
  return reduced;
}

namespace {

// Remove the flagged atoms from @a molecule, keeping the order of the rest.
// The layer of each is taken from @a layerSource, which has the same atoms and
// may be @a molecule itself. Returns the old index of every remaining atom.
std::vector<Index> removeKeepingOrder(Molecule& molecule,
                                      const std::vector<bool>& remove,
                                      const Molecule& layerSource)
{
  const Index count = molecule.atomCount();

  // origin[i] is the old index of the atom now at index i.
  std::vector<Index> origin(count);
  for (Index i = 0; i < count; ++i)
    origin[i] = i;
  if (std::find(remove.begin(), remove.end(), true) == remove.end())
    return origin;

  std::vector<size_t> layers(count);
  for (Index i = 0; i < count; ++i)
    layers[i] = layerSource.layer().getLayerID(i);

  // removeAtom() swaps the last atom into the hole, so go from the back: the
  // atom swapped in has already been judged and is kept.
  for (Index i = count; i > 0; --i) {
    const Index index = i - 1;
    if (index >= remove.size() || !remove[index])
      continue;
    if (index >= molecule.atomCount() || index >= origin.size())
      continue;
    if (!molecule.removeAtom(index))
      continue;
    origin[index] = origin.back();
    origin.pop_back();
  }

  if (origin.size() == count)
    return origin;

  // Put the survivors back into their original order, one swap per atom that
  // was displaced.
  std::vector<Index> sorted(origin);
  std::sort(sorted.begin(), sorted.end());
  std::vector<Index> position(count, MaxIndex); // old index -> current index
  for (Index i = 0; i < origin.size(); ++i)
    position[origin[i]] = i;
  for (Index i = 0; i < sorted.size(); ++i) {
    if (origin[i] == sorted[i])
      continue;
    const Index j = position[sorted[i]];
    if (j >= origin.size())
      continue;
    molecule.swapAtom(i, j);
    position[origin[i]] = j;
    position[origin[j]] = i;
    std::swap(origin[i], origin[j]);
  }

  // removeAtom() swap-and-pops a layer list that can be shorter than the atom
  // list, and a copied molecule may have put atoms that were in no layer into
  // the active one. Either way give each survivor the layer it had.
  for (Index i = 0; i < origin.size(); ++i)
    molecule.layer().addAtom(layers[origin[i]], i);

  return origin;
}

} // namespace

void removeAtomsKeepingOrder(Molecule& molecule,
                             const std::vector<bool>& remove)
{
  removeKeepingOrder(molecule, remove, molecule);
}

Molecule moleculeWithoutAtoms(const Molecule& molecule,
                              const std::vector<bool>& remove,
                              std::vector<Index>* indexMap)
{
  Molecule result(molecule);
  // The layers come from the original: the copy constructor changes them.
  const std::vector<Index> origin =
    removeKeepingOrder(result, remove, molecule);
  if (indexMap != nullptr)
    *indexMap = origin;
  return result;
}

Molecule moleculeWithoutHiddenAtoms(const Molecule& molecule,
                                    std::vector<Index>* indexMap)
{
  const std::vector<bool> hidden = hiddenAtomMask(molecule);
  Molecule result = moleculeWithoutAtoms(molecule, hidden, indexMap);
  if (result.atomCount() != molecule.atomCount())
    adjustChargeAndSpin(molecule, hidden, &result);
  return result;
}

Molecule moleculeWithoutPeriodicImages(const Molecule& molecule,
                                       std::vector<Index>* indexMap)
{
  const Index count = molecule.atomCount();
  const std::vector<bool> remove = periodicImageMask(molecule);
  Molecule result = moleculeWithoutAtoms(molecule, remove, indexMap);
  // The images are not extra atoms, so the total charge (copied with the data)
  // describes the unique cell unchanged. Only the spin parity can stop fitting.
  if (result.atomCount() != count)
    dropMisfitSpin(result);
  return result;
}

} // namespace Avogadro::Core
