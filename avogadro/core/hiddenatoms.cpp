/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "hiddenatoms.h"

#include "molecule.h"
#include "moleculeinfo.h"

#include <algorithm>

namespace Avogadro::Core {

namespace {

// True if any layer is flagged invisible.
bool anyLayerHidden(const MoleculeInfo& info)
{
  return std::find(info.visible.begin(), info.visible.end(), false) !=
         info.visible.end();
}

bool layerHidden(const MoleculeInfo& info, size_t layer)
{
  return layer < info.visible.size() && !info.visible[layer];
}

} // namespace

bool isAtomHidden(const Molecule& molecule, Index atom)
{
  const auto info = molecule.layerInfo();
  if (!info)
    return false;
  return layerHidden(*info, info->layer.getLayerID(atom));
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
  const Index count = molecule.atomCount();
  const auto size = static_cast<Eigen::Index>(3 * count);
  Eigen::VectorXd mask = molecule.frozenAtomMask();
  if (mask.rows() != size)
    mask = Eigen::VectorXd::Ones(size);
  const std::vector<bool> hidden = hiddenAtomMask(molecule);
  for (Index i = 0; i < count; ++i) {
    if (hidden[i])
      mask.segment<3>(static_cast<Eigen::Index>(3 * i)).setZero();
  }
  return mask;
}

Molecule moleculeWithoutHiddenAtoms(const Molecule& molecule,
                                    std::vector<Index>* indexMap)
{
  Molecule result(molecule);
  const Index count = molecule.atomCount();

  // origin[i] is the index in `molecule` of the atom now at index i of result.
  std::vector<Index> origin(count);
  for (Index i = 0; i < count; ++i)
    origin[i] = i;

  const std::vector<bool> hidden = hiddenAtomMask(molecule);

  // removeAtom() swaps the last atom into the hole, so go from the back: the
  // atom swapped in has already been judged and is visible.
  bool any = false;
  for (Index i = count; i > 0; --i) {
    const Index index = i - 1;
    if (!hidden[index])
      continue;
    any = true;
    if (index >= result.atomCount() || index >= origin.size())
      continue;
    if (!result.removeAtom(index))
      continue;
    origin[index] = origin.back();
    origin.pop_back();
  }

  if (any) {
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
      result.swapAtom(i, j);
      position[origin[i]] = j;
      position[origin[j]] = i;
      std::swap(origin[i], origin[j]);
    }
  }

  if (indexMap != nullptr)
    *indexMap = origin;
  return result;
}

} // namespace Avogadro::Core
