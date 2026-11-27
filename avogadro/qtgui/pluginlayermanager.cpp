/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "pluginlayermanager.h"

#include <avogadro/qtplugins/ballandstick/ballandstick.h>
#include <avogadro/qtplugins/cartoons/cartoons.h>

#include <QtCore/QSettings>
#include <cassert>
#include <vector>

namespace Avogadro::QtGui {

using std::string;
using std::vector;

PluginLayerManager::PluginLayerManager(const string& name) : m_name(name) {}

PluginLayerManager::~PluginLayerManager() = default;

bool PluginLayerManager::isEnabled() const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return false;
  auto it = molecule->enable.find(m_name);
  if (it == molecule->enable.end())
    return false;
  for (const auto& b : it->second) {
    if (b) {
      return true;
    }
  }
  return false;
}

bool PluginLayerManager::isActiveLayerEnabled() const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return false;
  auto it = molecule->enable.find(m_name);
  if (it == molecule->enable.end())
    return false;
  size_t active = molecule->layer.activeLayer();
  if (active < it->second.size()) {
    return it->second[active];
  }
  return false;
}

void PluginLayerManager::setEnabled(bool enable)
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return;
  auto it = molecule->enable.find(m_name);
  if (it == molecule->enable.end()) {
    molecule->enable[m_name] = vector<bool>();
  }
  size_t qttyLayers = molecule->layer.layerCount();
  if (molecule->enable[m_name].size() != qttyLayers) {
    molecule->enable[m_name].resize(qttyLayers, false);
  }
  size_t activeLayer = molecule->layer.activeLayer();
  molecule->enable[m_name][activeLayer] = enable;
}

bool PluginLayerManager::atomEnabled(Index atom) const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return false;
  auto it = molecule->enable.find(m_name);
  if (it == molecule->enable.end())
    return false;
  size_t layer = molecule->layer.getLayerID(atom);
  if (layer == MaxIndex) {
    return false;
  }
  return enabledAndVisible(*molecule, it->second, layer);
}

size_t PluginLayerManager::getLayerID(Index atom) const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return MaxIndex;
  return molecule->layer.getLayerID(atom);
}

bool PluginLayerManager::atomEnabled(size_t layerFilter, Index atom) const
{
  bool enabled = atomEnabled(atom);
  if (!enabled) {
    return false;
  }
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return false;
  size_t layer = molecule->layer.getLayerID(atom);
  return layer == layerFilter;
}

bool PluginLayerManager::bondEnabled(Index atom1, Index atom2) const
{
  // A bond is never drawn to an atom that is on a hidden layer, whichever
  // plugin draws it; otherwise one end's layer having the plugin enabled is
  // enough. "Hidden" is defined as atomEnabled() does: a layer past the
  // visibility list, or an atom in no layer, is not visible.
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return false;
  auto it = molecule->enable.find(m_name);
  if (it == molecule->enable.end())
    return false;
  const size_t layer1 = molecule->layer.getLayerID(atom1);
  const size_t layer2 = molecule->layer.getLayerID(atom2);
  auto visibleLayer = [&](size_t layer) {
    return layer < molecule->visible.size() && molecule->visible[layer];
  };
  auto pluginEnabled = [&](size_t layer) {
    return layer < it->second.size() && it->second[layer];
  };
  if (!visibleLayer(layer1) || !visibleLayer(layer2))
    return false;
  return pluginEnabled(layer1) || pluginEnabled(layer2);
}

bool PluginLayerManager::activeLayerLocked() const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return false;
  size_t active = molecule->layer.activeLayer();
  return active < molecule->locked.size() && molecule->locked[active];
}

bool PluginLayerManager::atomLocked(size_t atom) const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return false;
  // getLayerID returns MaxIndex for an atom that is in no layer, which would
  // index locked far out of bounds.
  size_t layer = molecule->layer.getLayerID(atom);
  return layer < molecule->locked.size() && molecule->locked[layer];
}

size_t PluginLayerManager::layerCount() const
{
  return LayerManager::layerCount();
}
} // namespace Avogadro::QtGui
