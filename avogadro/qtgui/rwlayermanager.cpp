/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "rwlayermanager.h"
#include "rwmolecule.h"

#include <avogadro/core/molecule.h>

#include <QObject>
#include <QUndoCommand>
#include <QUndoStack>
#include <cassert>
#include <utility>

namespace Avogadro::QtGui {

using Core::Array;
using Core::LayerData;
using Core::MoleculeInfo;
using std::map;
using std::set;
using std::shared_ptr;
using std::string;
using std::vector;

namespace {
class AddLayerCommand : public QUndoCommand
{
public:
  AddLayerCommand(shared_ptr<MoleculeInfo> mol)
    : QUndoCommand(QObject::tr("Modify Layers")), m_moleculeInfo(std::move(mol))
  {
    m_visible = true;
    m_locked = false;

    const auto activeLayer = m_moleculeInfo->layer.activeLayer();
    // A new layer inherits the active layer's state. The per-plugin vectors
    // are grown independently of Core::Layer -- a plugin that has never been
    // asked about this layer has a shorter vector -- so skip those rather than
    // indexing past the end. RemoveLayerCommand::redo() already does this.
    for (const auto& names : m_moleculeInfo->enable) {
      if (activeLayer < names.second.size())
        m_enable[names.first] = names.second[activeLayer];
    }
    for (const auto& names : m_moleculeInfo->settings) {
      if (activeLayer < names.second.size() &&
          names.second[activeLayer] != nullptr)
        m_settings[names.first] = names.second[activeLayer];
    }
  }

  void redo() override
  {
    // Names are optional and may be shorter than the layer list: pad them so
    // the new layer's entry lands at its own index. The new layer is unnamed.
    m_moleculeInfo->names.resize(m_moleculeInfo->visible.size());
    m_moleculeInfo->visible.push_back(m_visible);
    m_moleculeInfo->locked.push_back(m_locked);
    m_moleculeInfo->names.emplace_back();

    // The new layer takes the next id. The per-plugin arrays are grown
    // lazily, apart from Core::Layer, so they can be shorter than that (pad
    // them, with the same "nothing here" defaults getSetting() and the enable
    // queries use) or already have a slot for it (use that slot, and give
    // its old contents back in undo()). Never just append to the end.
    m_newLayer = m_moleculeInfo->layer.layerCount();

    // it's confusing to create an empty layer
    //  .. so we just create a layer that matches the active layer
    for (const auto& enable : m_enable) {
      auto& layers = m_moleculeInfo->enable[enable.first];
      auto& placed = m_placedEnable[enable.first];
      placed.originalSize = layers.size();
      if (layers.size() < m_newLayer)
        layers.resize(m_newLayer, false);
      placed.appended = layers.size() == m_newLayer;
      if (placed.appended) {
        placed.displaced = false;
        layers.push_back(enable.second);
      } else {
        placed.displaced = layers[m_newLayer];
        layers[m_newLayer] = enable.second;
      }
    }
    for (const auto& settings : m_settings) {
      if (settings.second == nullptr)
        continue;
      // A new layer gets its own copy of the active layer's settings. Redoing
      // after undo() puts back that same copy, edits included.
      auto& copy = m_copies[settings.first];
      if (copy == nullptr)
        copy = Core::LayerDataPtr(settings.second->clone());
      auto& placed = m_placedSettings[settings.first];
      auto& layers = m_moleculeInfo->settings[settings.first];
      placed.originalSize = layers.size();
      if (layers.size() < m_newLayer)
        layers.resize(m_newLayer, nullptr);
      placed.appended = layers.size() == m_newLayer;
      if (placed.appended) {
        placed.displaced = nullptr;
        layers.push_back(copy);
      } else {
        placed.displaced = layers[m_newLayer];
        layers[m_newLayer] = copy;
      }
    }

    m_moleculeInfo->layer.addLayer();
  }

  void undo() override
  {
    if (m_moleculeInfo->visible.empty() || m_moleculeInfo->locked.empty())
      return;
    m_visible = m_moleculeInfo->visible.back();
    m_locked = m_moleculeInfo->locked.back();

    m_moleculeInfo->visible.pop_back();
    m_moleculeInfo->locked.pop_back();
    if (m_moleculeInfo->names.size() > m_moleculeInfo->visible.size())
      m_moleculeInfo->names.resize(m_moleculeInfo->visible.size());

    // Take out only what redo() put in, from the slot it used: an array that
    // was already long enough gets its old entry back, and one that redo()
    // appended to is trimmed back to its old length, padding included.
    for (const auto& placed : m_placedEnable) {
      auto it = m_moleculeInfo->enable.find(placed.first);
      if (it == m_moleculeInfo->enable.end() || it->second.size() <= m_newLayer)
        continue;
      auto& layers = it->second;
      // Keep the new layer's flag, changed or not, for the next redo().
      m_enable[placed.first] = layers[m_newLayer];
      if (placed.second.appended && layers.size() == m_newLayer + 1) {
        layers.pop_back();
        while (layers.size() > placed.second.originalSize && !layers.back())
          layers.pop_back();
      } else {
        layers[m_newLayer] = placed.second.displaced;
      }
    }
    for (const auto& placed : m_placedSettings) {
      auto it = m_moleculeInfo->settings.find(placed.first);
      if (it == m_moleculeInfo->settings.end() ||
          it->second.size() <= m_newLayer ||
          it->second[m_newLayer] != m_copies[placed.first])
        continue;
      auto& layers = it->second;
      if (placed.second.appended && layers.size() == m_newLayer + 1) {
        layers.pop_back();
        while (layers.size() > placed.second.originalSize &&
               layers.back() == nullptr)
          layers.pop_back();
      } else {
        layers[m_newLayer] = placed.second.displaced;
      }
    }

    m_moleculeInfo->layer.removeLayer(m_moleculeInfo->layer.maxLayer());
  }

protected:
  // What redo() did to one plugin's array, so undo() can reverse exactly that.
  template <typename T>
  struct Placed
  {
    // Pushed onto the end (after any padding) rather than into a slot.
    bool appended = false;
    // What that slot held before, when it was not appended.
    T displaced{};
    size_t originalSize = 0;
  };

  shared_ptr<MoleculeInfo> m_moleculeInfo;
  // The active layer's flags and settings, which the new layer copies.
  map<string, bool> m_enable;
  map<string, Core::LayerDataPtr> m_settings;
  // The new layer's own settings, cloned from m_settings on the first redo().
  map<string, Core::LayerDataPtr> m_copies;
  map<string, Placed<bool>> m_placedEnable;
  map<string, Placed<Core::LayerDataPtr>> m_placedSettings;
  size_t m_newLayer = 0;
  bool m_visible;
  bool m_locked;
};

class ActiveLayerCommand : public QUndoCommand
{
public:
  ActiveLayerCommand(shared_ptr<MoleculeInfo> mol, size_t layer)
    : QUndoCommand(QObject::tr("Modify Layers")),
      m_moleculeInfo(std::move(mol)), m_newActiveLayer(layer)
  {
    m_oldActiveLayer = m_moleculeInfo->layer.activeLayer();
  }

  void redo() override
  {
    m_moleculeInfo->layer.setActiveLayer(m_newActiveLayer);
  }

  void undo() override
  {
    m_moleculeInfo->layer.setActiveLayer(m_oldActiveLayer);
  }

protected:
  shared_ptr<MoleculeInfo> m_moleculeInfo;
  size_t m_oldActiveLayer;
  size_t m_newActiveLayer;
};

class RemoveLayerCommand : public QUndoCommand
{
public:
  RemoveLayerCommand(shared_ptr<MoleculeInfo> mol, size_t layer,
                     RWMolecule* rwmolecule)
    : QUndoCommand(QObject::tr("Modify Layers")),
      m_moleculeInfo(std::move(mol)), m_layer(layer), m_rwmolecule(rwmolecule)
  {
  }

  void redo() override
  {
    m_applied = false;
    // Forget what an earlier redo() took out. The per-plugin arrays grow
    // lazily and can be shorter by the time this runs again, and undo() must
    // only put back what this redo() removed.
    m_enable.clear();
    m_settings.clear();
    if (m_layer >= m_moleculeInfo->visible.size() ||
        m_layer >= m_moleculeInfo->locked.size())
      return;
    // Core::Layer::removeLayer() is a no-op for a layer id that was never
    // created, or when it is the only layer there is (see its comment in
    // layer.cpp). Erasing the visible/locked/enable/settings metadata below
    // regardless would desync them from the core layer, so decline here too.
    if (m_layer > m_moleculeInfo->layer.maxLayer() ||
        m_moleculeInfo->layer.maxLayer() == 0)
      return;

    // Keep the names parallel to the other per-layer vectors before erasing.
    m_moleculeInfo->names.resize(m_moleculeInfo->visible.size());
    m_name = m_moleculeInfo->names[m_layer];
    m_moleculeInfo->names.erase(
      std::next(m_moleculeInfo->names.begin(), m_layer));

    m_visible = m_moleculeInfo->visible[m_layer];
    m_moleculeInfo->visible.erase(
      std::next(m_moleculeInfo->visible.begin(), m_layer));

    m_locked = m_moleculeInfo->locked[m_layer];
    m_moleculeInfo->locked.erase(
      std::next(m_moleculeInfo->locked.begin(), m_layer));

    for (auto& enable : m_moleculeInfo->enable) {
      if (m_layer < enable.second.size()) {
        m_enable[enable.first] = enable.second[m_layer];
        enable.second.erase(std::next(enable.second.begin(), m_layer));
      }
    }

    for (auto& setting : m_moleculeInfo->settings) {
      if (m_layer < setting.second.size()) {
        m_settings[setting.first] = setting.second[m_layer];
        setting.second.erase(std::next(setting.second.begin(), m_layer));
      }
    }
    // removeLayer() can move the active layer (e.g. removing the active
    // layer drops it to the layer below), so undo() needs the pre-removal
    // active layer to restore it later.
    m_oldActiveLayer = m_moleculeInfo->layer.activeLayer();
    // The layer's atoms are kept: removeLayer() moves them into the active
    // layer, so undo() has to know which ones to move back.
    m_atoms.clear();
    const auto& layer = m_moleculeInfo->layer;
    for (Index i = 0; i < layer.atomCount(); ++i) {
      if (layer.getLayerID(i) == m_layer)
        m_atoms.push_back(i);
    }
    m_moleculeInfo->layer.removeLayer(m_layer);
    m_applied = true;
    m_rwmolecule->emitChanged(Molecule::Atoms | Molecule::Layers |
                              Molecule::Modified);
  }

  void undo() override
  {
    // redo() declined to remove anything, so there is nothing to put back and
    // m_visible / m_locked were never recorded.
    if (!m_applied)
      return;

    auto itVisible = m_moleculeInfo->visible.begin() + m_layer;
    m_moleculeInfo->visible.insert(itVisible, m_visible);
    auto itLocked = m_moleculeInfo->locked.begin() + m_layer;
    m_moleculeInfo->locked.insert(itLocked, m_locked);
    // redo() made the names parallel to visible before erasing, so the slot
    // is there; pad anyway in case something shortened them since.
    if (m_moleculeInfo->names.size() < m_layer)
      m_moleculeInfo->names.resize(m_layer);
    m_moleculeInfo->names.insert(
      std::next(m_moleculeInfo->names.begin(), m_layer), m_name);
    // The per-plugin arrays are not kept the same length as the layer count,
    // so pad a short one out to m_layer (with the defaults getSetting() and
    // isActiveLayerEnabled() already treat as "nothing here") rather than
    // inserting past its end.
    for (const auto& enable : m_enable) {
      auto& layers = m_moleculeInfo->enable[enable.first];
      if (layers.size() < m_layer)
        layers.resize(m_layer, false);
      layers.insert(std::next(layers.begin(), m_layer), enable.second);
    }
    for (const auto& setting : m_settings) {
      auto& layers = m_moleculeInfo->settings[setting.first];
      if (layers.size() < m_layer)
        layers.resize(m_layer, nullptr);
      layers.insert(std::next(layers.begin(), m_layer), setting.second);
    }
    m_moleculeInfo->layer.addLayer(m_layer);
    for (Index atom : m_atoms)
      m_moleculeInfo->layer.addAtom(m_layer, atom);
    // Restore the active layer redo() displaced.
    m_moleculeInfo->layer.setActiveLayer(m_oldActiveLayer);
    m_rwmolecule->emitChanged(Molecule::Atoms | Molecule::Layers |
                              Molecule::Modified);
  }

protected:
  shared_ptr<MoleculeInfo> m_moleculeInfo;
  size_t m_layer;

  bool m_visible = true;
  bool m_locked = false;
  std::string m_name;
  bool m_applied = false;
  size_t m_oldActiveLayer = 0;
  RWMolecule* m_rwmolecule;
  vector<Index> m_atoms;
  map<string, Core::LayerDataPtr> m_settings;
  map<string, bool> m_enable;
};
} // namespace

void RWLayerManager::removeLayer(size_t layer, RWMolecule* rwmolecule)
{
  assert(rwmolecule != nullptr);
  rwmolecule->undoStack().beginMacro(QObject::tr("Remove Layer"));
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr) {
    rwmolecule->undoStack().endMacro();
    return;
  }
  // The layer's atoms are not deleted; Layer::removeLayer() moves them into
  // the active layer.
  auto* comm = new RemoveLayerCommand(molecule, layer, rwmolecule);
  comm->setText(QObject::tr("Remove Layer Info"));
  rwmolecule->undoStack().push(comm);
  rwmolecule->undoStack().endMacro();
  // The command's own change notice fires inside the open macro, when
  // QUndoStack::canUndo() is still false, so listeners that update an Undo
  // action from it need another one now that the macro is on the stack.
  rwmolecule->emitChanged(Molecule::Layers | Molecule::Modified);
}

void RWLayerManager::addLayer(RWMolecule* rwmolecule)
{
  assert(rwmolecule != nullptr);
  if (rwmolecule == nullptr)
    return;

  // The command goes on @p rwmolecule's undo stack, so it must act on that
  // molecule's layers -- never on whichever molecule happens to be active
  // (e.g. a plugin still holding a molecule the window has switched away
  // from). Make it the active molecule first, as switching to it would.
  const Core::Molecule* target = &rwmolecule->molecule();
  if (activeMoleculeInfo() != target->layerInfo())
    setActiveMolecule(target);

  rwmolecule->undoStack().beginMacro(QObject::tr("Add Layer"));
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr) {
    rwmolecule->undoStack().endMacro();
    return;
  }
  auto* comm = new AddLayerCommand(molecule);
  comm->setText(QObject::tr("Add Layer Info"));
  rwmolecule->undoStack().push(comm);
  rwmolecule->undoStack().endMacro();
}

void RWLayerManager::setActiveLayer(size_t layer, RWMolecule* rwmolecule)
{
  rwmolecule->undoStack().beginMacro(QObject::tr("Change Layer"));
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr) {
    rwmolecule->undoStack().endMacro();
    return;
  }
  auto* comm = new ActiveLayerCommand(molecule, layer);
  comm->setText(QObject::tr("Change Layer"));
  rwmolecule->undoStack().push(comm);
  rwmolecule->undoStack().endMacro();
}

bool RWLayerManager::visible(size_t layer) const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr || layer >= molecule->visible.size())
    return true; // the default a fresh MoleculeInfo starts with
  return molecule->visible[layer];
}

std::string RWLayerManager::layerName(size_t layer) const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr)
    return std::string();
  return molecule->layerName(layer);
}

bool RWLayerManager::locked(size_t layer) const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr || layer >= molecule->locked.size())
    return false; // the default a fresh MoleculeInfo starts with
  return molecule->locked[layer];
}

void RWLayerManager::flipVisible(size_t layer)
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr || layer >= molecule->visible.size())
    return;
  molecule->visible[layer] = !molecule->visible[layer];
}

void RWLayerManager::flipLocked(size_t layer)
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr || layer >= molecule->locked.size())
    return;
  molecule->locked[layer] = !molecule->locked[layer];
}

void RWLayerManager::addMolecule(const Core::Molecule* mol)
{
  setActiveMolecule(mol);
}

Array<std::pair<size_t, string>> RWLayerManager::activeMoleculeNames() const
{
  auto molecule = activeMoleculeInfo();
  if (molecule == nullptr) {
    return Array<std::pair<size_t, string>>();
  }

  size_t qttyLayer = molecule->layer.layerCount();
  vector<set<string>> active(qttyLayer, set<string>());
  for (const auto& names : molecule->enable) {
    // A plugin's per-layer vector can be longer than the current layer
    // count (e.g. after layers were removed without trimming every
    // plugin's vector to match), so bound i by qttyLayer as well -- indexing
    // active[i] past qttyLayer would otherwise be out of bounds.
    for (size_t i = 0; i < names.second.size() && i < qttyLayer; ++i) {
      if (names.second[i]) {
        active[i].insert(names.first);
      }
    }
  }

  Array<std::pair<size_t, string>> result;
  size_t layer = 0;
  for (const auto& names : active) {
    result.push_back(std::make_pair(layer, "Layer"));
    for (const auto& name : names) {
      result.push_back(std::make_pair(layer, name));
    }
    ++layer;
  }
  return result;
}

} // namespace Avogadro::QtGui
