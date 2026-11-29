/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTGUI_LAYERMANAGER_H
#define AVOGADRO_QTGUI_LAYERMANAGER_H

#include "avogadroqtguiexport.h"

#include <avogadro/core/layermanager.h>
#include <algorithm>
#include <memory>
#include <vector>

namespace Avogadro::QtGui {

/**
 * @class PluginLayerManager pluginlayermanager.h
 * <avogadro/qtgui/pluginlayermanager.h>
 * @brief The PluginLayerManager class is a set of common layer dependent
 * operators useful for Layer dependent QtPlugins.
 */
class AVOGADROQTGUI_EXPORT PluginLayerManager : protected Core::LayerManager
{
public:
  /**
   * @class Snapshot
   * @brief Per-call cache of everything a render loop asks the manager.
   *
   * atomEnabled(), getLayerID() and getSetting() each resolve the active
   * molecule and look the plugin name up in a std::map. A Snapshot does that
   * once, then answers the same questions with array lookups. It gives the
   * same answers as the PluginLayerManager methods of the same name, and is
   * meant to live for a single process() call: it holds the layer state and
   * raw pointers into the settings, so build a new one after anything that
   * edits layers.
   */
  template <typename T>
  class Snapshot
  {
  public:
    /** @return same as PluginLayerManager::atomEnabled(@p atom) */
    bool atomEnabled(Index atom) const
    {
      return layerEnabled(getLayerID(atom));
    }

    /** @return if @p layer is enabled by the plugin and visible; MaxIndex (an
     * atom in no layer) is never enabled. */
    bool layerEnabled(size_t layer) const
    {
      return layer < m_enabled.size() && m_enabled[layer];
    }

    /** @return if @p layer is visible, by the same definition atoms use: a
     * layer past the visibility list, or MaxIndex (an atom in no layer), is
     * not visible. */
    bool layerVisible(size_t layer) const
    {
      return layer < m_visible.size() && m_visible[layer];
    }

    /** @return if a bond between atoms in @p layer1 and @p layer2 is drawn:
     * neither end may be on a hidden layer, and at least one end's layer must
     * have the plugin enabled. */
    bool bondEnabled(size_t layer1, size_t layer2) const
    {
      // m_enabled is the plugin's flag and visible, which is the same as the
      // plugin's flag once both ends are known to be visible
      return bondDrawn(layerVisible(layer1), layerVisible(layer2),
                       layerEnabled(layer1), layerEnabled(layer2));
    }

    /** @return same as PluginLayerManager::getLayerID(@p atom) */
    size_t getLayerID(Index atom) const
    {
      return m_info ? m_info->layer.getLayerID(atom) : MaxIndex;
    }

    /** @return same as PluginLayerManager::getSetting<T>(@p layer); MaxIndex
     * is the active layer. */
    T* setting(size_t layer) const
    {
      if (!m_info)
        return nullptr;
      if (layer == MaxIndex)
        layer = m_activeLayer;
      // Settings are created lazily, on first use, by the real getSetting():
      // that keeps the molecule's settings arrays (which the CJSON writer
      // saves) exactly what the per-call API would have left behind.
      if (layer < m_settings.size()) {
        if (m_settings[layer] == nullptr)
          m_settings[layer] = m_manager->getSetting<T>(layer);
        return m_settings[layer];
      }
      return m_manager->getSetting<T>(layer);
    }

  private:
    friend class PluginLayerManager;
    Snapshot() = default;

    PluginLayerManager* m_manager = nullptr;
    std::shared_ptr<Core::MoleculeInfo> m_info;
    // m_enabled[layer]: enabled by the plugin and visible
    std::vector<char> m_enabled;
    // m_visible[layer]: the layer is shown
    std::vector<char> m_visible;
    size_t m_activeLayer = 0;
    // Lazily filled cache of getSetting<T>(layer) for every layer and the
    // active layer; nullptr means "not fetched yet".
    mutable std::vector<T*> m_settings;
  };

  /** Capture the layer state of the active molecule for one render pass.
   * Settings entries are created lazily, only for layers actually queried. */
  template <typename T>
  Snapshot<T> snapshot()
  {
    Snapshot<T> snap;
    snap.m_manager = this;
    snap.m_info = activeMoleculeInfo();
    if (!snap.m_info)
      return snap;

    snap.m_visible.resize(snap.m_info->visible.size());
    for (size_t i = 0; i < snap.m_visible.size(); ++i)
      snap.m_visible[i] = snap.m_info->visible[i] ? 1 : 0;

    auto it = snap.m_info->enable.find(m_name);
    if (it != snap.m_info->enable.end()) {
      const auto& enable = it->second;
      snap.m_enabled.resize(enable.size());
      for (size_t i = 0; i < enable.size(); ++i)
        snap.m_enabled[i] = enabledAndVisible(*snap.m_info, enable, i) ? 1 : 0;
    }

    // The active layer can be one past the last layer, so cache it too.
    snap.m_activeLayer = snap.m_info->layer.activeLayer();
    snap.m_settings.assign(
      std::max(snap.m_info->layer.layerCount(), snap.m_activeLayer + 1),
      nullptr);
    return snap;
  }

  PluginLayerManager(const std::string& name = "undef");

  ~PluginLayerManager();

  /** @return if the active layer in the molecule is locked. */
  bool activeLayerLocked() const;
  bool atomLocked(size_t atom) const;

  /** check if there's existent data in the key and reload it in the custom
   * class. */
  template <typename T>
  void load()
  {
    auto info = activeMoleculeInfo();
    if (info != nullptr)
      loadInfo<T>(*info);
  }

  /** @return if the plugin is enabled in any layer */
  bool isEnabled() const;

  /** @return if the plugin is enabled in the active layer */
  bool isActiveLayerEnabled() const;

  /** set active layer @p enable */
  void setEnabled(bool enable);

  /** @return @p atom layer enabled globally and in plugin */
  bool atomEnabled(Index atom) const;

  /** @return @p atom layer enabled globally, in plugin and in @p layer */
  bool atomEnabled(size_t layer, Index atom) const;

  /** @return if @p atom1 or @p atom2 is enabled */
  bool bondEnabled(Index atom1, Index atom2) const;

  /** @return layer id from @p atom */
  size_t getLayerID(Index atom) const;
  /** @return layer count */
  size_t layerCount() const;

  /** @return custom data T derived from LayerData. if @p layer is equal to
   * MaxIndex returns activeLayer */
  template <typename T>
  T* getSetting(size_t layer = MaxIndex)
  {
    auto info = activeMoleculeInfo();
    if (info == nullptr)
      return nullptr;

    if (layer == MaxIndex) {
      layer = info->layer.activeLayer();
    }

    if (info->settings.find(m_name) == info->settings.end()) {
      info->settings[m_name] = Core::Array<Core::LayerDataPtr>();
    }

    // Settings read from a file are plain LayerData until converted to T.
    // The plugin's process() may never have run (e.g. the plugin is disabled
    // but its settings widget is open), so convert here before the cast.
    loadInfo<T>(*info);

    // do we need to create new layers in the array?
    while (info->settings[m_name].size() < layer + 1) {
      info->settings[m_name].push_back(std::make_shared<T>());
    }
    // An existing slot can still be null -- a layer that had no settings for
    // this plugin, from a file or from AddLayerCommand -- and callers
    // dereference what they get back.
    if (info->settings[m_name][layer] == nullptr)
      info->settings[m_name][layer] = std::make_shared<T>();
    // Borrowed: the Array keeps ownership, callers only read through this.
    // Safe: loadInfo() made every existing slot a T.
    return static_cast<T*>(info->settings[m_name][layer].get());
  }

private:
  /** Rebuild any settings of this plugin read from a file as T, once. CJSON
   * reading can only construct the LayerData base, since io cannot know the
   * plugin's type. */
  template <typename T>
  void loadInfo(Core::MoleculeInfo& info)
  {
    if (info.loaded.find(m_name) != info.loaded.end())
      return;
    auto found = info.settings.find(m_name);
    if (found != info.settings.end()) {
      for (auto& slot : found->second) {
        // A null slot means this layer has no settings for this plugin;
        // leave it null. Every other slot has to be rebuilt as a T, empty
        // getSave() included, because getSetting() static_casts to T*.
        if (slot == nullptr)
          continue;
        auto aux = std::make_shared<T>();
        aux->deserialize(slot->getSave());
        slot = aux;
      }
    }
    info.loaded.insert(m_name);
  }

  // visible is sized per layer independently of Layer itself, so bounds check
  // it separately rather than assuming the two agree. A layer past the list
  // (or MaxIndex, an atom in no layer) is not visible or enabled.
  static bool layerVisible(const Core::MoleculeInfo& info, size_t layer)
  {
    return layer < info.visible.size() && info.visible[layer];
  }

  static bool layerEnabled(const std::vector<bool>& enable, size_t layer)
  {
    return layer < enable.size() && enable[layer];
  }

  static bool enabledAndVisible(const Core::MoleculeInfo& info,
                                const std::vector<bool>& enable, size_t layer)
  {
    return layerEnabled(enable, layer) && layerVisible(info, layer);
  }

  // The bond rule, for both the manager and its Snapshot: a bond is never
  // drawn to an atom on a hidden layer, whichever plugin draws it; otherwise
  // one end's layer having the plugin enabled is enough.
  static bool bondDrawn(bool visible1, bool visible2, bool enabled1,
                        bool enabled2)
  {
    return visible1 && visible2 && (enabled1 || enabled2);
  }

  // layer key identifier
  std::string m_name;
};

} // namespace Avogadro::QtGui

#endif
