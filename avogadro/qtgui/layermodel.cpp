/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "layermodel.h"
#include "colortheme.h"
#include "molecule.h"
#include "rwmolecule.h"

#include <avogadro/core/avogadrocore.h>
#include <avogadro/core/moleculeinfo.h>

#include <QtCore/QDebug>
#include <QtCore/QFileInfo>
#include <QtGui/QColor>
#include <QtGui/QFont>
#include <QtGui/QIcon>

#include <limits>

namespace Avogadro::QtGui {

using Core::LayerManager;

namespace {
const int QTTY_COLUMNS = 6;
}

LayerModel::LayerModel(QObject* p) : QAbstractItemModel(p), m_item(0)
{
  // determine if need dark mode or light mode icons
  // e.g. https://www.qt.io/blog/dark-mode-on-windows-11-with-qt-6.5
  loadIcons(colorTheme() == ColorTheme::Dark);
}

void LayerModel::loadIcons(bool darkMode)
{
  QString iconPath = ":icons/fallback/32x32/";

  QString dashedPreviewIconPath = iconPath + "dashed-preview-light.png";
  QString dotsIconPath = iconPath + "dots-light.png";
  QString lockIconPath = iconPath + "lock-light.png";
  QString openLockIconPath = iconPath + "lock-open-light.png";
  QString plusIconPath = iconPath + "plus-light.png";
  QString previewIconPath = iconPath + "preview-light.png";

  if (darkMode) {
    dashedPreviewIconPath = iconPath + "dashed-preview-dark.png";
    dotsIconPath = iconPath + "dots-dark.png";
    lockIconPath = iconPath + "lock-dark.png";
    openLockIconPath = iconPath + "lock-open-dark.png";
    plusIconPath = iconPath + "plus-dark.png";
    previewIconPath = iconPath + "preview-dark.png";
  }

  m_plusIcon = QIcon::fromTheme("list-add", QIcon(plusIconPath));
  m_removeIcon = QIcon::fromTheme(
    "list-remove", QIcon(":/icons/fallback/32x32/edit-delete.png"));
  m_dotsIcon = QIcon::fromTheme("view-more", QIcon(dotsIconPath));
  m_previewIcon = QIcon::fromTheme("view-visible", QIcon(previewIconPath));
  m_previewDashedIcon =
    QIcon::fromTheme("view-hidden", QIcon(dashedPreviewIconPath));
  m_lockIcon = QIcon::fromTheme("lock", QIcon(lockIconPath));
  m_openLockIcon = QIcon::fromTheme("unlock", QIcon(openLockIconPath));
}

QModelIndex LayerModel::parent(const QModelIndex&) const
{
  return QModelIndex();
}

int LayerModel::rowCount(const QModelIndex& p) const
{
  if (p.isValid())
    return 0;
  else
    return m_item;
}

int LayerModel::columnCount(const QModelIndex&) const
{
  return QTTY_COLUMNS;
}

Qt::ItemFlags LayerModel::flags(const QModelIndex&) const
{
  return Qt::ItemIsEnabled;
}

bool LayerModel::setData(const QModelIndex&, const QVariant&, int)
{
  return false;
}

QVariant LayerModel::data(const QModelIndex& idx, int role) const
{
  if (!idx.isValid() || idx.column() > QTTY_COLUMNS)
    return QVariant();
  auto names = activeMoleculeNames();
  // Valid rows are 0..names.size(): the synthetic "+" row is the special
  // case just below, and anything past it would index names[] out of bounds.
  if (idx.row() < 0 || idx.row() > static_cast<int>(names.size()))
    return QVariant();
  if (idx.row() == static_cast<int>(names.size())) {
    if (idx.column() == 0) {
      switch (role) {
        case Qt::DecorationRole:
          return m_plusIcon;
        default:
          return QVariant();
      }
    }
    return QVariant();
  }
  auto name = names[idx.row()].second;
  auto layer = names[idx.row()].first;
  bool isLayer = (name == "Layer");
  if (isLayer) {
    if (idx.column() == ColumnType::Name) {
      switch (role) {
        case Qt::DisplayRole: {
          // A layer a file named (e.g. a CIF disorder group) shows its name
          const std::string layerName = RWLayerManager::layerName(layer);
          if (!layerName.empty())
            return displayLayerName(layerName);
          return QString(tr("Layer %1"))
            .arg(layer + 1); // count starts at 0 internally
        }
        case Qt::FontRole:
          if (layer == getMoleculeLayer().activeLayer()) {
            QFont font;
            font.setBold(true);
            return font;
          } else {
            return QVariant();
          }
        default:
          return QVariant();
      }
    } else if (idx.column() == ColumnType::Menu) {
      if (role == Qt::DecorationRole)
        return m_dotsIcon;
    } else if (idx.column() == ColumnType::Visible) {
      if (role == Qt::DecorationRole) {
        if (visible(layer))
          return m_previewIcon;
        else
          return m_previewDashedIcon;
      }
    } else if (idx.column() == ColumnType::Lock) {
      if (role == Qt::DecorationRole) {
        if (locked(layer))
          return m_lockIcon;
        else
          return m_openLockIcon;
      }
    } else if (idx.column() == ColumnType::Remove) {
      if (role == Qt::DecorationRole)
        return m_removeIcon;
    }
  } else {
    if (idx.column() == ColumnType::Name) {
      switch (role) {
        case Qt::DisplayRole: {
          return "  " + getTranslatedName(name); // should already be translated
        }
      }
    }
  }

  return QVariant();
}

QString LayerModel::displayLayerName(const std::string& name) const
{
  std::string label;
  bool minorSites = false;
  if (Core::parseDisorderLayerName(name, label, minorSites)) {
    const QString text = QString::fromStdString(label);
    if (minorSites)
      return tr("Disorder group %1, minor sites",
                "a crystallographic disorder group label from a CIF file")
        .arg(text);
    return tr("Disorder group %1",
              "a crystallographic disorder group label from a CIF file")
      .arg(text);
  }
  return QString::fromStdString(name);
}

QString LayerModel::getTranslatedName(const std::string& name) const
{
  // This is a bad hack, but whatever..
  // Put all the strings that show up as layer options

  if (name == "Ball and Stick")
    return tr("Ball and Stick");
  else if (name == "Cartoons")
    return tr("Cartoons", "protein ribbon / cartoon rendering");
  else if (name == "Close Contacts")
    return tr("Close Contacts", "rendering of non-covalent close contacts");
  else if (name == "Crystal Lattice")
    return tr("Crystal Lattice");
  else if (name == "Force")
    return tr("Force");
  else if (name == "Labels")
    return tr("Labels");
  else if (name == "Licorice")
    return tr("Licorice", "stick / licorice rendering");
  else if (name == "Non-Covalent")
    return tr("Non-Covalent");
  else if (name == "Polyhedra")
    return tr("Polyhedra");
  else if (name == "QTAIM")
    return tr("QTAIM", "quantum theory of atoms in molecules");
  else if (name == "Reference Axes")
    return tr("Reference Axes");
  else if (name == "Surfaces")
    return tr("Surfaces");
  else if (name == "Symmetry Elements")
    return tr("Symmetry Elements");
  else if (name == "Van der Waals")
    return tr("Van der Waals");
  else if (name == "Van der Waals (AO)")
    return tr("Van der Waals (AO)", "ambient occlusion");
  else if (name == "Volumes")
    return tr("Volumes", "volumetric clouds");
  else if (name == "Wireframe")
    return tr("Wireframe");

  qDebug() << "LayerModel: name didn't match: " << name.c_str();

  return QString(name.c_str());
}

QModelIndex LayerModel::index(int row, int column, const QModelIndex& p) const
{
  // m_item counts one row per layer entry plus the trailing "+" row, so the
  // valid rows are 0..m_item-1 -- row == m_item is one past the "+" row.
  if (!p.isValid())
    if (row >= 0 && row < static_cast<int>(m_item))
      return createIndex(row, column);
  return QModelIndex();
}

void LayerModel::addLayer(RWMolecule* rwmolecule)
{
  addItem();
  RWLayerManager::addLayer(rwmolecule);
}

void LayerModel::addItem()
{
  beginInsertRows(QModelIndex(), m_item, m_item);
  endInsertRows();
  ++m_item;
}

void LayerModel::updateRows()
{
  while (m_item > activeMoleculeNames().size()) {
    beginRemoveRows(QModelIndex(), m_item, m_item);
    endRemoveRows();
    --m_item;
  }
  while (m_item <= activeMoleculeNames().size()) {
    addItem();
  }
  emit dataChanged(createIndex(0, 0), createIndex(m_item, 0));
}

void LayerModel::addMolecule(const Molecule* mol)
{
  RWLayerManager::addMolecule(mol);
  m_item = 0;
  updateRows();

  // addMolecule() runs again each time the user switches back to a molecule.
  connect(mol, &Molecule::changed, this, &LayerModel::updateRows,
          Qt::UniqueConnection);
}

void LayerModel::setActiveLayer(int index, RWMolecule* rwmolecule)
{
  setActiveLayerId(layerForRow(index), rwmolecule);
}

void LayerModel::removeItem(int row, RWMolecule* rwmolecule)
{
  removeLayerId(layerForRow(row), rwmolecule);
}

size_t LayerModel::items() const
{
  return m_item;
}

void LayerModel::flipVisible(size_t row)
{
  if (row > static_cast<size_t>(std::numeric_limits<int>::max()))
    return;
  const size_t layer = layerForRow(static_cast<int>(row));
  if (layer == MaxIndex)
    return;
  setLayerVisible(layer, !layerVisible(layer));
}

void LayerModel::flipLocked(size_t row)
{
  if (row > static_cast<size_t>(std::numeric_limits<int>::max()))
    return;
  const size_t layer = layerForRow(static_cast<int>(row));
  if (layer == MaxIndex)
    return;
  setLayerLocked(layer, !layerLocked(layer));
}

size_t LayerModel::layerCount() const
{
  return LayerManager::layerCount();
}

size_t LayerModel::layerForRow(int row) const
{
  if (row < 0)
    return MaxIndex;
  auto names = activeMoleculeNames();
  // Valid indices into names are 0..names.size()-1: row == names.size() is
  // the synthetic "+" row (see data()'s special case below), and anything
  // beyond that is simply out of range.
  if (static_cast<size_t>(row) >= names.size())
    return MaxIndex;
  return names[static_cast<size_t>(row)].first;
}

bool LayerModel::layerVisible(size_t layer) const
{
  return RWLayerManager::visible(layer);
}

bool LayerModel::layerLocked(size_t layer) const
{
  return RWLayerManager::locked(layer);
}

void LayerModel::setLayerVisible(size_t layer, bool visible)
{
  if (layerVisible(layer) == visible)
    return;
  RWLayerManager::flipVisible(layer);
  if (layerVisible(layer) == visible)
    emitLayerIconChanged(layer, ColumnType::Visible);
}

void LayerModel::setLayerLocked(size_t layer, bool locked)
{
  if (layerLocked(layer) == locked)
    return;
  RWLayerManager::flipLocked(layer);
  if (layerLocked(layer) == locked)
    emitLayerIconChanged(layer, ColumnType::Lock);
}

void LayerModel::setActiveLayerId(size_t layer, RWMolecule* rwmolecule)
{
  // Check here: the manager would push an undo entry for a bad id anyway.
  if (layer >= layerCount())
    return;
  RWLayerManager::setActiveLayer(layer, rwmolecule);
  updateRows();
}

void LayerModel::removeLayerId(size_t layer, RWMolecule* rwmolecule)
{
  // Check here: the manager would push an undo entry for a bad id anyway.
  if (layer >= layerCount())
    return;
  RWLayerManager::removeLayer(layer, rwmolecule);
  updateRows();
}

void LayerModel::emitLayerIconChanged(size_t layer, int column)
{
  // The icons live on the layer's header row, which plugin sub-rows can push
  // away from the layer id -- see layerForRow().
  auto names = activeMoleculeNames();
  for (size_t row = 0; row < names.size(); ++row) {
    if (names[row].first == layer && names[row].second == "Layer") {
      QModelIndex changed = index(static_cast<int>(row), column);
      if (changed.isValid())
        emit dataChanged(changed, changed, { Qt::DecorationRole });
      return;
    }
  }
}

} // namespace Avogadro::QtGui
