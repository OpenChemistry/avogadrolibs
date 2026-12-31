/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "polyhedra.h"

#include <avogadro/core/array.h>
#include <avogadro/core/convexhull.h>
#include <avogadro/core/crystaltools.h>
#include <avogadro/core/elements.h>
#include <avogadro/core/unitcell.h>
#include <avogadro/core/utilities.h>
#include <avogadro/qtgui/elementtranslator.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/rendering/geometrynode.h>
#include <avogadro/rendering/groupnode.h>
#include <avogadro/rendering/meshgeometry.h>

#include <QtCore/QPointer>
#include <QtCore/QSettings>
#include <QtCore/QSignalBlocker>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QFormLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QListWidget>
#include <QtWidgets/QSlider>
#include <QtWidgets/QWidget>

#include <algorithm>
#include <array>
#include <cmath>
#include <locale>
#include <sstream>

namespace Avogadro::QtPlugins {

using Core::Array;
using Core::Elements;
using QtGui::PluginLayerManager;
using Rendering::GeometryNode;
using Rendering::MeshGeometry;

namespace PolyhedraCenters {

namespace {

// Ligand positions closer than this are one corner: a packed cell can hold an
// atom and also reach it as a periodic image.
constexpr Real samePosition = 0.1;

bool isNonMetalCenter(unsigned char z)
{
  switch (z) {
    case 5:  // B
    case 15: // P
    case 16: // S
    case 17: // Cl
    case 33: // As
    case 34: // Se
    case 35: // Br
    case 51: // Sb
    case 52: // Te
    case 53: // I
      return true;
    default:
      return false;
  }
}

// Large ions whose many neighbors make polyhedra that hide the others, e.g.
// Sr in SrTiO3.
bool isExcludedMetal(unsigned char z)
{
  switch (z) {
    case 3:  // Li
    case 11: // Na
    case 19: // K
    case 20: // Ca
    case 37: // Rb
    case 38: // Sr
    case 55: // Cs
    case 56: // Ba
    case 87: // Fr
    case 88: // Ra
      return true;
    default:
      return false;
  }
}

bool isDefaultCenter(unsigned char z)
{
  const bool siliconOrGermanium = z == 14 || z == 32;
  return siliconOrGermanium || (Elements::isMetal(z) && !isExcludedMetal(z));
}

} // namespace

bool isEligible(unsigned char z, bool nonMetalCenters)
{
  return Elements::isMetal(z) || z == 14 || z == 32 ||
         (nonMetalCenters && isNonMetalCenter(z));
}

bool useFallback(const std::set<unsigned char>& elements)
{
  return std::none_of(elements.begin(), elements.end(), isDefaultCenter);
}

bool isCenter(unsigned char z, const Options& options, bool fallback)
{
  if (!isEligible(z, options.nonMetalCenters))
    return false;
  if (auto found = options.overrides.find(z); found != options.overrides.end())
    return found->second;
  return isDefaultCenter(z) || isNonMetalCenter(z) ||
         (fallback && isExcludedMetal(z));
}

bool isLigand(unsigned char center, unsigned char ligand)
{
  // dummy atoms and other custom types are not neighbors in this sense
  if (ligand == 0 || ligand >= CustomElementMin)
    return false;
  if (Elements::isMetal(center))
    return !Elements::isMetal(ligand);
  switch (ligand) {
    case 7:  // N
    case 8:  // O
    case 9:  // F
    case 16: // S
    case 17: // Cl
    case 34: // Se
    case 35: // Br
    case 53: // I
      return true;
    default:
      return false;
  }
}

std::vector<Coordination> findCoordination(const Core::Molecule& molecule,
                                           const std::vector<bool>& center,
                                           const std::vector<bool>& hidden)
{
  std::vector<Coordination> result;
  const Index count = molecule.atomCount();
  if (center.size() != count || hidden.size() != count ||
      std::find(center.begin(), center.end(), true) == center.end())
    return result;

  const Core::UnitCell* cell = molecule.unitCell();
  std::vector<std::vector<Vector3>> ligands(count);
  auto addLigand = [&](Index atom, Index ligand, const Vector3i& offset,
                       int sign) {
    if (!center[atom] || hidden[ligand] ||
        !isLigand(molecule.atomicNumber(atom), molecule.atomicNumber(ligand)))
      return;
    Vector3 position = molecule.atomPosition3d(ligand);
    if (cell) {
      position += cell->imageOffset(sign * offset.x(), sign * offset.y(),
                                    sign * offset.z());
    }
    for (const Vector3& other : ligands[atom]) {
      if ((other - position).norm() < samePosition)
        return;
    }
    ligands[atom].push_back(position);
  };

  // A bond joins atom1 to atom2 + offset, and so atom2 to atom1 - offset.
  const auto bonds = Core::CrystalTools::perceivePeriodicBonds(molecule);
  for (const auto& bond : bonds) {
    if (bond.atom1 >= count || bond.atom2 >= count)
      continue;
    addLigand(bond.atom1, bond.atom2, bond.offset, 1);
    addLigand(bond.atom2, bond.atom1, bond.offset, -1);
  }

  for (Index i = 0; i < count; ++i) {
    if (ligands[i].size() >= 4)
      result.push_back({ i, std::move(ligands[i]) });
  }
  return result;
}

} // namespace PolyhedraCenters

namespace {

// Each side of a flat polyhedron is moved this far (Angstrom) along its own
// outward direction, so that opaque sides do not fight for the same depth.
constexpr float planarOffset = 0.005f;

// The triangles of one color and opacity. The POV-Ray export needs one color
// per mesh, and the VRML export three vertices per triangle, in order.
struct Batch
{
  Array<Vector3f> vertices;
  Array<Vector3f> normals;
  Array<unsigned int> indices;

  // MeshGeometry lights meshes by inward normals, but culls by winding, which
  // stays counter-clockwise seen from outside.
  void addTriangle(const Vector3f& a, const Vector3f& b, const Vector3f& c,
                   const Vector3f& outward)
  {
    for (const Vector3f& vertex : { a, b, c }) {
      indices.push_back(static_cast<unsigned int>(vertices.size()));
      vertices.push_back(vertex);
      normals.push_back(-outward);
    }
  }
};

using Color = std::array<unsigned char, 4>; // rgb and opacity

void addHull(Batch& batch, const std::vector<Vector3>& ligands)
{
  Array<Vector3> points;
  for (const Vector3& ligand : ligands)
    points.push_back(ligand);
  const Core::ConvexHull hull = Core::convexHull(points);

  for (size_t i = 0; i < hull.triangles.size(); ++i) {
    const auto& t = hull.triangles[i];
    const Vector3f a = points[t[0]].cast<float>();
    const Vector3f b = points[t[1]].cast<float>();
    const Vector3f c = points[t[2]].cast<float>();
    const Vector3f normal = hull.normals[i].cast<float>();
    if (hull.planar) {
      const Vector3f shift = planarOffset * normal;
      batch.addTriangle(a + shift, b + shift, c + shift, normal);
      batch.addTriangle(a - shift, c - shift, b - shift, -normal);
    } else {
      batch.addTriangle(a, b, c, normal);
    }
  }
}

} // namespace

struct LayerPolyhedra : Core::LayerData
{
  // The panel is parented elsewhere (a dock), which may delete it first.
  QPointer<QWidget> widget;
  float opacity = 0.5f;
  PolyhedraCenters::Options options;
  // Elements of the molecule at the last process(), for the list. Not saved.
  std::set<unsigned char> elements;

  LayerPolyhedra()
  {
    QSettings settings;
    setOpacity(settings.value("polyhedra/opacity", 0.5).toFloat());
    options.nonMetalCenters =
      settings.value("polyhedra/nonMetalCenters", false).toBool();
  }

  explicit LayerPolyhedra(const std::string& text) { deserialize(text); }

  ~LayerPolyhedra() override
  {
    if (widget)
      widget->deleteLater();
  }

  void setOpacity(float value)
  {
    if (std::isfinite(value))
      opacity = std::clamp(value, 0.0f, 1.0f);
  }

  // "opacity nonMetalCenters [on:Z | off:Z]..."
  std::string serialize() final
  {
    std::ostringstream output;
    output.imbue(std::locale::classic());
    output << opacity << " " << boolToString(options.nonMetalCenters);
    for (const auto& [z, center] : options.overrides)
      output << (center ? " on:" : " off:") << static_cast<int>(z);
    return output.str();
  }

  void deserialize(std::string text) final
  {
    std::istringstream input(text);
    std::string token;
    if (input >> token) {
      // older locales may have written a decimal comma
      std::replace(token.begin(), token.end(), ',', '.');
      if (auto value = Core::lexicalCast<float>(token))
        setOpacity(*value);
    }
    if (input >> token && (token == "true" || token == "false"))
      options.nonMetalCenters = stringToBool(token);
    while (input >> token) {
      const bool on = token.rfind("on:", 0) == 0;
      if (!on && token.rfind("off:", 0) != 0)
        continue;
      const std::string number = token.substr(on ? 3 : 4);
      // lexicalCast alone would accept a prefix, such as 26 from "26.5"
      if (number.find_first_not_of("0123456789") != std::string::npos)
        continue;
      auto z = Core::lexicalCast<int>(number);
      if (z && *z > 0 && *z < CustomElementMin)
        options.overrides[static_cast<unsigned char>(*z)] = on;
    }
  }

  LayerData* clone() final
  {
    auto* copy = new LayerPolyhedra(serialize());
    copy->elements = elements;
    return copy;
  }

  void setupWidget(Polyhedra* slot)
  {
    if (widget)
      return;
    widget = new QWidget(qobject_cast<QWidget*>(slot->parent()));
    auto* form = new QFormLayout(widget);

    auto* slider = new QSlider(Qt::Horizontal);
    slider->setObjectName("polyhedraOpacity");
    slider->setRange(0, 100);
    slider->setValue(static_cast<int>(std::lround(opacity * 100)));
    QObject::connect(slider, &QSlider::valueChanged, slot,
                     &Polyhedra::opacityChanged);
    form->addRow(Polyhedra::tr("Opacity"), slider);

    auto* check = new QCheckBox(Polyhedra::tr("Non-metal centers"));
    check->setObjectName("polyhedraNonMetals");
    check->setChecked(options.nonMetalCenters);
    QObject::connect(check, &QCheckBox::clicked, slot,
                     &Polyhedra::nonMetalCentersChanged);
    form->addRow(check);

    auto* list = new QListWidget;
    list->setObjectName("polyhedraElements");
    auto* label = new QLabel(
      Polyhedra::tr("Center elements:", "atoms that get a polyhedron"));
    label->setBuddy(list);
    list->setAccessibleName(
      Polyhedra::tr("Center elements", "atoms that get a polyhedron"));
    QObject::connect(list, &QListWidget::itemChanged, slot,
                     [slot](QListWidgetItem* item) {
                       slot->elementToggled(item->data(Qt::UserRole).toInt(),
                                            item->checkState() == Qt::Checked);
                     });
    form->addRow(label);
    form->addRow(list);
  }

  // Show the eligible elements and whether each is currently a center.
  void updateWidget()
  {
    if (!widget)
      return;
    auto* list = widget->findChild<QListWidget*>("polyhedraElements");
    if (!list)
      return;

    std::vector<unsigned char> eligible;
    for (unsigned char z : elements) {
      if (PolyhedraCenters::isEligible(z, options.nonMetalCenters))
        eligible.push_back(z);
    }

    const QSignalBlocker blocker(list);
    // Keep the items when possible: this can run while one is being toggled.
    bool same = list->count() == static_cast<int>(eligible.size());
    for (int i = 0; same && i < list->count(); ++i)
      same = list->item(i)->data(Qt::UserRole).toInt() == eligible[i];
    if (!same) {
      list->clear();
      for (unsigned char z : eligible) {
        auto* item =
          new QListWidgetItem(QtGui::ElementTranslator::name(z), list);
        item->setData(Qt::UserRole, static_cast<int>(z));
        item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable |
                       Qt::ItemIsUserCheckable);
      }
    }
    const bool fallback = PolyhedraCenters::useFallback(elements);
    for (int i = 0; i < list->count(); ++i) {
      list->item(i)->setCheckState(
        PolyhedraCenters::isCenter(eligible[i], options, fallback)
          ? Qt::Checked
          : Qt::Unchecked);
    }
  }
};

Polyhedra::Polyhedra(QObject* p) : ScenePlugin(p)
{
  m_layerManager = PluginLayerManager(m_name);
}

Polyhedra::~Polyhedra() = default;

void Polyhedra::process(const QtGui::Molecule& molecule,
                        Rendering::GroupNode& node)
{
  m_layerManager.load<LayerPolyhedra>();
  auto layers = m_layerManager.snapshot<LayerPolyhedra>();

  const Index count = molecule.atomCount();
  std::set<unsigned char> elements;
  for (Index i = 0; i < count; ++i)
    elements.insert(molecule.atomicNumber(i));
  const bool fallback = PolyhedraCenters::useFallback(elements);

  std::vector<bool> center(count, false);
  std::vector<bool> hidden(count, false);
  std::set<size_t> enabledLayers;
  for (Index i = 0; i < count; ++i) {
    const size_t layer = layers.getLayerID(i);
    hidden[i] = !layers.layerVisible(layer);
    if (!layers.layerEnabled(layer))
      continue;
    enabledLayers.insert(layer);
    const LayerPolyhedra* data = layers.setting(layer);
    center[i] = data->opacity > 0.0f &&
                PolyhedraCenters::isCenter(molecule.atomicNumber(i),
                                           data->options, fallback);
  }

  // Refresh the element lists, including that of an active layer with no atoms
  // to draw, as its panel may be open.
  auto refresh = [&](LayerPolyhedra* data) {
    if (data) {
      data->elements = elements;
      data->updateWidget();
    }
  };
  refresh(layers.setting(MaxIndex));
  for (size_t layer : enabledLayers)
    refresh(layers.setting(layer));

  std::map<Color, Batch> batches;
  for (const auto& site :
       PolyhedraCenters::findCoordination(molecule, center, hidden)) {
    const LayerPolyhedra* data = layers.setting(layers.getLayerID(site.center));
    const auto alpha =
      static_cast<unsigned char>(std::lround(data->opacity * 255));
    if (alpha == 0)
      continue;
    const Vector3ub color = molecule.atom(site.center).color();
    addHull(batches[{ color[0], color[1], color[2], alpha }], site.ligands);
  }

  GeometryNode* geometry = nullptr;
  for (const auto& [color, batch] : batches) {
    if (batch.indices.empty())
      continue;
    if (!geometry) {
      geometry = new GeometryNode;
      node.addChild(geometry);
    }
    auto* mesh = new MeshGeometry;
    geometry->addDrawable(mesh);
    mesh->setColor(Vector3ub(color[0], color[1], color[2]));
    mesh->setOpacity(color[3]);
    mesh->addVertices(batch.vertices, batch.normals);
    mesh->addTriangles(batch.indices);
    mesh->setRenderPass(color[3] == 255 ? Rendering::SolidPass
                                        : Rendering::TranslucentPass);
  }
}

QWidget* Polyhedra::setupWidget()
{
  auto* data = m_layerManager.getSetting<LayerPolyhedra>();
  if (!data)
    return nullptr;
  data->setupWidget(this);
  data->updateWidget();
  return data->widget;
}

void Polyhedra::opacityChanged(int value)
{
  auto* data = m_layerManager.getSetting<LayerPolyhedra>();
  if (!data)
    return;
  const float opacity = std::clamp(value, 0, 100) / 100.0f;
  if (opacity != data->opacity) {
    data->opacity = opacity;
    emit drawablesChanged();
  }
  QSettings().setValue("polyhedra/opacity", opacity);
}

void Polyhedra::nonMetalCentersChanged(bool allow)
{
  auto* data = m_layerManager.getSetting<LayerPolyhedra>();
  if (!data)
    return;
  if (allow != data->options.nonMetalCenters) {
    data->options.nonMetalCenters = allow;
    data->updateWidget();
    emit drawablesChanged();
  }
  QSettings().setValue("polyhedra/nonMetalCenters", allow);
}

void Polyhedra::elementToggled(int atomicNumber, bool center)
{
  auto* data = m_layerManager.getSetting<LayerPolyhedra>();
  if (!data || atomicNumber <= 0 || atomicNumber >= CustomElementMin)
    return;
  data->options.overrides[static_cast<unsigned char>(atomicNumber)] = center;
  emit drawablesChanged();
}

} // namespace Avogadro::QtPlugins
