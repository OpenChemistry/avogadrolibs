/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

// The meshes Polyhedra::process() builds, and the choice of centers and
// ligands behind them. Nothing here needs OpenGL.

#include "polyhedra.h"

#include <avogadro/core/crystaltools.h>
#include <avogadro/core/layermanager.h>
#include <avogadro/core/moleculeinfo.h>
#include <avogadro/core/spacegroups.h>
#include <avogadro/core/unitcell.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/rendering/geometrynode.h>
#include <avogadro/rendering/groupnode.h>
#include <avogadro/rendering/meshgeometry.h>

#include <QtCore/QCoreApplication>
#include <QtCore/QSettings>
#include <QtCore/QTemporaryDir>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QListWidget>
#include <QtWidgets/QWidget>

#include <Eigen/Geometry>

#include <gtest/gtest.h>

#include <cmath>
#include <initializer_list>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

using namespace Avogadro;
using Avogadro::QtPlugins::Polyhedra;
using Avogadro::Rendering::GeometryNode;
using Avogadro::Rendering::GroupNode;
using Avogadro::Rendering::MeshGeometry;

namespace {

struct ActiveMolecule : Core::LayerManager
{
  static void set(const Core::Molecule* molecule)
  {
    setActiveMolecule(molecule);
  }
};

const std::vector<Vector3> octahedron = { { 1, 0, 0 }, { -1, 0, 0 },
                                          { 0, 1, 0 }, { 0, -1, 0 },
                                          { 0, 0, 1 }, { 0, 0, -1 } };
const std::vector<Vector3> tetrahedron = { { 1, 1, 1 },
                                           { 1, -1, -1 },
                                           { -1, 1, -1 },
                                           { -1, -1, 1 } };

class PolyhedraTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    ASSERT_TRUE(m_settingsDir.isValid());
    m_oldFormat = QSettings::defaultFormat();
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope,
                       m_settingsDir.path());
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope,
                       m_settingsDir.path());
    QSettings().clear();
    ActiveMolecule::set(&m_molecule);
    m_plugin.setEnabled(true);
  }

  void TearDown() override
  {
    ActiveMolecule::set(nullptr);
    QSettings::setDefaultFormat(m_oldFormat);
  }

  // A central atom bonded to ligands at @p length times each direction.
  Index addComplex(unsigned char center, unsigned char ligand,
                   const std::vector<Vector3>& directions, Real length = 2.0,
                   const Vector3& at = Vector3::Zero())
  {
    const Index c = m_molecule.addAtom(center, at).index();
    for (const Vector3& direction : directions) {
      const Index l =
        m_molecule.addAtom(ligand, at + length * direction.normalized())
          .index();
      m_molecule.addBond(c, l, 1);
    }
    return c;
  }

  struct Atom
  {
    unsigned char z;
    Real x, y, z_;
  };

  // A crystal from fractional coordinates, bonded within the cell.
  void makeCell(const Core::UnitCell& cell, std::initializer_list<Atom> atoms)
  {
    m_molecule.setUnitCell(new Core::UnitCell(cell));
    for (const Atom& atom : atoms) {
      m_molecule.addAtom(atom.z,
                         cell.toCartesian(Vector3(atom.x, atom.y, atom.z_)));
    }
    m_molecule.perceiveBondsSimple();
  }

  void rutile()
  {
    const Real u = 0.305;
    makeCell(Core::UnitCell(4.594, 4.594, 2.959, PI / 2, PI / 2, PI / 2),
             { { 22, 0, 0, 0 },
               { 22, 0.5, 0.5, 0.5 },
               { 8, u, u, 0 },
               { 8, 1 - u, 1 - u, 0 },
               { 8, 0.5 + u, 0.5 - u, 0.5 },
               { 8, 0.5 - u, 0.5 + u, 0.5 } });
  }

  void strontiumTitanate()
  {
    makeCell(Core::UnitCell(3.905, 3.905, 3.905, PI / 2, PI / 2, PI / 2),
             { { 38, 0, 0, 0 },
               { 22, 0.5, 0.5, 0.5 },
               { 8, 0.5, 0.5, 0 },
               { 8, 0.5, 0, 0.5 },
               { 8, 0, 0.5, 0.5 } });
  }

  // The rock salt structure: four of each in the conventional cell.
  void rockSalt()
  {
    makeCell(Core::UnitCell(5.64, 5.64, 5.64, PI / 2, PI / 2, PI / 2),
             { { 11, 0, 0, 0 },
               { 11, 0, 0.5, 0.5 },
               { 11, 0.5, 0, 0.5 },
               { 11, 0.5, 0.5, 0 },
               { 17, 0.5, 0, 0 },
               { 17, 0, 0.5, 0 },
               { 17, 0, 0, 0.5 },
               { 17, 0.5, 0.5, 0.5 } });
  }

  void fluorite()
  {
    m_molecule.setUnitCell(
      new Core::UnitCell(5.46, 5.46, 5.46, PI / 2, PI / 2, PI / 2));
    const Core::UnitCell& cell = *m_molecule.unitCell();
    for (const Vector3& corner :
         { Vector3(0, 0, 0), Vector3(0, 0.5, 0.5), Vector3(0.5, 0, 0.5),
           Vector3(0.5, 0.5, 0) }) {
      m_molecule.addAtom(20, cell.toCartesian(corner));
    }
    for (int i = 0; i < 8; ++i) {
      m_molecule.addAtom(
        9, cell.toCartesian(Vector3(i & 1 ? 0.75 : 0.25, i & 2 ? 0.75 : 0.25,
                                    i & 4 ? 0.75 : 0.25)));
    }
    m_molecule.perceiveBondsSimple();
  }

  std::vector<const MeshGeometry*> meshes()
  {
    m_node.clear();
    m_plugin.process(m_molecule, m_node);
    std::vector<const MeshGeometry*> result;
    for (const auto& child : m_node.children()) {
      auto* geometry = dynamic_cast<GeometryNode*>(child.node);
      if (!geometry) {
        ADD_FAILURE() << "unexpected node";
        continue;
      }
      for (auto* drawable : geometry->drawables()) {
        auto* mesh = dynamic_cast<MeshGeometry*>(drawable);
        EXPECT_NE(mesh, nullptr);
        if (mesh)
          result.push_back(mesh);
      }
    }
    return result;
  }

  size_t triangles()
  {
    size_t result = 0;
    for (const auto* mesh : meshes())
      result += mesh->triangleCount();
    return result;
  }

  // Elements of the centers that are drawn.
  std::set<unsigned char> centerColors()
  {
    std::set<unsigned char> result;
    for (const auto* mesh : meshes()) {
      for (Index i = 0; i < m_molecule.atomCount(); ++i) {
        const Vector3ub color = m_molecule.atom(i).color();
        const auto& vertex = mesh->vertices().front().color;
        if (vertex.head<3>() == color)
          result.insert(m_molecule.atomicNumber(i));
      }
    }
    return result;
  }

  // Put text in layer 0 as a file would.
  void restore(const std::string& text)
  {
    m_molecule.layerInfo()->settings["Polyhedra"].push_back(
      std::make_shared<Core::LayerData>(text));
  }

  std::string saved()
  {
    return m_molecule.layerInfo()->settings["Polyhedra"][0]->serialize();
  }

  // Normals point inward and triangles wind counter-clockwise from outside of
  // the polyhedron around @p center.
  static void checkOrientation(const MeshGeometry& mesh, const Vector3f& center)
  {
    const auto& v = mesh.vertices();
    const auto& t = mesh.triangles();
    ASSERT_EQ(v.size(), t.size()) << "flat shading needs separate vertices";
    for (size_t i = 0; i < t.size(); i += 3) {
      EXPECT_EQ(t[i], i);
      EXPECT_EQ(t[i + 1], i + 1);
      EXPECT_EQ(t[i + 2], i + 2);
      const Vector3f a = v[i].vertex;
      const Vector3f outward =
        (v[i + 1].vertex - a).cross(v[i + 2].vertex - a).normalized();
      EXPECT_GT(
        outward.dot((a + v[i + 1].vertex + v[i + 2].vertex) / 3.0f - center),
        0.0f);
      for (size_t k = i; k < i + 3; ++k)
        EXPECT_LT((v[k].normal + outward).norm(), 1e-5f);
    }
  }

  QTemporaryDir m_settingsDir;
  QSettings::Format m_oldFormat = QSettings::NativeFormat;
  QtGui::Molecule m_molecule;
  Polyhedra m_plugin;
  GroupNode m_node;
};

} // namespace

TEST_F(PolyhedraTest, octahedralComplex)
{
  addComplex(26, 8, octahedron);
  const auto result = meshes();
  ASSERT_EQ(result.size(), 1u);
  EXPECT_EQ(result[0]->triangleCount(), 8u);
  checkOrientation(*result[0], Vector3f::Zero());
  const Vector3ub color = m_molecule.atom(0).color();
  for (const auto& vertex : result[0]->vertices()) {
    EXPECT_EQ(vertex.color.head<3>(), color);
    EXPECT_EQ(vertex.color[3], 128);
    EXPECT_NEAR(vertex.vertex.cwiseAbs().sum(), 2.0f, 1e-5f);
  }
}

TEST_F(PolyhedraTest, squarePlanar)
{
  addComplex(78, 17, { { 1, 0, 0 }, { -1, 0, 0 }, { 0, 1, 0 }, { 0, -1, 0 } });
  const auto result = meshes();
  ASSERT_EQ(result.size(), 1u);
  ASSERT_EQ(result[0]->triangleCount(), 4u);

  // Two sides, each on its own side of the plane, facing away from it.
  const auto& v = result[0]->vertices();
  int up = 0;
  for (size_t i = 0; i < v.size(); i += 3) {
    const Vector3f outward = (v[i + 1].vertex - v[i].vertex)
                               .cross(v[i + 2].vertex - v[i].vertex)
                               .normalized();
    EXPECT_NEAR(std::abs(outward.z()), 1.0f, 1e-5f);
    up += outward.z() > 0 ? 1 : 0;
    for (size_t k = i; k < i + 3; ++k) {
      EXPECT_NEAR(v[k].vertex.z(), 0.001f * outward.z(), 1e-6f);
      EXPECT_LT((v[k].normal + outward).norm(), 1e-5f);
    }
  }
  EXPECT_EQ(up, 2);
}

TEST_F(PolyhedraTest, threeLigandsDrawNothing)
{
  addComplex(26, 8, { { 1, 0, 0 }, { -1, 0, 0 }, { 0, 1, 0 } });
  EXPECT_TRUE(meshes().empty());
  EXPECT_EQ(m_node.childCount(), 0u);
}

TEST_F(PolyhedraTest, collinearLigandsDrawNothing)
{
  const Index center = m_molecule.addAtom(26, Vector3::Zero()).index();
  for (Real x : { -4.0, -2.0, 2.0, 4.0 }) {
    m_molecule.addBond(center, m_molecule.addAtom(8, Vector3(x, 0, 0)).index(),
                       1);
  }
  EXPECT_TRUE(meshes().empty());
}

TEST_F(PolyhedraTest, metalNeighborsAreNotLigands)
{
  addComplex(26, 26, octahedron);
  EXPECT_TRUE(meshes().empty());
}

TEST_F(PolyhedraTest, hydrogenIsALigandOfMetalsOnly)
{
  addComplex(26, 1, octahedron, 1.6);
  addComplex(14, 1, tetrahedron, 1.5, Vector3(10, 0, 0));
  EXPECT_EQ(triangles(), 8u);
}

TEST_F(PolyhedraTest, silicateByDefault)
{
  addComplex(14, 8, tetrahedron, 1.62);
  EXPECT_EQ(triangles(), 4u);
}

TEST_F(PolyhedraTest, sulfateAndPhosphateOnlyWithNonMetals)
{
  addComplex(16, 8, tetrahedron, 1.48);
  addComplex(15, 8, tetrahedron, 1.53, Vector3(10, 0, 0));
  EXPECT_EQ(triangles(), 0u);
  m_plugin.nonMetalCentersChanged(true);
  EXPECT_EQ(triangles(), 8u);
  // and carbon is not one of their ligands
  addComplex(16, 6, tetrahedron, 1.8, Vector3(0, 10, 0));
  EXPECT_EQ(triangles(), 8u);
}

TEST_F(PolyhedraTest, germaniumSulfideByDefault)
{
  addComplex(32, 16, tetrahedron, 2.2);
  EXPECT_EQ(triangles(), 4u);
}

TEST_F(PolyhedraTest, thiophosphateOnlyWithNonMetals)
{
  addComplex(15, 16, tetrahedron, 2.05);
  EXPECT_EQ(triangles(), 0u);
  m_plugin.nonMetalCentersChanged(true);
  EXPECT_EQ(triangles(), 4u);
}

TEST_F(PolyhedraTest, siliconNetworksAreNotPolyhedra)
{
  addComplex(14, 14, tetrahedron, 2.35);
  addComplex(14, 6, tetrahedron, 1.87, Vector3(10, 0, 0));
  EXPECT_TRUE(meshes().empty());
}

TEST_F(PolyhedraTest, rutile)
{
  rutile();
  const auto result = meshes();
  ASSERT_EQ(result.size(), 1u);
  EXPECT_EQ(result[0]->triangleCount(), 16u);

  // The corner atom's octahedron is whole, most of it outside the cell.
  const Vector3f lowest = [&] {
    Vector3f low = Vector3f::Constant(1e6f);
    for (const auto& vertex : result[0]->vertices())
      low = low.cwiseMin(vertex.vertex);
    return low;
  }();
  EXPECT_LT(lowest.x(), -1.0f);
}

TEST_F(PolyhedraTest, packedRutile)
{
  rutile();
  // The crystal packing view: atoms on both faces of the cell, so that an atom
  // and its image are both present.
  ASSERT_TRUE(Core::CrystalTools::buildSupercell(
    m_molecule, Vector3(0, 0, 0), Vector3(1.0, 1.0, 1.001),
    Core::CrystalTools::PerceivePeriodicBonds));
  ASSERT_NE(m_molecule.unitCell(), nullptr);
  Index titanium = 0;
  for (Index i = 0; i < m_molecule.atomCount(); ++i)
    titanium += m_molecule.atomicNumber(i) == 22 ? 1 : 0;
  ASSERT_GT(titanium, 2u);
  // Every one an octahedron, not more faces from doubled corners.
  EXPECT_EQ(triangles(), 8u * titanium);
}

TEST_F(PolyhedraTest, duplicateImageAtomsAreOneCorner)
{
  // Four ligands, two of them images of each other a cell length apart, so each
  // is reached both as an atom and as an image; still only four corners.
  m_molecule.setUnitCell(
    new Core::UnitCell(4.0, 10.0, 10.0, PI / 2, PI / 2, PI / 2));
  const Index center = m_molecule.addAtom(26, Vector3(2, 5, 5)).index();
  for (const Vector3& at : { Vector3(0, 5, 5), Vector3(4, 5, 5),
                             Vector3(2, 7, 5), Vector3(2, 5, 7) }) {
    m_molecule.addBond(center, m_molecule.addAtom(8, at).index(), 1);
  }
  const auto found = QtPlugins::PolyhedraCenters::findCoordination(
    m_molecule, std::vector<bool>(m_molecule.atomCount(), true),
    std::vector<bool>(m_molecule.atomCount(), false));
  ASSERT_EQ(found.size(), 1u);
  EXPECT_EQ(found[0].ligands.size(), 4u);
}

TEST_F(PolyhedraTest, filledZeolite)
{
  // Sodalite: filling the cell adds the atoms, but no bonds
  m_molecule.setUnitCell(
    new Core::UnitCell(8.965, 8.965, 8.965, PI / 2, PI / 2, PI / 2));
  const Core::UnitCell* cell = m_molecule.unitCell();
  m_molecule.addAtom(14, cell->toCartesian(Vector3(0.25, 0.5, 0.0)));
  m_molecule.addAtom(8, cell->toCartesian(Vector3(0.1472, 0.1472, 0.5)));
  Core::SpaceGroups::fillUnitCell(m_molecule, 529, 0.25); // I m -3 m
  ASSERT_EQ(m_molecule.atomCount(), 36u);
  ASSERT_EQ(m_molecule.bondCount(), 0u);
  EXPECT_EQ(triangles(), 12u * 4u);
  EXPECT_EQ(centerColors(), std::set<unsigned char>({ 14 }));
}

TEST_F(PolyhedraTest, strontiumTitanate)
{
  strontiumTitanate();
  EXPECT_EQ(triangles(), 8u);
  EXPECT_EQ(centerColors(), std::set<unsigned char>({ 22 }));
  m_plugin.elementToggled(38, true);
  EXPECT_EQ(meshes().size(), 2u);
  EXPECT_EQ(centerColors(), std::set<unsigned char>({ 22, 38 }));
  m_plugin.elementToggled(22, false);
  EXPECT_EQ(centerColors(), std::set<unsigned char>({ 38 }));
}

TEST_F(PolyhedraTest, rockSaltUsesTheFallback)
{
  rockSalt();
  EXPECT_EQ(triangles(), 4u * 8u);
  EXPECT_EQ(centerColors(), std::set<unsigned char>({ 11 }));
}

TEST_F(PolyhedraTest, fluoriteUsesTheFallback)
{
  fluorite();
  EXPECT_EQ(triangles(), 4u * 12u);
  EXPECT_EQ(centerColors(), std::set<unsigned char>({ 20 }));
}

TEST_F(PolyhedraTest, noFallbackWithADefaultCenter)
{
  addComplex(11, 8, octahedron, 2.4);
  EXPECT_EQ(triangles(), 8u);
  m_molecule.addAtom(26, Vector3(20, 0, 0));
  EXPECT_EQ(triangles(), 0u);
}

TEST_F(PolyhedraTest, hiddenLigandIsSkipped)
{
  addComplex(26, 8, octahedron);
  auto info = m_molecule.layerInfo();
  info->layer.addLayer();
  info->visible.push_back(true);
  info->enable["Polyhedra"].resize(2, false);
  info->layer.addAtom(1, 6);
  // A visible layer with the plugin off still supplies ligands.
  EXPECT_EQ(triangles(), 8u);
  info->visible[1] = false;
  const auto result = meshes();
  ASSERT_EQ(result.size(), 1u);
  EXPECT_EQ(result[0]->triangleCount(), 6u); // a square pyramid
}

TEST_F(PolyhedraTest, disabledOnTheCentersLayer)
{
  addComplex(26, 8, octahedron);
  m_plugin.setEnabled(false);
  EXPECT_TRUE(meshes().empty());
}

TEST_F(PolyhedraTest, opacitySelectsThePass)
{
  addComplex(26, 8, octahedron);
  auto result = meshes();
  ASSERT_EQ(result.size(), 1u);
  EXPECT_EQ(result[0]->renderPass(), Rendering::TranslucentPass);
  EXPECT_EQ(result[0]->opacity(), 128);

  m_plugin.opacityChanged(100);
  result = meshes();
  ASSERT_EQ(result.size(), 1u);
  EXPECT_EQ(result[0]->renderPass(), Rendering::SolidPass);
  EXPECT_EQ(result[0]->vertices().front().color[3], 255);

  m_plugin.opacityChanged(0);
  EXPECT_TRUE(meshes().empty());
}

TEST_F(PolyhedraTest, oneMeshPerColor)
{
  addComplex(26, 8, octahedron);
  addComplex(26, 8, octahedron, 2.0, Vector3(10, 0, 0));
  addComplex(29, 8, octahedron, 2.0, Vector3(0, 10, 0));
  const auto result = meshes();
  ASSERT_EQ(result.size(), 2u);
  size_t total = 0;
  for (const auto* mesh : result) {
    total += mesh->triangleCount();
    for (const auto& vertex : mesh->vertices())
      EXPECT_EQ(vertex.color, mesh->vertices().front().color);
  }
  EXPECT_EQ(total, 24u);
}

TEST_F(PolyhedraTest, overridesRoundTrip)
{
  strontiumTitanate();
  restore("0.25 false on:38 off:22");
  EXPECT_EQ(centerColors(), std::set<unsigned char>({ 38 }));
  EXPECT_EQ(saved(), "0.25 false off:22 on:38");
  // not stored in the application settings
  EXPECT_TRUE(QSettings().allKeys().isEmpty());
}

TEST_F(PolyhedraTest, badOverridesAreIgnored)
{
  addComplex(26, 8, octahedron);
  restore("7 maybe on:0 on:999 on:-3 off: on:x 26 -26 off:26.5 on:38");
  meshes();
  EXPECT_EQ(saved(), "1 false on:38");
}

TEST_F(PolyhedraTest, preferencesPersist)
{
  m_plugin.opacityChanged(30);
  m_plugin.nonMetalCentersChanged(true);
  m_plugin.elementToggled(26, false);
  QSettings settings;
  EXPECT_FLOAT_EQ(settings.value("polyhedra/opacity").toFloat(), 0.3f);
  EXPECT_TRUE(settings.value("polyhedra/nonMetalCenters").toBool());
  EXPECT_EQ(settings.allKeys().size(), 2);
}

TEST_F(PolyhedraTest, elementList)
{
  strontiumTitanate();
  m_molecule.addAtom(16, Vector3(20, 0, 0));
  // open before the first process()
  std::unique_ptr<QWidget> panel(m_plugin.setupWidget());
  ASSERT_NE(panel, nullptr);
  auto* list = panel->findChild<QListWidget*>("polyhedraElements");
  ASSERT_NE(list, nullptr);
  EXPECT_EQ(list->count(), 0);

  auto state = [list] {
    std::map<int, bool> result;
    for (int i = 0; i < list->count(); ++i)
      result[list->item(i)->data(Qt::UserRole).toInt()] =
        list->item(i)->checkState() == Qt::Checked;
    return result;
  };
  using State = std::map<int, bool>;

  int changes = 0;
  QObject::connect(&m_plugin, &Polyhedra::drawablesChanged, &m_plugin,
                   [&changes] { ++changes; });
  meshes();
  EXPECT_EQ(changes, 0);
  EXPECT_EQ(state(), State({ { 22, true }, { 38, false } }));

  // clicking an item stores an override, and rebuilding from within the
  // signal keeps the item alive
  QObject::connect(&m_plugin, &Polyhedra::drawablesChanged, &m_plugin,
                   [this] { meshes(); });
  QListWidgetItem* strontium = list->item(1);
  strontium->setCheckState(Qt::Checked);
  EXPECT_EQ(changes, 1);
  EXPECT_EQ(list->item(1), strontium);
  EXPECT_EQ(saved(), "0.5 false on:38");

  auto* nonMetals = panel->findChild<QCheckBox*>("polyhedraNonMetals");
  ASSERT_NE(nonMetals, nullptr);
  nonMetals->click();
  EXPECT_EQ(state(), State({ { 16, true }, { 22, true }, { 38, true } }));

  // a change of elements
  m_molecule.setAtomicNumber(1, 40); // Ti to Zr
  meshes();
  EXPECT_EQ(state(), State({ { 16, true }, { 38, true }, { 40, true } }));
}
