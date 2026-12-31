/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTPLUGINS_POLYHEDRA_H
#define AVOGADRO_QTPLUGINS_POLYHEDRA_H

#include <avogadro/core/avogadrocore.h>
#include <avogadro/core/vector.h>
#include <avogadro/qtgui/sceneplugin.h>

#include <map>
#include <set>
#include <string>
#include <vector>

namespace Avogadro {

namespace Core {
class Molecule;
}

namespace QtPlugins {

/** Which atoms get coordination polyhedra, and around which neighbors. */
namespace PolyhedraCenters {

struct Options
{
  /** Also allow B, P, S, As, Se, Sb, Te, Cl, Br and I. */
  bool nonMetalCenters = false;
  /** Per element choices that override the default, by atomic number. */
  std::map<unsigned char, bool> overrides;
};

/** @return true if element @p z can be a center at all. */
bool isEligible(unsigned char z, bool nonMetalCenters);

/**
 * @return true if a molecule with these elements has no default metal, Si or
 * Ge center, so that the alkali and alkaline earth metals (NaCl, CaF2) count.
 */
bool useFallback(const std::set<unsigned char>& elements);

/** @return true if atoms of element @p z are polyhedron centers. */
bool isCenter(unsigned char z, const Options& options, bool fallback);

/** @return true if element @p ligand can be a corner around @p center. */
bool isLigand(unsigned char center, unsigned char ligand);

/** A center atom and the positions of its ligands, in Angstrom. */
struct Coordination
{
  Index center;
  std::vector<Vector3> ligands;
};

/**
 * The coordination environments of the atoms flagged in @p center that have at
 * least four ligands at distinct positions. In a unit cell the ligands include
 * periodic images, so they can lie outside the cell.
 *
 * @param center One flag per atom.
 * @param hidden One flag per atom; hidden atoms are not ligands.
 */
std::vector<Coordination> findCoordination(const Core::Molecule& molecule,
                                           const std::vector<bool>& center,
                                           const std::vector<bool>& hidden);

} // namespace PolyhedraCenters

/**
 * @brief Render the coordination polyhedron around each metal (or similar)
 * atom as the faces of the convex hull of its ligands.
 */
class Polyhedra : public QtGui::ScenePlugin
{
  Q_OBJECT

public:
  explicit Polyhedra(QObject* parent = nullptr);
  ~Polyhedra() override;

  void process(const QtGui::Molecule& molecule,
               Rendering::GroupNode& node) override;

  QString name() const override { return tr("Polyhedra"); }

  QString description() const override
  {
    return tr("Render coordination polyhedra around metal centers.");
  }

  QWidget* setupWidget() override;
  bool hasSetupWidget() const override { return true; }

public slots:
  void opacityChanged(int value);
  void nonMetalCentersChanged(bool allow);
  void elementToggled(int atomicNumber, bool center);

private:
  std::string m_name = "Polyhedra";
};

} // namespace QtPlugins
} // namespace Avogadro

#endif // AVOGADRO_QTPLUGINS_POLYHEDRA_H
