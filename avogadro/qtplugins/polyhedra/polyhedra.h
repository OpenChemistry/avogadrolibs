/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTPLUGINS_POLYHEDRA_H
#define AVOGADRO_QTPLUGINS_POLYHEDRA_H

#include <avogadro/core/array.h>
#include <avogadro/core/avogadrocore.h>
#include <avogadro/core/vector.h>
#include <avogadro/qtgui/sceneplugin.h>

#include <QtCore/QPointer>
#include <QtWidgets/QWidget>

#include <set>
#include <string>
#include <vector>

namespace Avogadro {

namespace Core {
class Molecule;
}

namespace QtPlugins {

/** Finding the neighbors that make up each polyhedron. */
namespace PolyhedraCenters {

/** A center atom and the positions of its ligands, in Angstrom. */
struct Coordination
{
  Index center;
  Core::Array<Vector3> ligands;
};

/**
 * The coordination environments of the atoms flagged in @p center that have at
 * least four ligands at distinct positions. In a unit cell the ligands are
 * found by distance and include periodic images, so they can lie outside the
 * cell; otherwise they are the bonded atoms.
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
  // Elements of the molecule at the last process(), for the settings panel.
  std::set<unsigned char> m_elements;
  QPointer<QWidget> m_panel;
};

} // namespace QtPlugins
} // namespace Avogadro

#endif // AVOGADRO_QTPLUGINS_POLYHEDRA_H
