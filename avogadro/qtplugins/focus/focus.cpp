/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "focus.h"

#include <avogadro/qtgui/commandregistry.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtopengl/glwidget.h>
#include <avogadro/rendering/camera.h>

#include <QAction>

namespace Avogadro::QtPlugins {

using Avogadro::QtGui::ExtensionPlugin;

Focus::Focus(QObject* parent_)
  : ExtensionPlugin(parent_),
    m_focusSelectionAction(new QAction(tr("Focus Selection"), this)),
    m_unfocusAction(new QAction(tr("Unfocus"), this))
{
  m_focusSelectionAction->setProperty("menu priority", 200);
  m_unfocusAction->setProperty("menu priority", 200);

  connect(m_focusSelectionAction, &QAction::triggered, this,
          &Focus::focusSelection);
  connect(m_unfocusAction, &QAction::triggered, this, &Focus::unfocus);

  registerFocusCommands();
}

Focus::~Focus() {}

QList<QAction*> Focus::actions() const
{
  QList<QAction*> result;
  return result << m_focusSelectionAction << m_unfocusAction;
}

QStringList Focus::menuPath(QAction*) const
{
  return QStringList() << tr("&View");
}

void Focus::setMolecule(QtGui::Molecule* mol)
{
  m_molecule = mol;
}

void Focus::setCamera(Rendering::Camera* camera)
{
  m_camera = camera;
}

void Focus::setScene(Rendering::Scene* scene)
{
  m_scene = scene;
}

void Focus::setActiveWidget(QWidget* widget)
{
  void Focus::setActiveWidget(QWidget * widget)
  {
    if (widget != nullptr) {
      m_glWidget = widget;
      if (auto* glWidget = qobject_cast<QtOpenGL::GLWidget*>(widget))
        connect(this, &Focus::updateRequested, glWidget,
                &QtOpenGL::GLWidget::requestUpdate);
    }
  }
}

void Focus::newFocus(Eigen::Vector3f point, float distance)
{
  Eigen::Vector3f cameraPoint = -m_camera->modelView().translation();
  Eigen::Vector3f vectorOfSight = point - cameraPoint;
  float currentDistance = vectorOfSight.norm();
  float scaleFactor = distance / currentDistance;
  vectorOfSight *= 1.0f - scaleFactor;
  cameraPoint += vectorOfSight;
  m_camera->setIdentity();
  m_camera->lookAt(cameraPoint, point, Eigen::Vector3f(0, 1, 0));
  m_camera->setFocus(point);

  // if orthographic, adjust the scale
  if (m_camera->projectionType() == Rendering::Projection::Orthographic) {
    m_camera->setOrthographicScale(scaleFactor * 0.85f);
  }
}

void Focus::focusSelection()
{
  if (!m_molecule || !m_camera)
    return;
  if (m_molecule->atomPositions3d().size() != m_molecule->atomCount())
    return;
  if (m_molecule->isSelectionEmpty())
    return;

  Eigen::Vector3f selectionCenter(0, 0, 0);
  std::vector<Index> selection;
  for (Index i = 0; i < m_molecule->atomCount(); ++i) {
    if (m_molecule->atomSelected(i)) {
      selectionCenter += m_molecule->atomPosition3d(i).cast<float>();
      selection.push_back(i);
    }
  }
  selectionCenter /= selection.size();
  float selectionRadius = 0.0f;
  for (Index i : selection) {
    Eigen::Vector3f pos = m_molecule->atomPosition3d(i).cast<float>();
    float distance = (pos - selectionCenter).norm();
    if (distance > selectionRadius)
      selectionRadius = distance;
  }

  newFocus(selectionCenter, selectionRadius + 10.0f);
  emit updateRequested();
}

void Focus::unfocus()
{
  if (!m_camera || !m_scene)
    return;

  // same as glrenderer resetCamera
  auto center = m_scene->center();
  auto radius = 1.5f * m_scene->radius();

  m_camera->setFocus(center);
  m_camera->setIdentity();
  m_camera->translate(-center);
  m_camera->preTranslate(-radius * Vector3f::UnitZ());

  if (m_camera->projectionType() == Rendering::Projection::Orthographic) {
    // We want the scene radius to fit comfortably with some padding
    float optimalScale = radius / 10.0f;
    m_camera->setOrthographicScale(optimalScale);
  }
  emit updateRequested();
}

void Focus::registerFocusCommands()
{
  QtGui::CommandSpec focusSelection;
  focusSelection.name = "focusSelection";
  focusSelection.description = tr("Focus a selection");
  focusSelection.needsMolecule = true;
  focusSelection.handler = [this](const QtGui::CommandArguments&) {
    this->focusSelection();
    emit commandFinished();
  };
  commandRegistry().add(std::move(focusSelection));

  QtGui::CommandSpec unfocus;
  unfocus.name = "unfocus";
  unfocus.description = tr("Unfocus a focused selection");
  unfocus.needsMolecule = true;
  unfocus.handler = [this](const QtGui::CommandArguments&) {
    this->unfocus();
    emit commandFinished();
  };
  commandRegistry().add(std::move(unfocus));
}

bool Focus::handleCommand(const QString& command, const QVariantMap& options)
{
  return commandRegistry().handle(command, options, m_molecule);
}

} // namespace Avogadro::QtPlugins
