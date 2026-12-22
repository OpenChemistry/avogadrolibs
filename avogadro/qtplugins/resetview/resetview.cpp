/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "resetview.h"

#include <avogadro/qtgui/commandregistry.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtopengl/glwidget.h>
#include <avogadro/rendering/camera.h>

#include <QAction>
#include <QDebug>
#include <QOpenGLWidget>
#include <QTimer>

#include <algorithm>
#include <limits>

#define CAMERA_NEAR_DISTANCE 13.35f // Experimental number

namespace Avogadro::QtPlugins {

using Avogadro::QtGui::ExtensionPlugin;
using Core::Array;
using Eigen::Affine3f;
using Eigen::EigenSolver;
using Eigen::Matrix3d;
using Eigen::Matrix3f;
using Eigen::Quaternionf;
using Eigen::Vector3d;
using Rendering::Projection;
using std::numeric_limits;

const float ResetView::DELTA_TIME = 100.0f / 3.0f; // 33.3 ms ~ 30 fps
const int ResetView::TOTAL_FRAMES = 25;            // ~1 sec

ResetView::ResetView(QObject* parent_)
  : ExtensionPlugin(parent_), m_centerAction(new QAction(tr("Center"), this)),
    m_viewToAxesAction(new QAction(tr("Align View to Axes"), this))
{
  m_centerAction->setProperty("menu priority", 210);
  m_viewToAxesAction->setProperty("menu priority", 200);

  connect(m_centerAction, &QAction::triggered, this, &ResetView::centerView);
  connect(m_viewToAxesAction, &QAction::triggered, this,
          &ResetView::alignToAxes);

  registerResetViewCommands();
}

ResetView::~ResetView() {}

void ResetView::registerResetViewCommands()
{
  QtGui::CommandSpec alignView;
  alignView.name = "alignView";
  alignView.description =
    tr("Align the camera view to the Cartesian axes. Optional \"axis\" chooses "
       "the view axis (\"x\", \"y\", or \"z\", default \"z\").");
  alignView.needsMolecule = true;
  alignView.arguments = {
    QtGui::CommandArgumentSpec::enumeration(
      "axis",
      tr("Target Cartesian axis to align the view to (\"x\", \"y\", "
         "or \"z\")."),
      { "x", "y", "z" })
      .withDefault("z")
  };
  alignView.handler = [this](const QtGui::CommandArguments& args) {
    if (m_camera == nullptr) {
      emit commandFailed(tr("No camera"));
      return;
    }
    const QString axis = args.string("axis");
    if (!animationCameraDefault(axis, false)) {
      emit commandFailed(tr("Invalid axis: %1").arg(axis));
      return;
    }
    emit commandFinished();
  };
  commandRegistry().add(std::move(alignView));
}

bool ResetView::handleCommand(const QString& command,
                              const QVariantMap& options)
{
  return commandRegistry().handle(command, options, m_molecule);
}

QList<QAction*> ResetView::actions() const
{
  QList<QAction*> result;
  return result << m_centerAction << m_viewToAxesAction;
}

QStringList ResetView::menuPath(QAction*) const
{
  return QStringList() << tr("&View");
}

void ResetView::setMolecule(QtGui::Molecule* mol)
{
  m_molecule = mol;
}

void ResetView::setCamera(Rendering::Camera* camera)
{
  m_camera = camera;
}

void ResetView::setActiveWidget(QWidget* widget)
{
  if (widget != nullptr) {
    m_glWidget = widget;
    if (auto* glWidget = qobject_cast<QtOpenGL::GLWidget*>(widget)) {
      connect(this, &ResetView::updateRequested, glWidget,
              &QtOpenGL::GLWidget::requestUpdate);
    }
  }
}

bool ResetView::defaultChecks()
{
  if (m_molecule == nullptr || m_camera == nullptr)
    return true;

  // Check for 3D coordinates - it's useless to consider the camera otherwise
  if (m_molecule->atomPositions3d().size() != m_molecule->atomCount())
    return true;

  // no need to animate when there are no atoms
  if (m_molecule->atomCount() == 0) {
    animationCameraDefault(QStringLiteral("z"), false);
    return true;
  }
  return false;
}

inline float getZDistance(const Affine3f& projection, float x,
                          Projection perspective)
{
  if (perspective == Projection::Perspective) {
    float fov = 2.0f * std::atan(1.0f / projection(1, 1));
    // float aspect = projection(1,1) / projection(0,0);
    // tan (fov/2) = (x/2) / z -> z =  (x/2) / tan (fov/2)
    return std::max(CAMERA_NEAR_DISTANCE, (x / 2.0f) / std::tan(fov / 2.0f));
  } else {
    return 3.0f * CAMERA_NEAR_DISTANCE;
  }
}
inline void getBB(const Array<Vector3>& mols, Vector3& min, Vector3& max)
{
  if (!mols.empty()) {
    min = mols[0];
    max = mols[0];
    for (size_t i = 1; i < mols.size(); ++i) {
      min.x() = std::min(mols[i].x(), min.x());
      max.x() = std::max(mols[i].x(), max.x());

      min.y() = std::min(mols[i].y(), min.y());
      max.y() = std::max(mols[i].y(), max.y());

      min.z() = std::min(mols[i].z(), min.z());
      max.z() = std::max(mols[i].z(), max.z());
    }
  } else {
    min = max = Vector3(0, 0, 0);
  }
} // namespace QtPlugins

bool ResetView::animationCameraDefault(const QString& axis, bool animate)
{
  Matrix3f linearGoal;
  float extent = 0.0f;
  Vector3 min, max;
  const Array<Vector3>& mols = m_molecule->atomPositions3d();
  getBB(mols, min, max);
  Vector3f mid = (max.cast<float>() + min.cast<float>()) / 2.0f;
  Vector3f forward = Vector3f::UnitZ();

  char axisChar = axis.length() == 1 ? axis.at(0).toLower().toLatin1() : '\0';
  switch (axisChar) {
    case 'x':
      linearGoal.row(0) = Vector3f::UnitY();
      linearGoal.row(1) = Vector3f::UnitZ();
      linearGoal.row(2) = Vector3f::UnitX();
      forward = Vector3f::UnitX();
      extent = max.y() - min.y();
      break;
    case 'y':
      linearGoal.row(0) = Vector3f::UnitZ();
      linearGoal.row(1) = Vector3f::UnitX();
      linearGoal.row(2) = Vector3f::UnitY();
      forward = Vector3f::UnitY();
      extent = max.z() - min.z();
      break;
    case 'z':
      linearGoal.row(0) = Vector3f::UnitX();
      linearGoal.row(1) = Vector3f::UnitY();
      linearGoal.row(2) = Vector3f::UnitZ();
      forward = Vector3f::UnitZ();
      extent = max.x() - min.x();
      break;
    default:
      return false;
  }

  auto goal = Affine3f(linearGoal);
  float d =
    getZDistance(m_camera->projection(), extent, m_camera->projectionType());

  Vector3f eye = -mid + (forward * -d);
  goal.translate(eye);
  animationCamera(goal, animate);
  return true;
}

float ResetView::calculateOptimalOrthographicScale(
  const Affine3f& viewTransform)
{
  if (m_camera->projectionType() != Projection::Orthographic) {
    return 1.0f;
  }

  const Array<Vector3>& mols = m_molecule->atomPositions3d();
  Vector3 min, max;
  getBB(mols, min, max);

  // Transform bounding box corners to view space
  float infinity = numeric_limits<float>::infinity();
  Vector3f minView{ infinity, infinity, infinity };
  Vector3f maxView{ -infinity, -infinity, -infinity };

  Vector3f corners[8] = {
    Vector3f(min.x(), min.y(), min.z()), Vector3f(max.x(), min.y(), min.z()),
    Vector3f(min.x(), max.y(), min.z()), Vector3f(max.x(), max.y(), min.z()),
    Vector3f(min.x(), min.y(), max.z()), Vector3f(max.x(), min.y(), max.z()),
    Vector3f(min.x(), max.y(), max.z()), Vector3f(max.x(), max.y(), max.z())
  };

  for (const auto& corner : corners) {
    Vector3f transformed = viewTransform * corner;
    minView.x() = std::min(transformed.x(), minView.x());
    maxView.x() = std::max(transformed.x(), maxView.x());
    minView.y() = std::min(transformed.y(), minView.y());
    maxView.y() = std::max(transformed.y(), maxView.y());
  }

  // Calculate scene extent in view space
  float sceneWidth = maxView.x() - minView.x();
  float sceneHeight = maxView.y() - minView.y();

  // Base orthographic frustum has half-height of 5.0
  float baseHalfHeight = 5.0f;
  float aspectRatio = static_cast<float>(m_camera->width()) /
                      static_cast<float>(m_camera->height());
  float baseHalfWidth = baseHalfHeight * aspectRatio;

  // Calculate scale needed to fit with 10% padding
  float scaleX = (sceneWidth / 2.0f) / baseHalfWidth * 1.1f;
  float scaleY = (sceneHeight / 2.0f) / baseHalfHeight * 1.1f;

  float optimalScale = std::max(scaleX, scaleY);

  // Clamp to reasonable values
  return std::clamp(optimalScale, 0.1f, 10.0f);
}

void ResetView::animationCamera(const Affine3f& goal, bool animate)
{
  if (animate) {
    Matrix3f rot_aux = goal.rotation();
    Vector3f posGoal = goal.translation();
    auto rotGoal = Quaternionf(rot_aux);

    Affine3f start = m_camera->modelView();

    rot_aux = start.rotation();
    Vector3f posStart = start.translation();
    auto rotStart = Quaternionf(rot_aux);

    // Calculate optimal orthographic scales
    float scaleStart = m_camera->orthographicScale();
    float scaleGoal = calculateOptimalOrthographicScale(goal);

    for (int frame = 0; frame <= ResetView::TOTAL_FRAMES; ++frame) {
      Affine3f interpolation;
      float alpha = frame / float(ResetView::TOTAL_FRAMES);
      interpolation.fromPositionOrientationScale(
        ((1.0f - alpha) * posStart) + (alpha * posGoal),
        rotStart.slerp(alpha, rotGoal), Vector3f(1.0f, 1.0f, 1.0f));

      // Interpolate orthographic scale
      float interpolatedScale = (1.0f - alpha) * scaleStart + alpha * scaleGoal;

      float time = frame * ResetView::DELTA_TIME;
      QTimer::singleShot(
        time, this, [this, interpolation, interpolatedScale]() {
          m_camera->setModelView(interpolation);
          if (m_camera->projectionType() == Projection::Orthographic) {
            m_camera->setOrthographicScale(interpolatedScale);
          }
          emit updateRequested();
        });
    }

  } else {
    m_camera->setModelView(goal);

    // Set optimal orthographic scale immediately
    float optimalScale = calculateOptimalOrthographicScale(goal);
    m_camera->setOrthographicScale(optimalScale);

    emit updateRequested();
  }
}

// Calculate the oriented bounding box to get the most significant
// axis base and the centroid
inline void getOBB(const Array<Vector3>& mols, Vector3d& centroid,
                   Vector3d& min, Vector3d& mid, Vector3d& max)
{
  centroid = Vector3::Zero();

  for (const auto& mol : mols)
    centroid += mol;

  centroid /= (double)mols.size();
  Matrix3d covariance = Matrix3::Zero();

  for (const auto& mol : mols) {
    Vector3d adjusted = mol - centroid;
    covariance += adjusted * adjusted.transpose();
  }
  covariance /= (double)mols.size();

  auto solver = EigenSolver<Matrix3>(covariance);
  Eigen::Matrix3d vectors = solver.eigenvectors().real();

  max = vectors.row(0);
  mid = vectors.row(1);
  min = vectors.row(2);
}

void ResetView::centerView()
{
  if (defaultChecks())
    return;

  const Array<Vector3>& mols = m_molecule->atomPositions3d();
  Vector3d centroid, min, mid, max;
  getOBB(mols, centroid, min, mid, max);

  Matrix3f linearGoal;
  linearGoal.col(0) = (max.normalized()).cast<float>(); // x
  linearGoal.col(1) = (mid.normalized()).cast<float>(); // y
  linearGoal.col(2) = (min.normalized()).cast<float>(); // z
  // calculate the translation matrix
  auto goal = Affine3f(linearGoal);

  // eigen return the eigenvectors normalized, but we need a non-normalized
  // so we project all the points to the axis and get the min/max
  float infinity = numeric_limits<float>::infinity();
  Vector3f minScreen{ infinity, infinity, infinity };
  Vector3f maxScreen{ -infinity, -infinity, -infinity };
  for (const auto& atom : mols) {
    Vector3f aux = linearGoal * Vector3f(atom.x(), atom.y(), atom.z());
    minScreen.x() = std::min(aux.x(), minScreen.x());
    maxScreen.x() = std::max(aux.x(), maxScreen.x());

    minScreen.y() = std::min(aux.y(), minScreen.y());
    maxScreen.y() = std::max(aux.y(), maxScreen.y());

    minScreen.z() = std::min(aux.z(), minScreen.z());
    maxScreen.z() = std::max(aux.z(), maxScreen.z());
  }
  Vector3f midScreen = (maxScreen + minScreen) / 2.0f;
  float d = getZDistance(m_camera->projection(), maxScreen.x() - minScreen.x(),
                         m_camera->projectionType());
  midScreen.z() = 0;
  Vector3f eye = -midScreen + (Vector3f::UnitZ() * -d);
  goal.pretranslate(eye);

  animationCamera(goal);
}

void ResetView::alignToAxes()
{
  if (defaultChecks())
    return;
  animationCameraDefault();
}

} // namespace Avogadro::QtPlugins
