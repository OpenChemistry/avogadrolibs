/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "overlayaxes.h"

#include <avogadro/rendering/arrowgeometry.h>
#include <avogadro/rendering/avogadrogl.h>
#include <avogadro/rendering/camera.h>
#include <avogadro/rendering/geometrynode.h>
#include <avogadro/rendering/groupnode.h>
#include <avogadro/rendering/scene.h>
#include <avogadro/rendering/textlabel3d.h>
#include <avogadro/rendering/textproperties.h>
#include <avogadro/qtopengl/glwidget.h>

#include <avogadro/core/vector.h>

#include <algorithm>
#include <cmath>

using Avogadro::Vector3f;
using Avogadro::Vector3ub;
using Avogadro::Rendering::ArrowGeometry;
using Avogadro::Rendering::Camera;
using Avogadro::Rendering::GeometryNode;
using Avogadro::Rendering::GroupNode;
using Avogadro::Rendering::TextLabel3D;
using Avogadro::Rendering::TextProperties;
using Eigen::Affine3f;

namespace {

// The orthographic box is +/- kOrthoExtent, wider than the unit axes so the
// labels placed beyond the arrow tips are not clipped. The viewport is scaled
// by the same factor so the arrows keep the same on-screen size.
constexpr float kOrthoExtent = 1.5f;
constexpr float kLabelDistance = 1.2f;
constexpr size_t kLabelPixelHeight = 18;

// Sets up the corner viewport and camera shared by the arrows and labels, so
// they cannot drift apart.
class OverlayView
{
public:
  // @param cameraPixelRatio device pixels per camera (logical) pixel. The
  // glViewport is in device pixels, but scene cameras are in logical pixels.
  OverlayView(const Camera& sceneCamera, float cameraPixelRatio)
    : m_camera(sceneCamera)
  {
    // Save the actual viewport - works better on high resolution screens
    glGetIntegerv(GL_VIEWPORT, m_viewport);

    // The largest window dimension, used to scale the axes
    const int maxDim = std::max(m_viewport[2], m_viewport[3]);
    const int deviceSize =
      std::max(1, static_cast<int>(std::lround(maxDim / 10.0f * kOrthoExtent)));

    const float ratio = cameraPixelRatio > 0.0f ? cameraPixelRatio : 1.0f;
    const int logicalSize =
      std::max(1, static_cast<int>(std::lround(deviceSize / ratio)));
    m_camera.setViewport(logicalSize, logicalSize);

    // Keep the rotation, lose the translation:
    Affine3f mv(sceneCamera.modelView());
    mv.matrix().block<3, 1>(0, 3) = Vector3f::Zero();
    m_camera.setModelView(mv);
    // Reset orthographic scale so axes are constant size regardless of zoom
    m_camera.setOrthographicScale(1.0f);
    m_camera.calculateOrthographic(-kOrthoExtent, kOrthoExtent, -kOrthoExtent,
                                   kOrthoExtent, -kOrthoExtent, kOrthoExtent);

    glViewport(10, 10, deviceSize, deviceSize);
  }

  ~OverlayView()
  {
    glViewport(m_viewport[0], m_viewport[1], m_viewport[2], m_viewport[3]);
  }

  OverlayView(const OverlayView&) = delete;
  OverlayView& operator=(const OverlayView&) = delete;

  const Camera& camera() const { return m_camera; }

private:
  Camera m_camera;
  GLint m_viewport[4];
};

// Arrow geometry class that overrides the camera used in rendering
// to display in a corner of the screen.
class OverlayArrowGeometry : public ArrowGeometry
{
public:
  OverlayArrowGeometry() { setRenderPass(Avogadro::Rendering::Overlay3DPass); }
  ~OverlayArrowGeometry() override {}

  void render(const Camera& camera) override;
};

void OverlayArrowGeometry::render(const Camera& camera)
{
  // The arrows are rendered in device pixels (orthographic, size-independent)
  OverlayView view(camera, 1.0f);
  ArrowGeometry::render(view.camera());
}

// A text label drawn with the same overlay camera as the arrows.
class OverlayAxisLabel : public TextLabel3D
{
public:
  OverlayAxisLabel() { setRenderPass(Avogadro::Rendering::Overlay3DPass); }

  void render(const Camera& camera) override;
};

void OverlayAxisLabel::render(const Camera& camera)
{
  OverlayView view(camera, pixelRatio());

  // Always draw labels on top of the arrowheads
  const GLboolean depthTest = glIsEnabled(GL_DEPTH_TEST);
  glDisable(GL_DEPTH_TEST);

  TextLabel3D::render(view.camera());

  if (depthTest == GL_TRUE)
    glEnable(GL_DEPTH_TEST);
}

void setUpLabel(OverlayAxisLabel& label, const char* text,
                const Vector3f& direction, const Vector3ub& color)
{
  label.setText(text);
  label.setAnchor(direction * kLabelDistance);

  TextProperties tprop;
  tprop.setAlign(TextProperties::HCenter, TextProperties::VCenter);
  tprop.setFontFamily(TextProperties::SansSerif);
  tprop.setBold(true);
  tprop.setPixelHeight(kLabelPixelHeight);
  tprop.setColorRgb(color);
  label.setTextProperties(tprop);
}

struct Axis
{
  const char* name;
  Vector3f direction;
  Vector3ub color;
};

} // namespace

namespace Avogadro::QtPlugins {

class OverlayAxes::RenderImpl
{
public:
  RenderImpl();

  OverlayArrowGeometry arrows;
  OverlayAxisLabel labels[3];
};

OverlayAxes::RenderImpl::RenderImpl()
{
  const Axis axes[3] = { { "x", Vector3f::UnitX(), Vector3ub(255, 0, 0) },
                         { "y", Vector3f::UnitY(), Vector3ub(0, 255, 0) },
                         { "z", Vector3f::UnitZ(), Vector3ub(0, 0, 255) } };

  // Use thicker arrows for the overlay (closer to original mesh-based axes)
  arrows.setRadiusScale(3.0f);
  // Each axis gets an arrow (origin to unit axis) and a label past its tip
  for (int i = 0; i < 3; ++i) {
    arrows.addSingleArrow(Vector3f::Zero(), axes[i].direction, axes[i].color);
    setUpLabel(labels[i], axes[i].name, axes[i].direction, axes[i].color);
  }
}

OverlayAxes::OverlayAxes(QObject* p) : ScenePlugin(p), m_render(new RenderImpl)
{
  m_layerManager = QtGui::PluginLayerManager(m_name);
}

OverlayAxes::~OverlayAxes()
{
  delete m_render;
}

void OverlayAxes::process(const QtGui::Molecule&, Rendering::GroupNode& node)
{
  auto* geo = new GeometryNode;
  // Since our geometry doesn't change, we just make a copy of the pre-built
  // set of axes.
  geo->addDrawable(new OverlayArrowGeometry(m_render->arrows));
  for (const auto& label : m_render->labels)
    geo->addDrawable(new OverlayAxisLabel(label));
  node.addChild(geo);
}

} // namespace Avogadro::QtPlugins
