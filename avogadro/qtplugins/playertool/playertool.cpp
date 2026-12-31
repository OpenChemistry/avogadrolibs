/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "playertool.h"

#include <gif.h>
#include <gwavi.h>

#include <avogadro/core/vector.h>
#include <avogadro/qtgui/commandregistry.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/utilities.h>
#include <avogadro/qtopengl/glwidget.h>
#include <avogadro/qtopengl/imagesizedialog.h>

#include <QAction>
#include <QtCore/QScopeGuard>
#include <QtCore/QSignalBlocker>
#include <QOpenGLWidget>
#include <QtCore/QBuffer>
#include <QtGui/QIcon>
#include <QtGui/QKeyEvent>
#include <QtGui/QWindow>
#include <QtWidgets/QApplication>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QFileDialog>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QSlider>
#include <QtWidgets/QSpinBox>
#include <QtWidgets/QVBoxLayout>

#include <algorithm>
#include <cmath>

namespace Avogadro::QtPlugins {

using QtGui::Molecule;

namespace {

// Flags for advancing to another coordinate set. Re-perceiving bonds is a
// structural edit; a plain frame change only moves atoms, and pairing it with
// Moved keeps derived data (vibrations, orbitals) alive across playback --
// see QtGui::Molecule::invalidatesDerivedData().
unsigned int frameChangeFlags(bool dynamicBonding)
{
  if (dynamicBonding)
    return Molecule::Atoms | Molecule::Bonds | Molecule::Removed |
           Molecule::Added | Molecule::Conformer;
  return Molecule::Atoms | Molecule::Moved | Molecule::Conformer;
}

} // namespace

PlayerTool::PlayerTool(QObject* parent_)
  : QtGui::ToolPlugin(parent_), m_activateAction(new QAction(this)),
    m_molecule(nullptr), m_renderer(nullptr), m_currentFrame(0),
    m_frameCount(0), m_updatingWidgets(false), m_toolWidget(nullptr),
    m_timer(this), m_animationFPS(nullptr), m_frameIdx(nullptr),
    m_firstFrameIdx(nullptr), m_lastFrameIdx(nullptr),
    m_dynamicBonding(nullptr), m_glWidget(nullptr), m_slider(nullptr),
    playButton(nullptr)
{
  m_timer.setTimerType(Qt::PreciseTimer);
  connect(&m_timer, &QTimer::timeout, this, &PlayerTool::animateDue);

  QString shortcut = tr("Ctrl+9", "control-key 9");
  m_activateAction->setText(tr("Player"));
  m_activateAction->setToolTip(tr("Animation Tool\t(%1)").arg(shortcut));
  setIcon();

  registerPlayerToolCommands();
}

PlayerTool::~PlayerTool() {}

void PlayerTool::setIcon(bool darkTheme)
{
  if (darkTheme) {
    m_activateAction->setIcon(QIcon(":/icons/player_dark.svg"));
  } else {
    m_activateAction->setIcon(QIcon(":/icons/player_light.svg"));
  }
}

QWidget* PlayerTool::toolWidget() const
{
  if (!m_toolWidget) {
    m_toolWidget = new QWidget(qobject_cast<QWidget*>(parent()));
    // Stay hidden until the tool dock takes the panel: a child of a GLWidget
    // that is not yet shown would otherwise appear inside the view.
    m_toolWidget->hide();
    auto* layout = new QVBoxLayout;

    m_sourceRow = new QWidget;
    auto* sourceLayout = new QHBoxLayout(m_sourceRow);
    sourceLayout->setContentsMargins(0, 0, 0, 0);
    auto* sourceLabel = new QLabel(tr("Source:"));
    m_sourceCombo = new QComboBox;
    sourceLabel->setBuddy(m_sourceCombo);
    sourceLayout->addWidget(sourceLabel);
    sourceLayout->addWidget(m_sourceCombo, 1);
    connect(m_sourceCombo, &QComboBox::activated, this,
            &PlayerTool::sourceActivated);
    layout->addWidget(m_sourceRow);

    auto* controls = new QHBoxLayout;
    controls->addStretch(1);
    auto* leftButton = new QPushButton("<");
    connect(leftButton, &QPushButton::clicked, this, &PlayerTool::back);
    controls->addWidget(leftButton);

    const int maxFrame = std::max(frameTotal(), 1);
    const int frame = std::clamp(shownFrame(), 0, maxFrame - 1);

    auto* frameLabel = new QLabel(tr("Frame:"));
    controls->addWidget(frameLabel);
    m_frameIdx = new QSpinBox;
    m_frameIdx->setMinimum(1);
    m_frameIdx->setMaximum(maxFrame);
    m_frameIdx->setValue(frame + 1);
    m_frameIdx->setSuffix("/" + QString::number(maxFrame));
    connect(m_frameIdx, &QSpinBox::valueChanged, this,
            &PlayerTool::spinnerPositionChanged);
    controls->addWidget(m_frameIdx);

    auto* rightButton = new QPushButton(">");
    connect(rightButton, &QPushButton::clicked, this, &PlayerTool::forward);
    controls->addWidget(rightButton);
    controls->addStretch(1);
    layout->addLayout(controls);

    auto* sliderLayout = new QHBoxLayout;
    m_slider = new QSlider(Qt::Horizontal);
    m_slider->setMinimum(0);
    m_slider->setMaximum(maxFrame - 1);
    m_slider->setTickInterval(1);
    m_slider->setValue(frame);
    connect(m_slider, &QSlider::valueChanged, this,
            &PlayerTool::sliderPositionChanged);
    sliderLayout->addWidget(m_slider);
    layout->addLayout(sliderLayout);

    // start / end frame limits
    auto* frameLayout = new QHBoxLayout;
    auto* label3 = new QLabel(tr("Start:", "start or first frame index"));
    m_firstFrameIdx = new QSpinBox;
    m_firstFrameIdx->setMinimum(1);
    m_firstFrameIdx->setMaximum(maxFrame);
    m_firstFrameIdx->setValue(1);
    connect(m_firstFrameIdx, &QSpinBox::valueChanged, this,
            &PlayerTool::firstFramePositionChanged);
    frameLayout->addWidget(label3);
    frameLayout->addWidget(m_firstFrameIdx);

    // last frame index
    auto* label5 = new QLabel(tr("End:", "end or last frame index"));
    m_lastFrameIdx = new QSpinBox;
    m_lastFrameIdx->setMinimum(1);
    m_lastFrameIdx->setMaximum(maxFrame);
    m_lastFrameIdx->setValue(maxFrame);
    connect(m_lastFrameIdx, &QSpinBox::valueChanged, this,
            &PlayerTool::lastFramePositionChanged);
    frameLayout->addWidget(label5);
    frameLayout->addWidget(m_lastFrameIdx);

    layout->addLayout(frameLayout);

    auto* bonding = new QHBoxLayout;
    bonding->addStretch(1);
    m_dynamicBonding = new QCheckBox(tr("Dynamic bonding?"));
    m_dynamicBonding->setChecked(false);
    bonding->addWidget(m_dynamicBonding);
    bonding->addStretch(1);
    layout->addLayout(bonding);

    auto* frames = new QHBoxLayout;
    frames->addStretch(1);
    auto* label = new QLabel(tr("Frame rate:"));
    frames->addWidget(label);
    m_animationFPS = new QSpinBox;
    m_animationFPS->setValue(5);
    m_animationFPS->setMinimum(1);
    m_animationFPS->setMaximum(1000);
    m_animationFPS->setSuffix(tr(" FPS", "frames per second"));
    frames->addWidget(m_animationFPS);
    frames->addStretch(1);
    layout->addLayout(frames);

    auto* recordLayout = new QHBoxLayout;
    recordLayout->addStretch(1);

    playButton = new QPushButton(tr("Play"));
    playButton->setIcon(QIcon::fromTheme("media-playback-start"));
    connect(playButton, &QPushButton::clicked, this, &PlayerTool::play);
    recordLayout->addWidget(playButton);

    auto* recordButton = new QPushButton(tr("Record…"));
    recordButton->setIcon(QIcon::fromTheme("media-record"));
    connect(recordButton, &QPushButton::clicked, this,
            &PlayerTool::recordMovie);
    recordLayout->addWidget(recordButton);
    recordLayout->addStretch(1);
    layout->addLayout(recordLayout);

    auto* keepLayout = new QHBoxLayout;
    keepLayout->addStretch(1);
    m_keepButton = new QPushButton(tr("Keep This Frame"));
    m_keepButton->setToolTip(
      tr("Add the displayed geometry as a new coordinate set"));
    connect(m_keepButton, &QPushButton::clicked, this, &PlayerTool::keepFrame);
    keepLayout->addWidget(m_keepButton);
    keepLayout->addStretch(1);
    layout->addLayout(keepLayout);

    m_toolWidget->setLayout(layout);
    rebuildSourceCombo();
    updateSourceControls();
  }
  return m_toolWidget;
}

QUndoCommand* PlayerTool::mousePressEvent(QMouseEvent*)
{
  return nullptr;
}

QUndoCommand* PlayerTool::mouseReleaseEvent(QMouseEvent*)
{
  return nullptr;
}

QUndoCommand* PlayerTool::mouseDoubleClickEvent(QMouseEvent*)
{
  return nullptr;
}

QUndoCommand* PlayerTool::keyPressEvent(QKeyEvent* e)
{
  switch (e->key()) {
    case Qt::Key_Space:
      // start or stop
      play();
      e->accept();
      break;
    case Qt::Key_Right:
      // go forward
      if (e->modifiers() & Qt::ShiftModifier)
        animate(10);
      else
        animate(1);
      e->accept();
      break;
    case Qt::Key_Left:
      // go back
      if (e->modifiers() & Qt::ShiftModifier)
        animate(-10);
      else
        animate(-1);
      e->accept();
      break;
    case Qt::Key_Up:
      // go to first frame
      if (m_firstFrameIdx)
        animate(m_firstFrameIdx->value() - 1 - shownFrame());
      e->accept();
      break;
    case Qt::Key_Down:
      // go to last frame
      if (m_lastFrameIdx)
        animate(m_lastFrameIdx->value() - 1 - shownFrame());
      e->accept();
      break;
    default:
      e->ignore();
      break;
  }
  return nullptr;
}

void PlayerTool::setMolecule(QtGui::Molecule* mol)
{
  if (m_molecule == mol)
    return;

  if (m_molecule) {
    // Don't leave the old molecule on a displaced frame.
    stop();
    clearOwnDisplay();
    disconnect(m_molecule, nullptr, this, nullptr);
  }

  m_molecule = mol;
  m_source = trajectoryId();
  m_userPickedSource = false;
  m_sourceFrame = 0;
  m_publishedTotal = 0;
  m_holdsPlayback = false;
  m_sourceRowShown = false;

  if (m_molecule) {
    connect(m_molecule, &Molecule::changed, this, &PlayerTool::moleculeChanged);
    connect(m_molecule, &Molecule::animationFramesChanged, this,
            &PlayerTool::sourcesChanged);
    connect(m_molecule, &Molecule::animationPlaybackClaimed, this,
            &PlayerTool::animationPlaybackClaimed);
    connect(m_molecule, &Molecule::animationDisplayChanged, this,
            &PlayerTool::animationDisplayChanged);
  }

  // Adopt whichever coordinate set the new molecule is already showing.
  m_currentFrame = m_molecule ? m_molecule->coordinate3d() : 0;
  m_frameCount =
    m_molecule ? static_cast<int>(m_molecule->coordinate3dCount()) : 0;
  stop();
  applyDefaultSource();
  rebuildSourceCombo();
  updateSourceControls();
  updateLimits();
}

int PlayerTool::frameTotal() const
{
  if (!m_molecule)
    return 0;
  if (onPublished())
    return static_cast<int>(m_molecule->animationFrameCount(m_source));
  return static_cast<int>(m_molecule->coordinate3dCount());
}

void PlayerTool::moleculeChanged(unsigned int changes)
{
  if (!m_molecule)
    return;

  // Reading or editing the molecule can add or drop coordinate sets.
  auto count = static_cast<int>(m_molecule->coordinate3dCount());
  if (count != m_frameCount) {
    m_frameCount = count;
    if (!onPublished()) {
      m_currentFrame = m_molecule->coordinate3d();
      updateLimits();
    }
    sourcesChanged();
  }

  if (!(changes & Molecule::Conformer))
    return;

  // Another plugin (the conformer plot, a script, ...) moved to a new frame.
  int frame = m_molecule->coordinate3d();
  if (onPublished()) {
    // The molecule has dropped any displayed frame, since it was built from
    // the old set. Wait for the user to step before displaying another.
    m_currentFrame = frame;
    m_sourceFrame = 0;
    syncWidgets();
    return;
  }

  if (frame == m_currentFrame)
    return;

  m_currentFrame = frame;
  syncWidgets();
}

void PlayerTool::sourcesChanged()
{
  if (!m_molecule)
    return;

  bool limitsChanged = false;
  if (onPublished()) {
    const int total =
      static_cast<int>(m_molecule->animationFrameCount(m_source));
    if (total == 0) {
      // The source went away, and the molecule restored its rest positions.
      stop();
      m_source = trajectoryId();
      m_userPickedSource = false;
      m_sourceFrame = 0;
      m_currentFrame = m_molecule->coordinate3d();
      limitsChanged = true;
    } else {
      // Republished, for example after picking another mode. Keep the frame.
      m_sourceFrame = std::clamp(m_sourceFrame, 0, total - 1);
      if (total != m_publishedTotal)
        limitsChanged = true;
      m_publishedTotal = total;
    }
  }

  applyDefaultSource();
  rebuildSourceCombo();
  updateSourceControls();
  if (limitsChanged)
    updateLimits();
}

void PlayerTool::applyDefaultSource()
{
  if (!m_molecule || m_userPickedSource)
    return;

  const QStringList ids = publishedIds();
  const bool onlyOneGeometry = m_molecule->coordinate3dCount() <= 1;
  const QString desired =
    onlyOneGeometry && !ids.isEmpty() ? ids.first() : trajectoryId();
  if (desired != m_source)
    selectSource(desired, false);
}

bool PlayerTool::selectSource(const QString& id, bool userPicked)
{
  if (!m_molecule)
    return false;

  if (id == trajectoryId()) {
    if (m_molecule->coordinate3dCount() < 1)
      return false;
  } else if (!publishedIds().contains(id)) {
    return false;
  }

  if (userPicked)
    m_userPickedSource = true;

  if (id != m_source) {
    stop();
    clearOwnDisplay();
    m_source = id;
    if (onPublished()) {
      m_sourceFrame = 0;
      m_publishedTotal = static_cast<int>(m_molecule->animationFrameCount(id));
    } else {
      m_currentFrame = m_molecule->coordinate3d();
    }
    updateLimits();
  }
  rebuildSourceCombo();
  updateSourceControls();
  return true;
}

void PlayerTool::sourceActivated(int index)
{
  if (!m_sourceCombo || index < 0)
    return;
  selectSource(m_sourceCombo->itemData(index).toString(), true);
}

QStringList PlayerTool::publishedIds() const
{
  // The trajectory id is reserved for the molecule's own coordinate sets.
  QStringList ids =
    m_molecule ? m_molecule->animationFrameIds() : QStringList();
  ids.removeAll(trajectoryId());
  return ids;
}

void PlayerTool::rebuildSourceCombo() const
{
  if (!m_molecule) {
    if (m_sourceCombo) {
      const QSignalBlocker blocker(m_sourceCombo);
      m_sourceCombo->clear();
    }
    if (m_sourceRow)
      m_sourceRow->setVisible(false);
    return;
  }

  const QStringList ids = publishedIds();
  const auto count = static_cast<int>(m_molecule->coordinate3dCount());
  const int entries = ids.size() + (count >= 1 ? 1 : 0);
  if (entries > 1)
    m_sourceRowShown = true;

  if (m_sourceCombo) {
    const QSignalBlocker blocker(m_sourceCombo);
    QStringList wantedIds;
    QStringList wantedLabels;
    if (count >= 1) {
      wantedIds << trajectoryId();
      wantedLabels << tr("Trajectory (%n frame(s))", nullptr, count);
    }
    for (const QString& id : ids) {
      wantedIds << id;
      wantedLabels << m_molecule->animationFrameLabel(id);
    }

    // Republishing happens on every amplitude or frame-count change, so
    // leave the entries alone when only a label (or nothing) differs.
    bool sameIds = m_sourceCombo->count() == wantedIds.size();
    for (int i = 0; sameIds && i < wantedIds.size(); ++i)
      sameIds = m_sourceCombo->itemData(i).toString() == wantedIds[i];
    if (sameIds) {
      for (int i = 0; i < wantedIds.size(); ++i) {
        if (m_sourceCombo->itemText(i) != wantedLabels[i])
          m_sourceCombo->setItemText(i, wantedLabels[i]);
      }
    } else {
      m_sourceCombo->clear();
      for (int i = 0; i < wantedIds.size(); ++i)
        m_sourceCombo->addItem(wantedLabels[i], wantedIds[i]);
    }
    const int current = m_sourceCombo->findData(m_source);
    if (m_sourceCombo->currentIndex() != current)
      m_sourceCombo->setCurrentIndex(current);
  }
  if (m_sourceRow)
    m_sourceRow->setVisible(m_sourceRowShown);
}

void PlayerTool::updateSourceControls() const
{
  if (m_dynamicBonding)
    m_dynamicBonding->setEnabled(!onPublished());
  if (m_keepButton) {
    m_keepButton->setVisible(onPublished());
    m_keepButton->setEnabled(canKeepFrame());
  }
}

bool PlayerTool::canKeepFrame() const
{
  // Only a displaced geometry is worth keeping.
  return m_molecule && onPublished() && m_molecule->isShowingAnimationFrame() &&
         m_molecule->shownAnimationId() == m_source;
}

void PlayerTool::keepFrame()
{
  if (!canKeepFrame())
    return;

  const Core::Array<Vector3> displayed = m_molecule->atomPositions3d();
  if (displayed.size() != m_molecule->atomCount())
    return;

  // With no coordinate sets the vibrations are keyed at 0, so store the rest
  // geometry there first to keep them attached to it.
  if (m_molecule->coordinate3dCount() == 0) {
    const Core::Array<Vector3> rest = m_molecule->restPositions3d();
    if (rest.size() != m_molecule->atomCount())
      return;
    m_molecule->setCoordinate3d(rest, 0);
  }
  m_molecule->setCoordinate3d(displayed, m_molecule->coordinate3dCount());

  // Keeping a frame is a choice to stay here: the default rule would
  // otherwise move to the trajectory now that there is more than one set.
  m_userPickedSource = true;

  // The active set and the atoms are unchanged, so this is neither a
  // Conformer change nor a structural one. Properties | Modified is what
  // makes the conformer plot and tables pick up the new set, and with no
  // Atoms or Bonds flag it leaves vibrations and published frames alone (see
  // QtGui::Molecule::invalidatesDerivedData()).
  m_molecule->emitChanged(Molecule::Properties | Molecule::Modified);
}

void PlayerTool::clearOwnDisplay()
{
  // Only undo what we showed: the Vibrations dialog may have claimed the
  // display after us and be showing a frame of the same set.
  const bool lastToClaim = m_holdsPlayback;
  m_holdsPlayback = false;
  if (lastToClaim && m_molecule && onPublished() &&
      m_molecule->shownAnimationId() == m_source)
    m_molecule->clearAnimationDisplay();
}

void PlayerTool::animationDisplayChanged()
{
  updateSourceControls();
  if (!m_molecule || !onPublished())
    return;

  if (!m_molecule->isShowingAnimationFrame()) {
    // Dropped by a conformer change or an edit: nothing is displaced now.
    if (m_sourceFrame != 0) {
      m_sourceFrame = 0;
      syncWidgets();
    }
    return;
  }

  // Another animator is showing this source at another index. Follow it,
  // unless we are the one playing.
  const int index = m_molecule->shownAnimationFrame();
  if (m_molecule->shownAnimationId() == m_source && index != m_sourceFrame &&
      !m_timer.isActive()) {
    m_sourceFrame = index;
    syncWidgets();
  }
}

void PlayerTool::claimPlayback()
{
  if (!m_molecule || m_holdsPlayback)
    return;
  m_molecule->claimAnimationPlayback(this);
  m_holdsPlayback = true;
}

bool PlayerTool::displayPublishedFrame(int index)
{
  if (!m_molecule || !onPublished() || index < 0 ||
      index >= static_cast<int>(m_molecule->animationFrameCount(m_source)) ||
      m_molecule->animationFrame(m_source, static_cast<size_t>(index)).size() !=
        m_molecule->atomCount())
    return false;

  // Tell other animators to let go, then show the frame. The molecule keeps
  // the rest positions and leaves the active coordinate set alone.
  claimPlayback();
  if (!m_molecule->showAnimationFrame(m_source, static_cast<size_t>(index)))
    return false;
  m_sourceFrame = index;
  syncWidgets();
  return true;
}

void PlayerTool::animationPlaybackClaimed(QObject* owner)
{
  // The claimer is about to display its own frame, so leave the geometry
  // alone.
  if (owner == this)
    return;
  m_holdsPlayback = false;
  if (m_timer.isActive())
    stop();
}

void PlayerTool::setActiveWidget(QWidget* widget)
{
  m_glWidget = qobject_cast<QOpenGLWidget*>(widget);
}

void PlayerTool::back()
{
  animate(-1);
}

void PlayerTool::forward()
{
  animate(1);
}

void PlayerTool::play()
{
  if (m_timer.isActive()) {
    stop();
    return;
  } else if (playButton) {
    // change the button to stop / pause
    playButton->setText(tr("Pause"));
    playButton->setIcon(QIcon::fromTheme("media-playback-pause"));
  }

  auto fps =
    m_animationFPS ? static_cast<double>(m_animationFPS->value()) : 5.0;
  if (fps < 0.00001)
    fps = 5;
  int timeOut = static_cast<int>(1000 / fps);
  if (m_timer.isActive())
    m_timer.stop();
  claimPlayback();
  m_playFps = fps;
  m_playTicks = 0;
  m_playClock.start();
  m_timer.start(timeOut);
}

void PlayerTool::animateDue()
{
  // Advance by the frames due on the wall clock so playback skips frames,
  // rather than falling behind, when rendering can't keep up. Rounding puts
  // each tick mid-frame, so timer jitter can't flip between skip and repeat;
  // a tick that arrives before the next frame is due does nothing.
  const auto due =
    static_cast<qint64>(m_playClock.elapsed() * m_playFps / 1000.0 + 0.5);
  if (due <= m_playTicks)
    return;
  const auto advance = static_cast<int>(due - m_playTicks);
  m_playTicks = due;
  animate(advance);
}

void PlayerTool::stop()
{
  m_timer.stop();

  // set the button for play
  if (playButton) {
    playButton->setText(tr("Play"));
    playButton->setIcon(QIcon::fromTheme("media-playback-start"));
  }
}

bool PlayerTool::animate(int advance)
{
  if (!m_molecule)
    return false;

  const int count = frameTotal();
  if (count < 1)
    return false;

  // Playback is restricted to the [start, end] range from the tool widget.
  int firstFrame = m_firstFrameIdx ? m_firstFrameIdx->value() - 1 : 0;
  int lastFrame = m_lastFrameIdx ? m_lastFrameIdx->value() - 1 : count - 1;
  firstFrame = std::clamp(firstFrame, 0, count - 1);
  lastFrame = std::clamp(lastFrame, firstFrame, count - 1);

  // Wrap around the range so playback loops and multi-frame steps (shift +
  // arrow) land on a real frame instead of snapping back to the start.
  const int span = lastFrame - firstFrame + 1;
  int frame = shownFrame() + advance;
  if (frame < firstFrame || frame > lastFrame)
    frame = firstFrame + ((frame - firstFrame) % span + span) % span;

  return setFrame(frame);
}

bool PlayerTool::setFrame(int frame)
{
  if (!m_molecule)
    return false;

  const int count = frameTotal();
  if (count < 1)
    return false;

  if (onPublished())
    return displayPublishedFrame(std::clamp(frame, 0, count - 1));

  m_currentFrame = std::clamp(frame, 0, count - 1);
  m_molecule->setCoordinate3d(m_currentFrame);

  const bool bonding = m_dynamicBonding && m_dynamicBonding->isChecked();
  if (bonding) {
    m_molecule->clearBonds();
    m_molecule->perceiveBondsSimple();
  }
  syncWidgets();
  m_molecule->emitChanged(frameChangeFlags(bonding));
  return true;
}

void PlayerTool::syncWidgets()
{
  // The widgets drive animate(), so mute them while we write the new frame in.
  m_updatingWidgets = true;
  if (m_slider)
    m_slider->setValue(shownFrame());
  if (m_frameIdx)
    m_frameIdx->setValue(shownFrame() + 1);
  m_updatingWidgets = false;
}

void PlayerTool::recordMovie()
{
  auto* glWidget = qobject_cast<QtOpenGL::GLWidget*>(m_glWidget);
  if (glWidget == nullptr || m_molecule == nullptr)
    return;

  if (m_timer.isActive())
    m_timer.stop();

  QString baseFileName;
  if (m_molecule)
    baseFileName = m_molecule->data("fileName").toString().c_str();

  // TODO: check path for avconv and disable MP4 if not found
  // TODO: add PNG as an export (i.e., pile of PNG for later use)
  QString selfFilter = tr("Movie (*.mp4)");
  QString baseName = QFileDialog::getSaveFileName(
    qobject_cast<QWidget*>(parent()), tr("Export Bitmap Graphics"), "",
    tr("Movie (*.mp4);;Movie (*.avi);;GIF (*.gif)"), &selfFilter);

  if (baseName.isEmpty())
    return;

  QFileInfo fileInfo(baseName);
  if (!fileInfo.suffix().isEmpty())
    baseName = fileInfo.absolutePath() + "/" + fileInfo.baseName();

  // Ask for the frame size. Video encoders need even dimensions.
  QtOpenGL::ImageSizeDialog sizeDialog(glWidget, "playerTool/movie", false,
                                       true, qobject_cast<QWidget*>(parent()));
  sizeDialog.setWindowTitle(tr("Movie Size"));
  if (sizeDialog.exec() != QDialog::Accepted)
    return;
  QtOpenGL::RenderOptions renderOptions = sizeDialog.renderOptions();
  const int exportWidth = renderOptions.size.width();
  const int exportHeight = renderOptions.size.height();

  const bool published = onPublished();
  // Published frames only move atoms, so there is no bonding to redo.
  const bool bonding = !published && m_dynamicBonding->isChecked();
  const int total = frameTotal();
  int numberLength =
    static_cast<int>(ceil(log10(static_cast<float>(total) + 1)));

  // Afterwards, put back what was on screen before recording.
  const QString previousId = m_molecule->shownAnimationId();
  const int previousFrame = m_molecule->shownAnimationFrame();
  const auto restoreDisplay = qScopeGuard([&]() {
    if (!published || m_molecule->shownAnimationId() != m_source)
      return;
    if (previousId.isEmpty() || previousFrame < 0) {
      m_molecule->clearAnimationDisplay();
    } else if (!m_molecule->showAnimationFrame(
                 previousId, static_cast<size_t>(previousFrame))) {
      m_molecule->clearAnimationDisplay();
    }
  });

  // Advance to frame i and render it at the chosen size.
  auto renderFrame = [&](int i, QImage& image) {
    qApp->processEvents();
    if (published) {
      claimPlayback();
      if (!m_molecule->showAnimationFrame(m_source, static_cast<size_t>(i))) {
        QMessageBox::warning(qobject_cast<QWidget*>(parent()), tr("Avogadro"),
                             tr("Cannot render frame %1: %2")
                               .arg(i + 1)
                               .arg(tr("the frame is no longer available")));
        return false;
      }
    } else {
      m_molecule->setCoordinate3d(i);
      if (bonding) {
        m_molecule->clearBonds();
        m_molecule->perceiveBondsSimple();
      }
      m_molecule->emitChanged(frameChangeFlags(bonding));
    }

    QString error;
    image = glWidget->renderImage(renderOptions, &error);
    if (image.isNull()) {
      QMessageBox::warning(
        qobject_cast<QWidget*>(parent()), tr("Avogadro"),
        tr("Cannot render frame %1: %2").arg(i + 1).arg(error));
      return false;
    }
    return true;
  };

  if (selfFilter == tr("GIF (*.gif)")) {
    GifWriter writer;
    // GIF only supports up to 100 FPS, this minimizes breakage when FPS>100

    if (m_animationFPS->value() > 100) {
      QMessageBox::warning(
        qobject_cast<QWidget*>(parent()), tr("GIF FPS support warning"),
        tr("The GIF file format does not support frame rates over 100 FPS."));
    }
    const int delay = 100 / std::min(m_animationFPS->value(), 100);
    GifBegin(&writer, (baseName + ".gif").toLatin1().data(), exportWidth,
             exportHeight, delay);
    for (int i = 0; i < total; ++i) {
      QImage exportImage;
      if (!renderFrame(i, exportImage))
        break;

      // GIF-H wants tightly packed RGBA, which is what RGBA8888 scanlines
      // are (4 bytes per pixel is always 32-bit aligned).
      exportImage = exportImage.convertToFormat(QImage::Format_RGBA8888);
      if (exportImage.size() != renderOptions.size)
        break;
      GifWriteFrame(&writer, exportImage.constBits(), exportWidth, exportHeight,
                    delay);
    }
    GifEnd(&writer);
  } else if (selfFilter == tr("Movie (*.avi)")) {
    gwavi_t* gwavi;
    gwavi = gwavi_open((baseName + ".avi").toLatin1().data(), exportWidth,
                       exportHeight, "MJPG", m_animationFPS->value(), nullptr);
    if (gwavi == nullptr) {
      QMessageBox::warning(qobject_cast<QWidget*>(parent()), tr("Avogadro"),
                           tr("Cannot create the video file."));
      return;
    }
    for (int i = 0; i < total; ++i) {
      QImage exportImage;
      if (!renderFrame(i, exportImage))
        break;

      QByteArray ba;
      QBuffer buffer(&ba);
      buffer.open(QIODevice::WriteOnly);
      exportImage.save(&buffer, "JPG");

      if (gwavi_add_frame(
            gwavi, reinterpret_cast<const unsigned char*>(buffer.data().data()),
            buffer.size()) == -1) {
        QMessageBox::warning(qobject_cast<QWidget*>(parent()), tr("Avogadro"),
                             tr("Error: cannot add frame to video."));
      }
    }
    gwavi_close(gwavi);
  } else if (selfFilter == tr("Movie (*.mp4)")) {
    for (int i = 0; i < total; ++i) {
      QImage exportImage;
      if (!renderFrame(i, exportImage))
        return;

      QString fileName = QString::number(i);
      while (fileName.length() < numberLength)
        fileName.prepend('0');
      fileName.prepend(baseName);
      fileName.append(".png");

      if (!exportImage.save(fileName)) {
        QMessageBox::warning(qobject_cast<QWidget*>(parent()), tr("Avogadro"),
                             tr("Cannot save file %1.").arg(fileName));
        return;
      }
    }

    // Encode once, after all of the frames have been written.
    QStringList args;
    args << "-y"
         << "-r" << QString::number(m_animationFPS->value()) << "-i"
         << baseName + "%0" + QString::number(numberLength) + "d.png" << "-c:v"
         << "libx264"
         << "-r"
         << "30"
         << "-pix_fmt"
         << "yuv420p" << baseName + ".mp4";
    if (!QtGui::Utilities::runVideoEncoder(args)) {
      QMessageBox::warning(
        qobject_cast<QWidget*>(parent()), tr("Avogadro"),
        tr("Cannot run ffmpeg or avconv to encode the movie. The frames were "
           "saved as PNG files."));
    }
  }
}

void PlayerTool::sliderPositionChanged(int k)
{
  if (m_updatingWidgets)
    return;
  animate(k - shownFrame());
}

void PlayerTool::spinnerPositionChanged(int k)
{
  if (m_updatingWidgets)
    return;
  animate(k - shownFrame() - 1);
}

void PlayerTool::firstFramePositionChanged(int k)
{
  if (!m_molecule || !m_firstFrameIdx || !m_lastFrameIdx || !m_frameIdx)
    return;

  if (k < 1 || k > frameTotal()) {
    m_firstFrameIdx->setValue(1);
    return;
  }
  m_frameIdx->setMinimum(k);
  if (m_frameIdx->value() < k)
    m_frameIdx->setValue(k);

  m_lastFrameIdx->setMinimum(k);
  if (m_lastFrameIdx->value() < k)
    m_lastFrameIdx->setValue(k);
}

void PlayerTool::lastFramePositionChanged(int k)
{
  if (!m_molecule || !m_lastFrameIdx || !m_frameIdx)
    return;

  if (k < 1 || k > frameTotal()) {
    m_lastFrameIdx->setValue(frameTotal());
    return;
  }
  m_frameIdx->setMaximum(k);
  if (m_frameIdx->value() > k)
    m_frameIdx->setValue(k);
}

void PlayerTool::updateLimits()
{
  // A source with a single frame still has one frame to sit on.
  const int maxFrame = std::max(frameTotal(), 1);

  int& shown = onPublished() ? m_sourceFrame : m_currentFrame;
  shown = std::clamp(shown, 0, maxFrame - 1);

  // Reset every range explicitly, with the widgets muted: their handlers
  // would otherwise squeeze the others while only some have been updated.
  m_updatingWidgets = true;
  const QSignalBlocker sliderBlocker(m_slider);
  const QSignalBlocker frameBlocker(m_frameIdx);
  const QSignalBlocker firstBlocker(m_firstFrameIdx);
  const QSignalBlocker lastBlocker(m_lastFrameIdx);
  if (m_firstFrameIdx) {
    m_firstFrameIdx->setRange(1, maxFrame);
    m_firstFrameIdx->setValue(1);
  }
  if (m_lastFrameIdx) {
    m_lastFrameIdx->setRange(1, maxFrame);
    m_lastFrameIdx->setValue(maxFrame);
  }
  if (m_frameIdx) {
    m_frameIdx->setRange(1, maxFrame);
    m_frameIdx->setSuffix("/" + QString::number(maxFrame));
  }
  if (m_slider)
    m_slider->setRange(0, maxFrame - 1);
  if (m_frameIdx)
    m_frameIdx->setValue(shown + 1);
  if (m_slider)
    m_slider->setValue(shown);
  m_updatingWidgets = false;
}

QVariantMap PlayerTool::frameResult() const
{
  QVariantMap result;
  result.insert(QStringLiteral("frame"),
                onPublished() ? m_sourceFrame : m_molecule->coordinate3d());
  result.insert(QStringLiteral("count"), frameTotal());
  result.insert(QStringLiteral("source"), m_source);
  return result;
}

bool PlayerTool::stepFrame(int delta)
{
  const int count = frameTotal();
  if (count < 1)
    return false;

  const int frame = ((shownFrame() + delta) % count + count) % count;
  return setFrame(frame);
}

void PlayerTool::registerPlayerToolCommands()
{
  using QtGui::CommandArguments;
  using QtGui::CommandArgumentSpec;
  using QtGui::CommandSpec;

  auto requireFrames = [this]() -> bool {
    if (frameTotal() == 0) {
      emit commandFailed(onPublished()
                           ? tr("The animation source has no frames.")
                           : tr("The molecule has no coordinate sets."));
      return false;
    }
    return true;
  };

  CommandSpec nextFrameSpec;
  nextFrameSpec.name = QStringLiteral("nextFrame");
  nextFrameSpec.description =
    tr("Advance one frame across the full 0 to count - 1 range of the "
       "current animation source (ignoring the panel's Start/End range), "
       "looping to the first frame after the last. Returns {\"frame\": …, "
       "\"count\": …, \"source\": …}.");
  nextFrameSpec.handler = [this, requireFrames](const CommandArguments&) {
    if (!requireFrames())
      return;
    if (!stepFrame(1)) {
      emit commandFailed(tr("The frame cannot be shown."));
      return;
    }
    emit commandFinished(QString(), frameResult());
  };
  commandRegistry().add(std::move(nextFrameSpec));

  CommandSpec previousFrameSpec;
  previousFrameSpec.name = QStringLiteral("previousFrame");
  previousFrameSpec.description =
    tr("Step back one frame across the full 0 to count - 1 range of the "
       "current animation source (ignoring the panel's Start/End range), "
       "looping to the last frame before the first. Returns {\"frame\": …, "
       "\"count\": …, \"source\": …}.");
  previousFrameSpec.handler = [this, requireFrames](const CommandArguments&) {
    if (!requireFrames())
      return;
    if (!stepFrame(-1)) {
      emit commandFailed(tr("The frame cannot be shown."));
      return;
    }
    emit commandFinished(QString(), frameResult());
  };
  commandRegistry().add(std::move(previousFrameSpec));

  CommandSpec setCoordinateSetSpec;
  setCoordinateSetSpec.name = QStringLiteral("setCoordinateSet");
  setCoordinateSetSpec.description =
    tr("Jump to a frame across the full 0 to count - 1 range of the current "
       "animation source (ignoring the panel's Start/End range), given as a "
       "zero-based index: {\"index\": n}. Returns {\"frame\": …, "
       "\"count\": …, \"source\": …}.");
  setCoordinateSetSpec.arguments = { CommandArgumentSpec::integer(
                                       QStringLiteral("index"),
                                       tr("Zero-based frame index."))
                                       .withRequired()
                                       .withRange(0, std::nullopt) };
  setCoordinateSetSpec.handler = [this,
                                  requireFrames](const CommandArguments& args) {
    if (!requireFrames())
      return;
    const auto count = static_cast<qlonglong>(frameTotal());
    const qlonglong index = args.integer(QStringLiteral("index"));
    if (index < 0 || index >= count) {
      emit commandFailed(
        tr("index must be a whole number from 0 to %1.").arg(count - 1));
      return;
    }
    if (!setFrame(static_cast<int>(index))) {
      emit commandFailed(tr("The frame cannot be shown."));
      return;
    }
    emit commandFinished(QString(), frameResult());
  };
  commandRegistry().add(std::move(setCoordinateSetSpec));

  CommandSpec coordinateSetCountSpec;
  coordinateSetCountSpec.name = QStringLiteral("coordinateSetCount");
  coordinateSetCountSpec.description =
    tr("Report the current frame and the number of frames in the current "
       "animation source, without changing anything. Returns {\"frame\": …, "
       "\"count\": …, \"source\": …}.");
  coordinateSetCountSpec.handler = [this,
                                    requireFrames](const CommandArguments&) {
    if (!requireFrames())
      return;
    emit commandFinished(QString(), frameResult());
  };
  commandRegistry().add(std::move(coordinateSetCountSpec));

  CommandSpec listAnimationSourcesSpec;
  listAnimationSourcesSpec.name = QStringLiteral("listAnimationSources");
  listAnimationSourcesSpec.description =
    tr("List what the animation tool can play: the trajectory and any "
       "published frames such as a vibration. Returns {\"sources\": "
       "[{\"id\": …, \"label\": …, \"frames\": …}, …], \"current\": id}.");
  listAnimationSourcesSpec.handler = [this](const CommandArguments&) {
    QVariantList sources;
    auto addSource = [&sources](const QString& id, const QString& label,
                                int frames) {
      QVariantMap entry;
      entry.insert(QStringLiteral("id"), id);
      entry.insert(QStringLiteral("label"), label);
      entry.insert(QStringLiteral("frames"), frames);
      sources << entry;
    };
    const auto count = static_cast<int>(m_molecule->coordinate3dCount());
    if (count >= 1) {
      addSource(trajectoryId(), tr("Trajectory (%n frame(s))", nullptr, count),
                count);
    }
    const QStringList ids = publishedIds();
    for (const QString& id : ids) {
      addSource(id, m_molecule->animationFrameLabel(id),
                static_cast<int>(m_molecule->animationFrameCount(id)));
    }
    QVariantMap result;
    result.insert(QStringLiteral("sources"), sources);
    result.insert(QStringLiteral("current"), m_source);
    emit commandFinished(QString(), result);
  };
  commandRegistry().add(std::move(listAnimationSourcesSpec));

  CommandSpec setAnimationSourceSpec;
  setAnimationSourceSpec.name = QStringLiteral("setAnimationSource");
  setAnimationSourceSpec.description =
    tr("Choose what the animation tool plays, by id: {\"source\": id}. "
       "Returns {\"frame\": …, \"count\": …, \"source\": …}.");
  setAnimationSourceSpec.arguments = {
    CommandArgumentSpec::string(
      QStringLiteral("source"),
      tr("Animation source id (for example, \"trajectory\" or "
         "\"vibration\")."))
      .withRequired()
  };
  setAnimationSourceSpec.handler = [this](const CommandArguments& args) {
    const QString id = args.string(QStringLiteral("source"));
    if (id.isEmpty()) {
      emit commandFailed(tr("source is required."));
      return;
    }
    if (!selectSource(id, true)) {
      emit commandFailed(tr("There is no animation source \"%1\".").arg(id));
      return;
    }
    emit commandFinished(QString(), frameResult());
  };
  commandRegistry().add(std::move(setAnimationSourceSpec));
}

bool PlayerTool::handleCommand(const QString& command,
                               const QVariantMap& options)
{
  return commandRegistry().handle(command, options, m_molecule);
}

} // namespace Avogadro::QtPlugins
