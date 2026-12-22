/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "autoopt.h"
#include "csvrthermostat.h"

#include <avogadro/calc/energymanager.h>
#include <avogadro/calc/energyoptimizer.h>
#include <avogadro/calc/lennardjones.h>

#include <avogadro/core/contrastcolor.h>
#include <avogadro/core/hiddenatoms.h>
#include <avogadro/core/vector.h>

#include <avogadro/qtgui/calcworker.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <avogadro/qtopengl/glwidget.h>

#include <avogadro/rendering/camera.h>
#include <avogadro/rendering/geometrynode.h>
#include <avogadro/rendering/glrenderer.h>
#include <avogadro/rendering/groupnode.h>
#include <avogadro/rendering/textlabel2d.h>
#include <avogadro/rendering/textlabel3d.h>
#include <avogadro/rendering/textproperties.h>

#include <QAction>
#include <QFormLayout>
#include <QComboBox>
#include <QDoubleSpinBox>
#include <QPushButton>
#include <QSettings>
#include <QElapsedTimer>
#include <QThread>
#include <QTimer>

#include <QtGui/QIcon>
#include <QtGui/QKeyEvent>
#include <QtGui/QMouseEvent>
#include <QtGui/QWheelEvent>

#include <QDebug>

#include <algorithm>
#include <memory>

using Avogadro::QtGui::Molecule;
using Avogadro::Rendering::GeometryNode;
using Avogadro::Rendering::GroupNode;
using Avogadro::Rendering::Identifier;
using Avogadro::Rendering::TextLabel2D;
using Avogadro::Rendering::TextLabel3D;
using Avogadro::Rendering::TextProperties;

namespace Avogadro::QtPlugins {

using QtGui::Molecule;
using QtGui::RWAtom;

#define ROTATION_SPEED 0.5

AutoOpt::AutoOpt(QObject* parent_)
  : QtGui::ToolPlugin(parent_), m_activateAction(new QAction(this)),
    m_molecule(nullptr), m_renderer(nullptr), m_pressedButtons(Qt::NoButton),
    m_toolWidget(nullptr), m_currentMethod("LJ")
{
  QString shortcut = tr("Ctrl+7", "control-key 7");
  m_activateAction->setText(tr("Auto Optimize"));
  m_activateAction->setToolTip(
    tr("Auto Optimize Tool\t(%1)\n\n"
       "Navigation Functions when clicking in empty space.\n"
       "Left Mouse:\tRotate Space\n"
       "Middle Mouse:\tZoom Space\n"
       "Right Mouse:\tMove Space\n"
       "Double-Click:\tReset View\n\n"
       "When running:\n"
       "Left Mouse:\tClick and drag atoms to move them.\n"
       "Right Mouse:\tClick and drag to rotate atoms.")
      .arg(shortcut));
  setIcon();

  // used to run the optimization step
  connect(&m_timer, &QTimer::timeout, this, &AutoOpt::optimizeStep);

  // set up the the thermostat
  m_thermostat =
    new CSVRThermostat(m_temperature, m_timeStep, m_timeStep * 200.0);
}

AutoOpt::~AutoOpt()
{
  cleanupWorker();

  // Join anything that blew through its shutdown timeout before our children
  // are destroyed - Qt aborts the process if a running QThread is deleted.
  const QList<QThread*> stillRunning = m_retiredThreads;
  for (QThread* thread : stillRunning) {
    thread->quit();
    thread->wait();
  }
  m_retiredThreads.clear();

  delete m_thermostat;
}

void AutoOpt::cleanupWorker()
{
  if (m_workerThread) {
    // Stop listening before tearing the thread down. A result the worker
    // already emitted is sitting in our event queue sized for the pre-edit
    // molecule, and moleculeChanged() restarts us straight away - the
    // handlers would then apply those coordinates to the edited molecule.
    if (m_worker) {
      m_worker->cancel();
      disconnect(m_worker, nullptr, this, nullptr);
    }
    m_workerThread->quit();
    // The worker deletes itself via the thread's finished() signal, but the
    // thread is parented to us, so one leaks per restart unless we drop it.
#ifdef Q_OS_WASM
    if (m_workerThread->isFinished()) {
#else
    if (m_workerThread->wait(5000)) {
#endif
      m_workerThread->deleteLater();
    } else {
      // Still chewing on a chunk. Deleting a running QThread is fatal and so
      // is letting ~QObject collect it as a child, so keep track of it and
      // clean up once it does stop; the destructor joins whatever is left.
      QThread* stalled = m_workerThread;
      m_retiredThreads.append(stalled);
      connect(stalled, &QThread::finished, this, [this, stalled]() {
        m_retiredThreads.removeAll(stalled);
        stalled->deleteLater();
      });
    }
    m_workerThread = nullptr;
    m_worker = nullptr;
  }
  m_computePending = false;
}

void AutoOpt::startWorker()
{
  cleanupWorker();

  auto n = m_molecule->atomCount();
  // Coordinates of hidden atoms are zeroed too. The worker leaves hidden atoms
  // out of the calculation on its own; the mask keeps the integrator from
  // moving them.
  auto mask = Core::activeCoordinateMask(m_molecule->molecule());
  m_startHidden = Core::hiddenAtomMask(m_molecule->molecule());
  m_startHadHidden = std::find(m_startHidden.begin(), m_startHidden.end(),
                               true) != m_startHidden.end();

  auto constraints = m_molecule->molecule().constraints();

  std::unique_ptr<Calc::EnergyCalculator> calc(
    Calc::EnergyManager::instance().model(m_currentMethod));
  if (calc == nullptr)
    return;

  // Apply the model's user options (e.g. a script model's executable path or
  // solvent), as saved by the Force Field dialog. Read on every start so an
  // edit there takes effect without restarting Avogadro.
  QSettings settings;
  const QString modelOptions = settings.value("forcefield/modelUserOptions")
                                 .toMap()
                                 .value(QString::fromStdString(m_currentMethod))
                                 .toString();
  if (!modelOptions.trimmed().isEmpty() &&
      !calc->setUserOptions(modelOptions.toStdString())) {
    qWarning() << "Failed to parse user options for energy model"
               << QString::fromStdString(m_currentMethod);
  }

  Core::Molecule snapshot =
    static_cast<const Core::Molecule&>(m_molecule->molecule());

  m_workerThread = new QThread(this);
  m_worker = new QtGui::CalcWorker();
  m_worker->moveToThread(m_workerThread);

  connect(m_workerThread, &QThread::finished, m_worker, &QObject::deleteLater);

  // Everything this worker emits is stamped with its generation. Results it
  // had already emitted when an edit retired it are still queued for us, and
  // their coordinates describe the pre-edit molecule - drop them rather than
  // apply them or let them clear m_computePending for the live worker.
  const quint64 generation = ++m_workerGeneration;

  // Connect signals based on task. For dynamics we also connect the optimize
  // signal so the pre-relax phase can drive optimization chunks through the
  // same worker before MD begins.
  auto optimizeDone = [this, generation](Eigen::VectorXd positions,
                                         Eigen::VectorXd gradient,
                                         double energy, bool converged) {
    if (generation != m_workerGeneration)
      return;
    onOptimizeStepDone(positions, gradient, energy, converged);
  };
  auto gradientDone = [this, generation](Eigen::VectorXd gradient,
                                         double energy) {
    if (generation != m_workerGeneration)
      return;
    onGradientDone(gradient, energy);
  };

  if (m_task == 0) {
    connect(m_worker, &QtGui::CalcWorker::optimizeFinished, this, optimizeDone);
  } else {
    connect(m_worker, &QtGui::CalcWorker::evaluateFinished, this, gradientDone);
    connect(m_worker, &QtGui::CalcWorker::optimizeFinished, this, optimizeDone);
  }
  connect(m_worker, &QtGui::CalcWorker::calculatorReady, this,
          [this, generation]() {
            if (generation != m_workerGeneration)
              return;
            onWorkerReady();
          });

  // Keep ownership in the queued call until the worker accepts the calculator.
  // An immediate stop can destroy this event before initialization runs.
  QMetaObject::invokeMethod(
    m_worker,
    [worker = m_worker, calc = std::move(calc), snapshot, mask,
     constraints]() mutable {
      worker->initCalculator(calc.release(), snapshot, mask, constraints);
    },
    Qt::QueuedConnection);

  // Start the thread only after everything above is set up. Thread creation
  // orders these writes before the worker runs in a way TSan can see; the
  // queued event alone is ordered inside uninstrumented Qt.
  m_workerThread->start();
}

void AutoOpt::setIcon(bool darkTheme)
{
  Q_UNUSED(darkTheme);
  m_activateAction->setIcon(QIcon(":/icons/autoopt.svg"));
}

namespace {
bool anyLayerHidden(const Core::Molecule& molecule)
{
  const auto info = molecule.layerInfo();
  return info && std::find(info->visible.begin(), info->visible.end(), false) !=
                   info->visible.end();
}
} // namespace

void setMasses(Eigen::ArrayXd& masses, const QtGui::Molecule* mol)
{
  masses.resize(mol->atomCount() * 3); // 3N to match coordinates
  for (unsigned int i = 0; i < mol->atomCount(); i++) {
    Real mass = mol->atom(i).mass();
    if (mass < 0.5)
      mass = 1.0; // for dummy atoms

    masses[i * 3] = mass;
    masses[i * 3 + 1] = mass;
    masses[i * 3 + 2] = mass;
  }
}

void AutoOpt::setMolecule(QtGui::Molecule* mol)
{
  auto* next = mol ? mol->undoMolecule() : nullptr;
  if (next == m_molecule)
    return;
  if (m_running)
    stop();
  if (m_molecule)
    disconnect(&m_molecule->molecule(), nullptr, this, nullptr);
  m_molecule = next;
  m_object = Rendering::Identifier();
  if (mol) {
    connect(mol, &QtGui::Molecule::changed, this, &AutoOpt::moleculeChanged);
    setMasses(m_masses, mol);
  }
}

void AutoOpt::registerCommands()
{
  ToolPlugin::registerCommands();
  emit registerCommand(
    "startAutoOptimize",
    tr("Start auto optimization. The 'method' option names the energy method "
       "(e.g., UFF)."));
  emit registerCommand("stopAutoOptimize", tr("Stop auto optimization."));
}

bool AutoOpt::handleCommand(const QString& command, const QVariantMap& options)
{
  if (command == "stopAutoOptimize") {
    if (m_running)
      stop();
    return true;
  }
  if (command != "startAutoOptimize" || m_running || !m_molecule)
    return false;

  const auto method = options.value("method").toString().toStdString();
  const auto methods = Calc::EnergyManager::instance().identifiersForMolecule(
    m_molecule->molecule());
  if (methods.find(method) == methods.end())
    return false;
  m_currentMethod = method;
  start();
  return m_running;
}

void AutoOpt::moleculeChanged(unsigned int changes)
{
  if (!m_running)
    return;
  // Ignore the position-only updates we emit during optimization/dynamics.
  if (changes == (Molecule::Atoms | Molecule::Moved))
    return;

  // Restart so the worker resnapshots the new topology. For dynamics this
  // re-enters the pre-relax phase set up in start(), which bleeds off the
  // edit-induced gradient via optimization chunks before MD resumes
  // (issue #2788). For optimization the gradients are self-correcting.
  stop();
  start();
}

QWidget* AutoOpt::toolWidget() const
{
  QSettings settings;
  if (!m_toolWidget && m_molecule) {
    m_toolWidget = new QWidget();
    m_toolWidget->setWindowTitle(tr("Auto Optimize"));

    // set up a form layout
    QFormLayout* form = new QFormLayout(m_toolWidget);

    QComboBox* taskComboBox = new QComboBox();
    taskComboBox->setObjectName("taskComboBox");
    taskComboBox->addItem(tr("Optimize"));
    taskComboBox->addItem(tr("Dynamics"));
    taskComboBox->setCurrentIndex(0);
    connect(taskComboBox, &QComboBox::currentIndexChanged, this,
            &AutoOpt::taskChanged);
    form->addRow(tr("Task:"), taskComboBox);

    // method combo box
    QComboBox* methodComboBox = new QComboBox();
    methodComboBox->setObjectName("methodComboBox");
    // check the methods for this molecule
    auto mol = m_molecule->molecule();
    auto list = Calc::EnergyManager::instance().identifiersForMolecule(mol);
    for (const auto& option : list) {
      methodComboBox->addItem(option.c_str());
    }

    // check for the previous saved method
    auto recommended = Calc::EnergyManager::instance().recommendedModel(mol);
    QString currentMethod =
      settings.value("autoopt/method", recommended.c_str()).toString();

    // check to make sure currentMethod is in the list
    // otherwise use recommended
    if (!methodComboBox->findText(currentMethod))
      currentMethod = recommended.c_str();
    methodComboBox->setCurrentIndex(methodComboBox->findText(currentMethod));

    connect(methodComboBox, &QComboBox::currentTextChanged, this,
            &AutoOpt::methodChanged);
    form->addRow(tr("Method:"), methodComboBox);

    // add a temperature double spin box for dynamics
    QDoubleSpinBox* temperatureSpinBox = new QDoubleSpinBox();
    temperatureSpinBox->setObjectName("temperatureSpinBox");
    temperatureSpinBox->setRange(0.0, 1000.0);
    temperatureSpinBox->setSingleStep(1.0);
    temperatureSpinBox->setDecimals(1);
    temperatureSpinBox->setSuffix(" K"); // don't translate units
    temperatureSpinBox->setValue(300.0);
    connect(temperatureSpinBox, &QDoubleSpinBox::valueChanged, this,
            &AutoOpt::temperatureChanged);
    form->addRow(tr("Temperature:"), temperatureSpinBox);

    // add a timestep double spin box for dynamics
    QDoubleSpinBox* timeStepSpinBox = new QDoubleSpinBox();
    timeStepSpinBox->setObjectName("timeStepSpinBox");
    timeStepSpinBox->setRange(0.1, 10.0);
    timeStepSpinBox->setSingleStep(0.5);
    timeStepSpinBox->setDecimals(1);
    timeStepSpinBox->setSuffix(" fs"); // don't translate units
    timeStepSpinBox->setValue(1.0);
    connect(timeStepSpinBox, &QDoubleSpinBox::valueChanged, this,
            &AutoOpt::timeStepChanged);
    form->addRow(tr("Timestep:"), timeStepSpinBox);

    // disable the temperature and timestep for now
    temperatureSpinBox->setEnabled(false);
    timeStepSpinBox->setEnabled(false);

    // start stop button
    QPushButton* startStopButton = new QPushButton();
    startStopButton->setObjectName("startStopButton");
    auto updateButton = [this, startStopButton]() {
      startStopButton->setText(m_running ? tr("Stop") : tr("Start"));
      startStopButton->setIcon(
        QIcon::fromTheme(m_running ? "process-stop" : "go-down"));
    };
    connect(this, &AutoOpt::runningChanged, startStopButton, updateButton);
    updateButton();
    connect(startStopButton, &QPushButton::clicked, this, &AutoOpt::startStop);
    form->addRow(startStopButton);

    m_toolWidget->setLayout(form);
  }
  return m_toolWidget;
}

void AutoOpt::taskChanged(int index)
{
  m_task = index;

  auto* temperatureSpinBox =
    m_toolWidget->findChild<QDoubleSpinBox*>("temperatureSpinBox");
  auto* timeStepSpinBox =
    m_toolWidget->findChild<QDoubleSpinBox*>("timeStepSpinBox");

  bool enabled = (index == 1);
  temperatureSpinBox->setEnabled(enabled);
  timeStepSpinBox->setEnabled(enabled);

  if (index == 1) { // dynamics
    // enable the temperature and timestep
    disconnect(&m_timer, &QTimer::timeout, this, &AutoOpt::optimizeStep);
    connect(&m_timer, &QTimer::timeout, this, &AutoOpt::dynamicsStep);
  } else {
    // disable the temperature and timestep
    disconnect(&m_timer, &QTimer::timeout, this, &AutoOpt::dynamicsStep);
    connect(&m_timer, &QTimer::timeout, this, &AutoOpt::optimizeStep);
  }
}

void AutoOpt::temperatureChanged(double temp)
{
  m_temperature = temp;
}

void AutoOpt::timeStepChanged(double timeStep)
{
  m_timeStep = timeStep;
}

void AutoOpt::startStop()
{
  if (m_running)
    stop();
  else {
    if (m_toolWidget) {
      auto* comboBox = m_toolWidget->findChild<QComboBox*>("methodComboBox");
      m_currentMethod = comboBox->currentText().toStdString();
    }
    start();
  }
}

void AutoOpt::start()
{
  if (m_running || !m_molecule || m_molecule->atomCount() == 0 ||
      m_molecule->atomPositions3d().size() != m_molecule->atomCount())
    return;

  m_running = true;

  m_molecule->beginMergeMode(tr("Auto Optimize"));

  m_energy = 0.0;
  m_deltaE = 0.0;
  // Re-bootstrap the adaptive chunk size each run (molecule / method may
  // have changed). optimizeStep() refills algorithm + initial chunk when 0.
  m_optOptions.chunkIterations = 0;

  // set up masses first (needed for velocity initialization)
  setMasses(m_masses, &m_molecule->molecule());

  // set the initial velocities
  m_velocities.resize(m_molecule->atomCount() * 3);
  m_acceleration.resize(m_molecule->atomCount() * 3);
  m_acceleration.setZero();
  m_firstStep = true; // reset for Velocity Verlet
  if (m_task == 1) {
    // For dynamics, initialize to Maxwell-Boltzmann distribution
    m_thermostat->setTargetTemperature(m_temperature);

    // Count free coordinates from the frozen atom mask
    const auto mask = Core::activeCoordinateMask(m_molecule->molecule());
    int freeDOF = static_cast<int>(mask.sum());
    // Subtract 3 for overall translation unless periodic (unit cell)
    if (m_molecule->molecule().unitCell() == nullptr)
      freeDOF -= 3;
    m_thermostat->setDegreesOfFreedom(std::max(freeDOF, 1));

    // Frozen and hidden atoms get no velocity and take no part in the
    // temperature.
    initializeActiveVelocities(*m_thermostat, mask, m_masses, m_velocities);

    // Start in pre-relaxation mode. dynamicsStep() will run optimize chunks
    // until the predicted post-step temperature is within s_preRelaxTempMargin
    // of the target, then transition to MD.
    m_preRelaxing = true;
    m_preRelaxIters = 0;
  } else {
    m_velocities.setZero();
    m_preRelaxing = false;
  }

  // Start the worker thread — timer begins in onWorkerReady
  startWorker();
  if (!m_worker) {
    stop();
    return;
  }
  emit runningChanged();
  emit drawablesChanged();
}

void AutoOpt::onWorkerReady()
{
  if (!m_running)
    return;

  // Now that the worker is ready, start the timer
  qint64 minimumStep = 33; // 30 fps
  m_oneStepTime = minimumStep;
  m_timer.start(m_oneStepTime);
}

void AutoOpt::stop()
{
  m_timer.stop();
  m_running = false;

  cleanupWorker();

  if (m_molecule)
    m_molecule->endMergeMode();

  emit runningChanged();
  emit drawablesChanged();
}

void AutoOpt::methodChanged(const QString& method)
{
  m_currentMethod = method.toStdString();
  // save the choice for next time
  QSettings settings;
  settings.setValue("autoopt/method", method);

  // need to stop the current optimization,
  // then restart after a brief pause
  if (m_running) {
    stop();
    start();
  }
}

void AutoOpt::optimizeStep()
{
  if (!m_running) {
    m_timer.stop();
    return;
  }

  // Skip if a previous computation is still in progress
  if (m_computePending || !m_worker || m_molecule == nullptr ||
      m_molecule->atomCount() == 0)
    return;

  int n = m_molecule->atomCount();
  Core::Array<Vector3> pos = m_molecule->atomPositions3d();
  Eigen::Map<Eigen::VectorXd> map(pos[0].data(), 3 * n);
  Eigen::VectorXd positions = map;

  // Initialize options once per run, then let adaptive chunk sizing in
  // onOptimizeStepDone take over. Hybrid drives ABC-FIRE then L-BFGS.
  if (m_optOptions.chunkIterations == 0) {
    m_optOptions.algorithm = Calc::OptimizationAlgorithm::Hybrid;
    m_optOptions.chunkIterations = 2;
  }

  m_computePending = true;
  m_chunkTimer.start();
  QMetaObject::invokeMethod(
    m_worker, "runOptimizeChunk", Qt::QueuedConnection,
    Q_ARG(Eigen::VectorXd, positions),
    Q_ARG(Avogadro::Calc::OptimizationOptions, m_optOptions));
}

void AutoOpt::onOptimizeStepDone(Eigen::VectorXd positions,
                                 Eigen::VectorXd gradient, double energy,
                                 bool converged)
{
  Q_UNUSED(converged);
  m_computePending = false;

  // Adapt chunk size toward the timer interval (also 30 fps by default).
  // Done before the early-return so the next tick benefits even if the
  // user briefly paused the run. Sub-ms resolution via nsecsElapsed.
  const double elapsedMs =
    m_chunkTimer.isValid() ? m_chunkTimer.nsecsElapsed() / 1.0e6 : 0.0;
  if (m_optOptions.chunkIterations > 0) {
    constexpr double kTargetMs = 33.0; // 30 fps
    constexpr double kSmoothing = 0.7;
    constexpr size_t kMinChunk = 1;
    constexpr size_t kMaxChunk = 200;
    m_optOptions.chunkIterations =
      Calc::adaptChunkIterations(m_optOptions.chunkIterations, elapsedMs,
                                 kTargetMs, kSmoothing, kMinChunk, kMaxChunk);
  }

  if (!m_running || m_molecule == nullptr)
    return;

  int n = m_molecule->atomCount();

  // Hiding a layer emits no molecule change, so an atom hidden after the
  // worker started would still be optimized (and written back) here. Restart
  // with the new mask instead. Nothing to compare when no layer is hidden now
  // and none was at the start.
  if (m_startHadHidden || anyLayerHidden(m_molecule->molecule())) {
    if (Core::hiddenAtomMask(m_molecule->molecule()) != m_startHidden) {
      stop();
      start();
      return;
    }
  }

  // Defensive: never map a coordinate vector that doesn't match the molecule
  // we're about to write it into.
  if (positions.size() != 3 * n)
    return;

  if (n > 0 && std::isfinite(energy) && positions.allFinite()) {
    m_deltaE = energy - m_energy;
    m_energy = energy;

    Core::Array<Vector3> pos(n);
    Eigen::Map<Eigen::VectorXd>(pos[0].data(), 3 * n) = positions;

    // The chunk was computed from positions taken before any drag in
    // progress, so keep the dragged atoms where the user put them.
    if (m_dragging) {
      for (Index i = 0; i < static_cast<Index>(n); ++i) {
        if (isDragged(i))
          pos[i] = m_molecule->atomPosition3d(i);
      }
    }

    // Other code (e.g., a mouse release) may have cleared the interactive
    // flag; without it each step would add a new undo command.
    m_molecule->setInteractive(true);
    m_molecule->setAtomPositions3d(
      pos, m_preRelaxing ? tr("Relax for Dynamics") : tr("Optimize Geometry"));
    Molecule::MoleculeChanges changes = Molecule::Atoms | Molecule::Moved;
    m_molecule->emitChanged(changes);
  }

  // Pre-relax exit check: would the first MD kick push T well above target?
  // The first Verlet step adds ~a*dt to each velocity, so estimate T from
  // (v_MB + a*dt). If we're close enough — or we've hit the safety cap —
  // switch to actual dynamics on the next timer tick.
  if (m_preRelaxing && gradient.size() == 3 * n && gradient.allFinite() &&
      m_masses.size() == 3 * n) {
    Eigen::VectorXd accel =
      -units::FORCE_CONVERSION * gradient.array() / m_masses.array();
    Eigen::VectorXd kickedV = m_velocities + accel * m_timeStep;
    double predictedT = m_thermostat->compute_temperature(kickedV, m_masses);

    ++m_preRelaxIters;
    if (predictedT <= m_temperature + s_preRelaxTempMargin ||
        m_preRelaxIters >= s_maxPreRelaxIters) {
      m_preRelaxing = false;
      // Geometry shifted during pre-relax — refresh MB velocities at target.
      initializeActiveVelocities(
        *m_thermostat, Core::activeCoordinateMask(m_molecule->molecule()),
        m_masses, m_velocities);
      // Seed the integrator with the gradient we just computed so the first
      // Verlet step uses a proper a(t) instead of a cold-start kick.
      m_acceleration = accel;
      m_firstStep = false;
    }
  }
}

void AutoOpt::dynamicsStep()
{
  if (!m_running) {
    m_timer.stop();
    return;
  }

  // Skip if a previous computation is still in progress
  if (m_computePending || !m_worker || m_molecule == nullptr ||
      m_molecule->atomCount() == 0)
    return;

  int n = m_molecule->atomCount();
  double dt = m_timeStep;

  Core::Array<Vector3> pos = m_molecule->atomPositions3d();
  Eigen::Map<Eigen::VectorXd> map(pos[0].data(), 3 * n);
  Eigen::VectorXd positions = map;

  // Pre-relax: run an optimization chunk instead of a Verlet step until the
  // gradient is small enough that the first MD kick won't blow up T.
  if (m_preRelaxing) {
    if (m_optOptions.chunkIterations == 0) {
      m_optOptions.algorithm = Calc::OptimizationAlgorithm::Hybrid;
      m_optOptions.chunkIterations = 2;
    }
    m_computePending = true;
    m_chunkTimer.start();
    QMetaObject::invokeMethod(
      m_worker, "runOptimizeChunk", Qt::QueuedConnection,
      Q_ARG(Eigen::VectorXd, positions),
      Q_ARG(Avogadro::Calc::OptimizationOptions, m_optOptions));
    return;
  }

  // get the frozen atoms
  auto mask = Core::activeCoordinateMask(m_molecule->molecule());

  // check m_masses
  if (m_masses.rows() != 3 * n)
    setMasses(m_masses, &(m_molecule->molecule()));

  // Velocity Verlet Step 1: Update positions
  // x(t+dt) = x(t) + v(t)*dt + 0.5*a(t)*dt^2
  Eigen::VectorXd velocityTerm = m_velocities * dt;
  Eigen::VectorXd accelTerm = 0.5 * m_acceleration * dt * dt;

  // zero out frozen atoms from the mask
  velocityTerm = velocityTerm.array() * mask.array();
  accelTerm = accelTerm.array() * mask.array();

  Eigen::VectorXd newPositions = positions + velocityTerm + accelTerm;

  // Limit maximum displacement per atom to prevent instability.
  const double baseDisplacement = 0.33 * std::sqrt(12.0 / 300.0);
  Eigen::ArrayXd maxDisplacements =
    baseDisplacement * (m_temperature / m_masses).sqrt();
  Eigen::VectorXd displacement = newPositions - positions;
  for (int i = 0; i < n; ++i) {
    double dist = displacement.segment<3>(3 * i).norm();
    double limit = maxDisplacements[3 * i];
    if (dist > limit) {
      double scale = limit / dist;
      displacement.segment<3>(3 * i) *= scale;
      m_velocities.segment<3>(3 * i) *= scale;
    }
  }
  newPositions = positions + displacement;

  // A non-finite integration step means the trajectory has blown up. Don't
  // move the molecule and don't hand NaN coordinates to the energy method -
  // stop the run instead.
  if (!newPositions.allFinite()) {
    stop();
    return;
  }

  // Update molecule positions immediately (visual feedback)
  Core::Array<Vector3> newPos(n);
  Eigen::Map<Eigen::VectorXd>(newPos[0].data(), 3 * n) = newPositions;
  m_molecule->setInteractive(true); // keep merging (see onOptimizeStepDone)
  m_molecule->setAtomPositions3d(newPos, tr("Molecular Dynamics"));
  Molecule::MoleculeChanges changes = Molecule::Atoms | Molecule::Moved;
  m_molecule->emitChanged(changes);

  // Send newPositions to worker for gradient computation (Verlet Step 2)
  m_computePending = true;
  QMetaObject::invokeMethod(m_worker, "runGradient", Qt::QueuedConnection,
                            Q_ARG(Eigen::VectorXd, newPositions));
}

void AutoOpt::onGradientDone(Eigen::VectorXd gradient, double energy)
{
  Q_UNUSED(energy);
  m_computePending = false;

  if (!m_running || m_molecule == nullptr)
    return;

  int n = m_molecule->atomCount();
  double dt = m_timeStep;

  // Defensive: the integrator arrays are all resized together in start(), so
  // a mismatch means this gradient belongs to a molecule we've since edited.
  if (gradient.size() != 3 * n || m_masses.size() != 3 * n ||
      m_velocities.size() != 3 * n || m_acceleration.size() != 3 * n)
    return;

  auto mask = Core::activeCoordinateMask(m_molecule->molecule());

  // update the thermostat settings
  int freeDOF = static_cast<int>(mask.sum());
  if (m_molecule->molecule().unitCell() == nullptr)
    freeDOF -= 3;
  m_thermostat->setTargetTemperature(m_temperature);
  m_thermostat->setTimeStep(m_timeStep);
  m_thermostat->setDegreesOfFreedom(std::max(freeDOF, 1));

  // Guard against NaN/Inf from the gradient
  if (!gradient.allFinite())
    gradient.setZero();

  Eigen::VectorXd newAcceleration =
    -units::FORCE_CONVERSION * gradient.array() / m_masses.array();

  if (m_firstStep) {
    m_acceleration = newAcceleration;
    m_firstStep = false;
  }

  // Velocity Verlet Step 3: Update velocities
  // v(t+dt) = v(t) + 0.5*(a(t) + a(t+dt))*dt
  m_velocities += 0.5 * (m_acceleration + newAcceleration) * dt;

  // zero out frozen coords from the mask
  m_velocities = m_velocities.array() * mask.array();
  newAcceleration = newAcceleration.array() * mask.array();

  // Store new acceleration for next step
  m_acceleration = newAcceleration;

  // Guard: if the Verlet kick spiked T (e.g. rough sketch survived the
  // pre-relax cap), hard-rescale to target so we don't wait many tau for
  // CSVR to drag it down. Only fires when T > target + margin, so once the
  // system equilibrates this becomes inactive and CSVR resumes natural
  // sampling.
  double currentT = m_thermostat->compute_temperature(m_velocities, m_masses);
  if (currentT > m_temperature + s_preRelaxTempMargin && currentT > 0.0) {
    double scale = std::sqrt(m_temperature / currentT);
    m_velocities *= scale;
  }

  // Apply thermostat
  m_thermostat->apply(m_velocities, m_masses);

#ifndef NDEBUG
  qDebug() << " temperature "
           << m_thermostat->compute_temperature(m_velocities, m_masses);
#endif
}

void AutoOpt::draw(Rendering::GroupNode& node)
{
  if (!m_running || !m_renderer)
    return; // nothing to draw

  QString overlayText;
  if (m_task == 1 && m_preRelaxing) {
    overlayText = tr("Relaxing… %1 ΔE = %L2", "pre-relax before dynamics")
                    .arg(m_currentMethod.c_str())
                    .arg(m_deltaE, 0, 'f', 2) +
                  " kJ/mol";
  } else if (m_task == 1) {
    // dynamics step
    double temp = m_thermostat->compute_temperature(m_velocities, m_masses);
    overlayText = tr("%1 T = %L2", "temperature in Kelvin")
                    .arg(m_currentMethod.c_str())
                    .arg(temp, 0, 'f', 1) +
                  " K";
  } else {
    overlayText = tr("%1 ΔE = %L2", "change in energy in kJ/mol")
                    .arg(m_currentMethod.c_str())
                    .arg(m_deltaE, 0, 'f', 2) +
                  " kJ/mol";
  }

  auto* geo = new GeometryNode;
  node.addChild(geo);

  TextProperties overlayTProp;
  overlayTProp.setFontFamily(TextProperties::Mono);

  // black text as a default
  Vector3ub color(0, 0, 0);
  if (m_renderer) {
    auto backgroundColor = m_renderer->scene().backgroundColor();
    color = Core::contrastColor(
      Vector3ub(backgroundColor[0], backgroundColor[1], backgroundColor[2]));
  }

  overlayTProp.setColorRgb(color[0], color[1], color[2]);
  overlayTProp.setAlign(TextProperties::HLeft, TextProperties::VTop);

  auto* label = new TextLabel2D;
  label->setText(overlayText.toStdString());
  label->setTextProperties(overlayTProp);
  label->setRenderPass(Rendering::Overlay2DPass);
  // align to the top left so get the viewport height
  int height = m_renderer->camera().height();
  label->setAnchor(Vector2i(10, height - 10));

  geo->addDrawable(label);
}

QUndoCommand* AutoOpt::keyPressEvent(QKeyEvent* e)
{
  if (m_molecule == nullptr)
    return nullptr;

  // Translation step in Angstroms
  double transStep = 0.1;
  if (e->modifiers() & Qt::AltModifier)
    transStep = 0.5;

  const std::vector<bool> locked = Core::lockedAtomMask(m_molecule->molecule());

  bool handled = true;
  bool moved = false;
  switch (e->key()) {
    case Qt::Key_Left:
    case Qt::Key_H:
    case Qt::Key_A:
      moved = translate(Vector3(-transStep, 0.0, 0.0), locked);
      break;
    case Qt::Key_Right:
    case Qt::Key_L:
    case Qt::Key_D:
      moved = translate(Vector3(+transStep, 0.0, 0.0), locked);
      break;
    case Qt::Key_Up:
    case Qt::Key_K:
    case Qt::Key_W:
      moved = translate(Vector3(0.0, +transStep, 0.0), locked);
      break;
    case Qt::Key_Down:
    case Qt::Key_J:
    case Qt::Key_S:
      moved = translate(Vector3(0.0, -transStep, 0.0), locked);
      break;
    default:
      handled = false;
  }

  if (handled) {
    e->accept();
    if (moved)
      commitMove();
  } else {
    e->ignore();
  }
  return nullptr;
}

QUndoCommand* AutoOpt::mousePressEvent(QMouseEvent* e)
{
  if (!m_renderer)
    return nullptr;

  updatePressedButtons(e, false);
  m_lastMousePosition = e->pos();
  Vector2f windowPos(e->localPos().x(), e->localPos().y());
  m_lastMouse3D = m_renderer->camera().unProject(windowPos);

  if (m_molecule) {
    m_molecule->setInteractive(true);
  }

  if (m_pressedButtons & Qt::LeftButton) {
    m_object = m_renderer->hit(e->pos().x(), e->pos().y());

    // A locked atom can't be dragged: treat the click as a miss so the
    // camera navigation still works.
    if (m_object.type == Rendering::AtomType && m_molecule &&
        m_molecule->molecule().isSelectionEmpty() &&
        Core::isAtomLocked(m_molecule->molecule(), m_object.index))
      m_object = Rendering::Identifier();

    switch (m_object.type) {
      case Rendering::AtomType:
        e->accept();
        return nullptr;
      default:
        break;
    }
  }

  return nullptr;
}

QUndoCommand* AutoOpt::mouseReleaseEvent(QMouseEvent* e)
{
  if (!m_renderer)
    return nullptr;

  updatePressedButtons(e, true);
  m_dragging = false;

  // The press always set this, even when it hit nothing movable. A run keeps
  // merging its coordinate updates until it stops.
  if (m_molecule && !m_running)
    m_molecule->setInteractive(false);

  if (m_object.type == Rendering::InvalidType)
    return nullptr;

  switch (e->button()) {
    case Qt::LeftButton:
    case Qt::RightButton:
      resetObject();
      e->accept();
      break;
    default:
      break;
  }

  return nullptr;
}

QUndoCommand* AutoOpt::mouseMoveEvent(QMouseEvent* e)
{
  if (m_molecule == nullptr || m_renderer == nullptr) {
    e->ignore();
    return nullptr;
  }

  // if we're dragging through empty space, just return and ignore
  // (e.g., fall back to the navigate tool)
  const Core::Molecule* mol = &m_molecule->molecule();
  if (mol->isSelectionEmpty() && m_object.type == Rendering::InvalidType) {
    e->ignore();
    return nullptr;
  }

  updatePressedButtons(e, false);
  e->ignore();

  Vector2f windowPos(e->localPos().x(), e->localPos().y());

  if (mol->isSelectionEmpty() && m_object.type == Rendering::AtomType &&
      m_object.molecule == &m_molecule->molecule() &&
      m_object.index < m_molecule->atomCount()) {
    // translate single atom position
    Vector3f oldPos(
      m_molecule->atomPosition3d(m_object.index).cast<float>());
    Vector3f newPos = m_renderer->camera().unProject(windowPos, oldPos);
    writePosition(m_object.index, newPos.cast<double>());
  } else if (!mol->isSelectionEmpty()) {
    // update all selected atoms
    Vector3f newPos = m_renderer->camera().unProject(windowPos);
    Vector3 delta = (newPos - m_lastMouse3D).cast<double>();

    const std::vector<bool> locked =
      Core::lockedAtomMask(m_molecule->molecule());

    if (m_currentAction == Translation) {
      translate(delta, locked);
    } else {
      // get the center of the selected atoms
      Vector3 centroid(0.0, 0.0, 0.0);
      unsigned long selectedAtomCount = 0;
      for (Index i = 0; i < m_molecule->atomCount(); ++i) {
        if (!m_molecule->atomSelected(i) || locked[i])
          continue;

        centroid += m_molecule->atomPosition3d(i);
        selectedAtomCount++;
      }
      if (selectedAtomCount > 0)
        centroid /= selectedAtomCount;

      if (m_currentAction == Rotation) {
        rotate(delta, centroid, locked);
      } else if (m_currentAction == ZoomTilt) {
        tilt(delta, centroid, locked);
      }
    }

    // now that we've moved things, save the position
    m_lastMouse3D = newPos;
  }

  m_dragging = m_running;
  commitMove();
  e->accept();
  return nullptr;
}

void AutoOpt::writePosition(Index i, const Vector3& position)
{
  if (!m_running) {
    m_molecule->setAtomPosition3d(i, position);
    return;
  }
  // During a run, collect the move and write the whole array in commitMove()
  // so it merges with the run's own coordinate updates.
  if (m_movedPositions.size() != m_molecule->atomCount())
    m_movedPositions = m_molecule->atomPositions3d();
  if (i < m_movedPositions.size())
    m_movedPositions[i] = position;
}

void AutoOpt::commitMove()
{
  if (m_running && m_movedPositions.size() == m_molecule->atomCount()) {
    m_molecule->setInteractive(true);
    m_molecule->setAtomPositions3d(m_movedPositions, tr("Optimize Geometry"));
    m_movedPositions.clear();
    // A position-only change must not restart the run (see moleculeChanged).
    m_molecule->emitChanged(Molecule::Atoms | Molecule::Moved);
    return;
  }
  // Nothing was collected while running: there is no change to report, and
  // Atoms|Modified would restart the run.
  m_movedPositions.clear();
  if (!m_running)
    m_molecule->emitChanged(Molecule::Atoms | Molecule::Modified);
}

bool AutoOpt::isDragged(Index i) const
{
  if (!m_molecule->molecule().isSelectionEmpty())
    return m_molecule->atomSelected(i);
  return m_object.type == Rendering::AtomType && m_object.index == i;
}

bool AutoOpt::translate(Vector3 delta, const std::vector<bool>& locked,
                        bool moveSelected)
{
  bool moved = false;
  for (Index i = 0; i < m_molecule->atomCount(); ++i) {
    if (moveSelected && !m_molecule->atomSelected(i))
      continue;
    else if (!moveSelected && m_molecule->atomSelected(i))
      continue;
    if (locked[i])
      continue;

    Vector3 currentPos = m_molecule->atomPosition3d(i);
    writePosition(i, currentPos + delta.cast<double>());
    moved = true;
  }
  return moved;
}

void AutoOpt::rotate(Vector3 delta, Vector3 centroid,
                     const std::vector<bool>& locked, bool moveSelected)
{
  // Rotate the selected atoms about the center
  // rotate only selected primitives
  Rendering::Camera* camera = &m_renderer->camera();
  Eigen::Vector3d backTransformX =
    camera->modelView().cast<double>().linear().row(0).transpose().normalized();
  Eigen::Vector3d backTransformY =
    camera->modelView().cast<double>().linear().row(1).transpose().normalized();

  Eigen::Projective3d fragmentRotation;
  fragmentRotation.matrix().setIdentity();
  fragmentRotation.translation() = centroid;
  fragmentRotation.rotate(
    Eigen::AngleAxisd(delta[1] * ROTATION_SPEED, backTransformX));
  fragmentRotation.rotate(
    Eigen::AngleAxisd(delta[0] * ROTATION_SPEED, backTransformY));
  fragmentRotation.translate(-centroid);

  for (Index i = 0; i < m_molecule->atomCount(); ++i) {
    if (moveSelected && !m_molecule->atomSelected(i))
      continue;
    else if (!moveSelected && m_molecule->atomSelected(i))
      continue;
    if (locked[i])
      continue;

    Vector3 currentPos = m_molecule->atomPosition3d(i);
    writePosition(i, (fragmentRotation * currentPos.homogeneous()).head<3>());
  }
}

void AutoOpt::axisRotate(Vector3 delta, Vector3 centroid,
                         const std::vector<bool>& locked, bool moveSelected)
{
  // rotate by the x, y, z axes by delta[0], delta[1], delta[2]
  // (in radians)
  for (Index i = 0; i < m_molecule->atomCount(); ++i) {
    if (moveSelected && !m_molecule->atomSelected(i))
      continue;
    else if (!moveSelected && m_molecule->atomSelected(i))
      continue;
    if (locked[i])
      continue;

    Vector3 currentPos = m_molecule->atomPosition3d(i);
    Eigen::Projective3d fragmentRotation;
    fragmentRotation.matrix().setIdentity();
    fragmentRotation.translation() = centroid;

    // Rotate around the x-axis
    fragmentRotation.rotate(
      Eigen::AngleAxisd(delta[0], Vector3(1.0, 0.0, 0.0)));
    // Rotate around the y-axis
    fragmentRotation.rotate(
      Eigen::AngleAxisd(delta[1], Vector3(0.0, 1.0, 0.0)));
    // Rotate around the z-axis
    fragmentRotation.rotate(
      Eigen::AngleAxisd(delta[2], Vector3(0.0, 0.0, 1.0)));

    fragmentRotation.translate(-centroid);
    writePosition(i, (fragmentRotation * currentPos.homogeneous()).head<3>());
  }
}

void AutoOpt::tilt(Vector3 delta, Vector3 centroid,
                   const std::vector<bool>& locked)
{
  // Rotate the selected atoms about the center
  // rotate only selected primitives
  Rendering::Camera* camera = &m_renderer->camera();
  Eigen::Vector3d backTransformZ =
    camera->modelView().cast<double>().linear().row(2).transpose().normalized();

  Eigen::Projective3d fragmentRotation;
  fragmentRotation.matrix().setIdentity();
  fragmentRotation.translation() = centroid;
  fragmentRotation.rotate(
    Eigen::AngleAxisd(delta[0] * ROTATION_SPEED, backTransformZ));
  fragmentRotation.translate(-centroid);

  for (Index i = 0; i < m_molecule->atomCount(); ++i) {
    if (!m_molecule->atomSelected(i) || locked[i])
      continue;

    Vector3 currentPos = m_molecule->atomPosition3d(i);
    writePosition(i, (fragmentRotation * currentPos.homogeneous()).head<3>());
  }
}

void AutoOpt::updatePressedButtons(QMouseEvent* e, bool release)
{
  if (release)
    m_pressedButtons &= e->buttons();
  else
    m_pressedButtons |= e->buttons();

  // check for modifier keys (e.g., Mac)
  if (e->buttons() & Qt::LeftButton && e->modifiers() == Qt::NoModifier) {
    m_currentAction = Translation;
  } else if (e->buttons() & Qt::MiddleButton ||
             (e->buttons() & Qt::LeftButton &&
              e->modifiers() == Qt::ShiftModifier)) {
    m_currentAction = ZoomTilt;
  } else if (e->buttons() & Qt::RightButton ||
             (e->buttons() & Qt::LeftButton &&
              (e->modifiers() == Qt::ControlModifier ||
               e->modifiers() == Qt::MetaModifier))) {
    m_currentAction = Rotation;
  }
}

} // namespace Avogadro::QtPlugins
