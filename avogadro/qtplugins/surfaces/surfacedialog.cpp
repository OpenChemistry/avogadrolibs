/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "surfacedialog.h"

#include "ui_surfacedialog.h"

#include <algorithm>

namespace Avogadro::QtPlugins {

namespace {

// Item order of smoothingCombo in surfacedialog.ui.
constexpr int SmoothingNone = 0;
constexpr int SmoothingLight = 1;
constexpr int SmoothingMedium = 2;
constexpr int SmoothingStrong = 3;
constexpr int SmoothingCustom = 4;

} // namespace

SurfaceDialog::SurfaceDialog(QWidget* parent_, Qt::WindowFlags f)
  : QDialog(parent_, f), m_ui(new Ui::SurfaceDialog),
    m_automaticResolution(true)
{
  m_ui->setupUi(this);

  setupSteps(1);

  m_ui->orbitalCombo->setVisible(false);
  m_ui->spinCombo->setVisible(false);
  m_ui->recordButton->setVisible(false);

  // set the data for the default items
  m_ui->surfaceCombo->addItem(tr("Van der Waals"), Surfaces::Type::VanDerWaals);
  m_ui->surfaceCombo->addItem(tr("Solvent Accessible"),
                              Surfaces::Type::SolventAccessible);
  m_ui->surfaceCombo->addItem(tr("Solvent Excluded"),
                              Surfaces::Type::SolventExcluded);

  connect(m_ui->surfaceCombo, &QComboBox::currentIndexChanged, this,
          &SurfaceDialog::surfaceComboChanged);
  connect(m_ui->propertyCombo, &QComboBox::currentIndexChanged, this,
          &SurfaceDialog::propertyComboChanged);
  connect(m_ui->resolutionCombo, &QComboBox::currentIndexChanged, this,
          &SurfaceDialog::resolutionComboChanged);
  connect(m_ui->smoothingCombo, &QComboBox::currentIndexChanged, this,
          &SurfaceDialog::smoothingComboChanged);
  connect(m_ui->spinCombo, &QComboBox::currentIndexChanged, this,
          &SurfaceDialog::labelOrbitals);
  connect(m_ui->stepValue, &QSpinBox::valueChanged, this,
          &SurfaceDialog::stepChanged);
  connect(m_ui->calculateButton, &QPushButton::clicked, this,
          &SurfaceDialog::calculateClicked);
  connect(m_ui->recordButton, &QPushButton::clicked, this,
          &SurfaceDialog::record);

  // currentIndexChanged() did not fire for the first item, so apply the
  // per-type defaults (including smoothing) to the initial surface type.
  surfaceComboChanged(m_ui->surfaceCombo->currentIndex());
}

SurfaceDialog::~SurfaceDialog()
{
  delete m_ui;
}

void SurfaceDialog::surfaceComboChanged(int n)
{
  int type = m_ui->surfaceCombo->itemData(n).toInt();
  if (type == Surfaces::Type::MolecularOrbital ||
      type == Surfaces::Type::FromFile) {
    m_ui->orbitalCombo->setEnabled(true);
    m_ui->propertyCombo->setEnabled(false);
    m_ui->propertyCombo->setCurrentIndex(0); // None
    m_ui->colormapCombo->setEnabled(false);
  } else {
    m_ui->orbitalCombo->setEnabled(false);
    m_ui->propertyCombo->setEnabled(true);
  }

  // The van der Waals and solvent-accessible surfaces come from a signed
  // distance field that is already smooth; the other types use binary or
  // noisy grids and look better with light smoothing. Never override a
  // user's custom choice.
  if (m_ui->smoothingCombo->currentIndex() != SmoothingCustom) {
    m_ui->smoothingCombo->setCurrentIndex(
      (type == Surfaces::Type::VanDerWaals ||
       type == Surfaces::Type::SolventAccessible)
        ? SmoothingNone
        : SmoothingLight);
  }
}

void SurfaceDialog::propertyComboChanged(int n)
{
  switch (n) {
    case SmoothingNone: // None
      m_ui->colormapCombo->setEnabled(false);
      m_ui->modelCombo->setEnabled(false);
      m_ui->modelCombo->clear();
      break;
    case 1: // Electrostatic Potential
      m_ui->colormapCombo->setEnabled(true);
      m_ui->modelCombo->setEnabled(true);
      for (const auto& model : m_chargeModels)
        m_ui->modelCombo->addItem(model.first.c_str(), model.second.c_str());
  }
}

void SurfaceDialog::resolutionComboChanged(int n)
{
  m_automaticResolution = false;
  // resolutions are in Angstrom
  switch (n) {
    case 0: // Very low resolution
      m_ui->resolutionDoubleSpinBox->setValue(0.5);
      m_ui->resolutionDoubleSpinBox->setEnabled(false);
      break;
    case 1: // Low resolution
      m_ui->resolutionDoubleSpinBox->setValue(0.35);
      m_ui->resolutionDoubleSpinBox->setEnabled(false);
      break;
    case SmoothingMedium: // Medium resolution
      m_ui->resolutionDoubleSpinBox->setValue(0.18);
      m_ui->resolutionDoubleSpinBox->setEnabled(false);
      break;
    case 3: // High resolution
      m_ui->resolutionDoubleSpinBox->setValue(0.1);
      m_ui->resolutionDoubleSpinBox->setEnabled(false);
      break;
    case 4: // Very high resolution
      m_ui->resolutionDoubleSpinBox->setValue(0.05);
      m_ui->resolutionDoubleSpinBox->setEnabled(false);
      break;
    case 5: // Automatic resolution
      m_automaticResolution = true;
      m_ui->resolutionDoubleSpinBox->setEnabled(false);
      break;
    case 6: // Custom resolution
      m_ui->resolutionDoubleSpinBox->setValue(0.18);
      m_ui->resolutionDoubleSpinBox->setEnabled(true);
      break;
    default:
      m_ui->resolutionDoubleSpinBox->setValue(0.18);
      m_ui->resolutionDoubleSpinBox->setEnabled(false);
      break;
  }
}

void SurfaceDialog::smoothingComboChanged(int n)
{
  switch (n) {
    case 0: // No smoothing
      m_ui->smoothingPassesSpinBox->setValue(0);
      m_ui->smoothingPassesSpinBox->setEnabled(false);
      break;
    case 2: // Medium smoothing
      m_ui->smoothingPassesSpinBox->setValue(5);
      m_ui->smoothingPassesSpinBox->setEnabled(false);
      break;
    case SmoothingStrong: // Strong smoothing
      m_ui->smoothingPassesSpinBox->setValue(9);
      m_ui->smoothingPassesSpinBox->setEnabled(false);
      break;
    case SmoothingCustom: // Custom smoothing
      m_ui->smoothingPassesSpinBox->setValue(5);
      m_ui->smoothingPassesSpinBox->setEnabled(true);
      break;
    case SmoothingLight: // Light smoothing
    default:
      m_ui->smoothingPassesSpinBox->setValue(1);
      m_ui->smoothingPassesSpinBox->setEnabled(false);
      break;
  }
}

void SurfaceDialog::setupBasis(int homo, int betaHomo, int numMOs, bool beta)
{
  // only if we have electrons
  if (numMOs < 1)
    return;

  m_ui->orbitalCombo->setVisible(true);
  auto n = m_ui->surfaceCombo->currentIndex();
  int type = m_ui->surfaceCombo->itemData(n).toInt();
  if (type == Surfaces::Type::MolecularOrbital ||
      type == Surfaces::Type::FromFile)
    m_ui->orbitalCombo->setEnabled(true);
  else
    m_ui->orbitalCombo->setEnabled(false);

  if (m_ui->surfaceCombo->findData(Surfaces::Type::MolecularOrbital) == -1)
    m_ui->surfaceCombo->addItem(tr("Molecular Orbital"),
                                Surfaces::Type::MolecularOrbital);
  if (m_ui->surfaceCombo->findData(Surfaces::Type::ElectronDensity) == -1)
    m_ui->surfaceCombo->addItem(tr("Electron Density"),
                                Surfaces::Type::ElectronDensity);

  if (beta) {
    m_ui->spinCombo->setVisible(true);
    m_ui->spinCombo->setEnabled(true);
    if (m_ui->surfaceCombo->findData(Surfaces::Type::SpinDensity) == -1)
      m_ui->surfaceCombo->addItem(tr("Spin Density"),
                                  Surfaces::Type::SpinDensity);
  } else {
    auto pos = m_ui->surfaceCombo->findData(Surfaces::Type::SpinDensity);
    if (pos != -1)
      m_ui->surfaceCombo->removeItem(pos);
    // a previous molecule may have left the beta orbitals selected
    m_ui->spinCombo->setCurrentIndex(0);
    m_ui->spinCombo->setEnabled(false);
    m_ui->spinCombo->setVisible(false);
  }

  m_homo = homo;
  m_betaHomo = beta ? betaHomo : homo;
  m_numMOs = numMOs;
  m_ui->orbitalCombo->clear();
  for (int i = 0; i < numMOs; ++i)
    m_ui->orbitalCombo->addItem(QString());
  labelOrbitals();

  // the list counts from zero, so this selects the LUMO, if there is one
  m_ui->orbitalCombo->setCurrentIndex(
    std::min(this->beta() ? m_betaHomo : m_homo, numMOs - 1));
}

void SurfaceDialog::labelOrbitals()
{
  const int homo = beta() ? m_betaHomo : m_homo;
  // any cubes from the file are listed after the orbitals
  const int count = std::min(m_numMOs, m_ui->orbitalCombo->count());
  for (int i = 1; i <= count; ++i) {
    QString text = tr("MO %L1", "Molecular orbital").arg(i);
    if (i == homo)
      text += ' ' + tr("(HOMO)", "Highest occupied molecular orbital");
    if (i == homo + 1)
      text += ' ' + tr("(LUMO)", "Lowest unoccupied molecular orbital");
    m_ui->orbitalCombo->setItemText(i - 1, text);
  }
}

void SurfaceDialog::setupCubes(QStringList cubeNames)
{
  if (cubeNames.size() < 1)
    return;

  m_ui->orbitalCombo->setVisible(true);
  m_ui->orbitalCombo->setEnabled(true);

  m_ui->surfaceCombo->addItem(tr("From File"), Surfaces::Type::FromFile);

  for (int i = 0; i < cubeNames.size(); ++i) {
    m_ui->orbitalCombo->addItem(cubeNames[i]);
  }
  m_ui->orbitalCombo->setCurrentIndex(0);
}

void SurfaceDialog::setupSteps(int stepCount)
{
  if (stepCount < 2) {
    m_ui->frameLabel->hide();
    m_ui->stepValue->setEnabled(false);
    m_ui->stepValue->hide();
    m_ui->recordButton->setEnabled(false);
    m_ui->recordButton->hide();
    m_ui->vcrBack->setEnabled(false);
    m_ui->vcrBack->hide();
    m_ui->vcrPlay->setEnabled(false);
    m_ui->vcrPlay->hide();
    m_ui->vcrForward->setEnabled(false);
    m_ui->vcrForward->hide();
  } else {
    m_ui->frameLabel->show();
    m_ui->stepValue->setEnabled(true);
    m_ui->stepValue->setRange(1, stepCount);
    m_ui->stepValue->setSuffix(tr(" of %0").arg(stepCount));
    m_ui->stepValue->show();
    m_ui->recordButton->setEnabled(true);
    m_ui->recordButton->show();
    /* Disable for now, this would be nice in future.
    m_ui->vcrBack->setEnabled(true);
    m_ui->vcrBack->setVisible(true);
    m_ui->vcrPlay->setEnabled(true);
    m_ui->vcrPlay->setVisible(true);
    m_ui->vcrForward->setEnabled(true);
    m_ui->vcrForward->setVisible(true);
    */
  }
}

void SurfaceDialog::setupModels(
  const std::set<std::pair<std::string, std::string>>& chargeModels)
{
  m_chargeModels = chargeModels;
}

Surfaces::Type SurfaceDialog::surfaceType()
{
  return static_cast<Surfaces::Type>(m_ui->surfaceCombo->currentData().toInt());
}

Surfaces::ColorProperty SurfaceDialog::colorProperty()
{
  return static_cast<Surfaces::ColorProperty>(
    m_ui->propertyCombo->currentIndex());
}

QString SurfaceDialog::colorModel()
{
  return m_ui->modelCombo->currentData().toString();
}

QString SurfaceDialog::colormapName()
{
  return m_ui->colormapCombo->currentText();
}

int SurfaceDialog::surfaceIndex()
{
  return m_ui->orbitalCombo->currentIndex();
}

bool SurfaceDialog::beta()
{
  return m_ui->spinCombo->currentIndex() == 1;
}

float SurfaceDialog::isosurfaceValue()
{
  return static_cast<float>(m_ui->isosurfaceDoubleSpinBox->value());
}

int SurfaceDialog::smoothingPassesValue()
{
  return static_cast<int>(m_ui->smoothingPassesSpinBox->value());
}

float SurfaceDialog::resolution()
{
  return static_cast<float>(m_ui->resolutionDoubleSpinBox->value());
}

bool SurfaceDialog::automaticResolution()
{
  return m_automaticResolution;
}

int SurfaceDialog::step()
{
  return m_ui->stepValue->value();
}

void SurfaceDialog::setStep(int step)
{
  m_ui->stepValue->setValue(step);
}

void SurfaceDialog::calculateClicked()
{
  m_ui->calculateButton->setEnabled(false);
  emit calculateClickedSignal();
}

void SurfaceDialog::reenableCalculateButton()
{
  m_ui->calculateButton->setEnabled(true);
}

void SurfaceDialog::record()
{
  m_ui->calculateButton->setEnabled(false);
  m_ui->recordButton->setEnabled(false);
  emit recordClicked();
}

void SurfaceDialog::enableRecord()
{
  m_ui->calculateButton->setEnabled(true);
  m_ui->recordButton->setEnabled(true);
}

} // namespace Avogadro::QtPlugins
