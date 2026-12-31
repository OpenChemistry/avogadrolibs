/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTPLUGINS_SURFACEDIALOG_H
#define AVOGADRO_QTPLUGINS_SURFACEDIALOG_H

#include <QtCore/QStringList>
#include <QtWidgets/QDialog>

#include <set>

#include "surfaces.h"
// for the enum

namespace Ui {
class SurfaceDialog;
}

namespace Avogadro::QtPlugins {

/**
 * @brief The SurfaceDialog presents various properties that have been read in
 * from a quantum output file and provides interface to initiate calculations.
 */

class SurfaceDialog : public QDialog
{
  Q_OBJECT

public:
  explicit SurfaceDialog(QWidget* parent = nullptr,
                         Qt::WindowFlags f = Qt::WindowFlags());
  ~SurfaceDialog() override;

  /**
   * Fill in the orbital list.
   * @param homo The number of the HOMO, counting from one (BasisSet::homo()),
   * which is the alpha HOMO if there are separate beta orbitals.
   * @param betaHomo The number of the beta HOMO, if there is one.
   * @param numMOs The number of molecular orbitals.
   * @param beta True if there are separate beta orbitals.
   */
  void setupBasis(int homo, int betaHomo, int numMOs, bool beta);
  void setupCubes(QStringList cubeNames);
  void setupSteps(int stepCount);
  void setupModels(
    const std::set<std::pair<std::string, std::string>>& chargeModels);
  void reenableCalculateButton();
  void enableRecord();

  Surfaces::Type surfaceType();

  Surfaces::ColorProperty colorProperty();
  QString colorModel();
  QString colormapName();

  /**
   * This holds the value of the molecular orbital at present.
   */
  int surfaceIndex();

  /**
   * Only relevant for electronic structure, was the beta orbital selected?
   */
  bool beta();

  float isosurfaceValue();

  int smoothingPassesValue();

  float resolution();

  bool automaticResolution();

  int step();
  void setStep(int step);

public slots:

protected slots:
  void surfaceComboChanged(int n);
  void propertyComboChanged(int n);
  void resolutionComboChanged(int n);
  void smoothingComboChanged(int n);
  void labelOrbitals();
  void calculateClicked();
  void record();

signals:
  void stepChanged(int n);
  void calculateClickedSignal();
  void recordClicked();

private:
  Ui::SurfaceDialog* m_ui;
  bool m_automaticResolution;
  int m_homo = 0;     // counting from one
  int m_betaHomo = 0; // the same as m_homo without separate beta orbitals
  int m_numMOs = 0;
  std::set<std::pair<std::string, std::string>> m_chargeModels;
};

} // namespace Avogadro::QtPlugins
// End namespace Avogadro

#endif // AVOGADRO_QTPLUGINS_SURFACEDIALOG_H
