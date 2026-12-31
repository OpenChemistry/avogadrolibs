/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTPLUGINS_FLUCTUATIONDIALOG_H
#define AVOGADRO_QTPLUGINS_FLUCTUATIONDIALOG_H

#include "fluctuationseries.h"

#include <avogadro/core/conformerquantity.h>
#include <avogadro/qtgui/pluginlayermanager.h>

#include <QtCore/QPointer>
#include <QtWidgets/QDialog>

class QCheckBox;
class QComboBox;
class QLabel;

namespace Avogadro {

namespace QtGui {
class ChartWidget;
class Molecule;
} // namespace QtGui

namespace QtPlugins {

/**
 * @brief A plot of how far each residue or atom fluctuates over the
 * coordinate sets. Clicking a point names it and selects it.
 */
class FluctuationDialog : public QDialog
{
  Q_OBJECT

public:
  explicit FluctuationDialog(QWidget* parent_ = nullptr);
  ~FluctuationDialog() override;

  void setMolecule(QtGui::Molecule* molecule);

  /** The lines currently plotted. */
  const std::vector<FluctuationSeries>& series() const { return m_series; }

protected:
  void showEvent(QShowEvent* event) override;

private slots:
  void moleculeChanged(unsigned int changes);
  void clicked(float x, float y);

private:
  // Measure the molecule again and replot.
  void refresh();
  // Offer the modes the values allow, and plot them.
  void showFluctuations();
  // Replot the values already measured.
  void plot();
  void updateControls();
  // Forget everything measured, and hide.
  void dismiss();
  FluctuationMode mode() const;
  QString pointName(Index item) const;
  void select(const std::vector<Index>& atoms);

  QPointer<QtGui::Molecule> m_molecule;
  QtGui::PluginLayerManager m_layerManager;

  QtGui::ChartWidget* m_chartWidget;
  QComboBox* m_modeCombo;
  QCheckBox* m_selectedOnlyCheck;
  QLabel* m_countedAtomsLabel;
  QLabel* m_pointLabel;

  // What the user asked for, which the molecule may not be able to offer.
  FluctuationMode m_preferredMode = FluctuationMode::Residue;
  std::vector<double> m_fluctuations;
  std::vector<FluctuationSeries> m_series;
  FluctuationRanges m_ranges;
  // As last measured, to tell whether a change alters the values.
  Core::ConformerAtoms m_countedAtoms;
  Index m_atomCount = 0;
  size_t m_frameCount = 0;
};

} // namespace QtPlugins
} // namespace Avogadro

#endif // AVOGADRO_QTPLUGINS_FLUCTUATIONDIALOG_H
