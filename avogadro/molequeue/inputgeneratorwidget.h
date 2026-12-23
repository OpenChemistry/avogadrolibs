/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_MOLEQUEUE_INPUTGENERATORWIDGET_H
#define AVOGADRO_MOLEQUEUE_INPUTGENERATORWIDGET_H

#include <QtCore/QJsonObject>
#include <QtWidgets/QWidget>

#include "avogadromolequeueexport.h"

#include <avogadro/qtgui/interfacescript.h>
#include <avogadro/qtgui/jsonwidget.h>

class QJsonValue;
class QTextEdit;
class QWidget;
class QFormLayout;

namespace Avogadro {
namespace QtGui {
class Molecule;
}

namespace MoleQueue {
class JobObject;
namespace Ui {
class InputGeneratorWidget;
}
class BatchJob;
/**
 * @class InputGeneratorWidget inputgeneratorwidget.h
 * <avogadro/molequeue/inputgeneratorwidget.h>
 * @brief The InputGeneratorWidget class provides a user interface for
 * configuring, saving, editing, and running input files produced by
 * InterfaceScript input generators.
 * @sa QtGui::InterfaceScript InputGeneratorDialog
 *
 * The InputGeneratorWidget creates a GUI to represent the options given by an
 * input generator script, and has some utilities for job submission through
 * MoleQueue.
 *
 * By default, the widget will configure input files for a single molecule,
 * which can be either written to disk or submitted for processing with
 * MoleQueue.
 *
 * By enabling batch mode (setBatchMode()), the current molecule is used to
 * configure a calculation for submission to MoleQueue, and the parameters are
 * saved. These may be used to configure and submit jobs for other molecules.
 */
class AVOGADROMOLEQUEUE_EXPORT InputGeneratorWidget : public QtGui::JsonWidget
{
  Q_OBJECT

public:
  /**
   * Construct a widget that dynamically generates a GUI to configure the
   * input generator script specified by scriptFilePath.
   */
  explicit InputGeneratorWidget(QWidget* parent_ = nullptr);
  ~InputGeneratorWidget() override;

  /**
   * Use the input generator script pointed to by scriptFilePath.
   * @param scriptFilePath Absolute path to generator script.
   */
  void setInputGeneratorScript(const QString& scriptFilePath);

  /**
   * Re-fetch options from the underlying script and rebuild the GUI.
   * Call this after configuring the interpreter (e.g. for package mode).
   */
  void reloadOptions();

  /**
   * Access to the underlying input generator object. @{
   */
  QtGui::InterfaceScript& inputGenerator() { return m_inputGenerator; }
  const QtGui::InterfaceScript& inputGenerator() const
  {
    return m_inputGenerator;
  }

  /**
   * @return True if the widget is in batch mode. See the class documentation
   * for details. Default is false.
   */
  bool batchMode() const { return m_batchMode; }

  /**
   * Collect the current calculation parameters and prompt for MoleQueue
   * options. Both option sets are stored in @a batch.
   */
  bool configureBatchJob(BatchJob& batch) const;

  void setMolecule(QtGui::Molecule* mol) override;

public slots:
  /**
   * Enable/disable 'template mode'. See the class documentation for details.
   * Default is off.
   */
  void setBatchMode(bool m);

signals:
  /**
   * @brief closeClicked is emitted when the close button is clicked.
   */
  void closeClicked();

  /**
   * Emitted when the user requests that a job's output be loaded in Avogadro.
   */
  void openJobOutput(const JobObject& job);

protected:
  /**
   * Reimplemented to update preview text. Hidden dialogs will wait until they
   * are reshown to update the text to prevent overwriting any modified buffers.
   */
  void showEvent(QShowEvent* e) override;

  void updateOptions() override;

private slots:
  /**
   * Update the input files. This method is throttled, and will only call the
   * generator script once every 250 milliseconds.
   */
  void updatePreviewText() override;

  /**
   * Immediately update the input files, bypassing (and resetting) the throttle
   * mechanism.
   */
  void updatePreviewTextImmediately();

  /**
   * Run the update requested by updatePreviewText(), unless it already ran.
   */
  void updatePreviewTextIfPending();

  /**
   * Triggered when the user resets the default values.
   */
  void defaultsClicked();

  /**
   * Triggered when the user requests that the files are written to disk.
   */
  void generateClicked();

  /**
   * Triggered when the user requests that the simulation is submitted to
   * MoleQueue.
   */
  void computeClicked();

  /**
   * Show the user an warning. These are messages returned by the input
   * generator script.
   */
  void setWarning(const QString& warn);

  /**
   * Toggle the visibility of the warning text.
   */
  void toggleWarningText();

  /**
   * Show the warning text.
   */
  void showWarningText();

  /**
   * Hide the warning text.
   */
  void hideWarningText();

  /**
   * Hide the warning widget.
   */
  void resetWarningDisplay();

  /**
   * Show or hide the input file preview, and remember the choice.
   */
  void setPreviewVisible(bool visible);

  /**
   * Show the user an error message. These are errors that have occurred
   * in this extension, not necessarily in the input generator script.
   */
  void showError(const QString& err);

  /**
   * Triggered when an input file's text edit is modified.
   */
  void textEditModified();

  /**
   * Generate a job title automatically.
   */
  void updateTitlePlaceholder();

private:
  /**
   * Generate a QSettings key with the given identifier that is unique to this
   * input generator's display name.
   * @param identifier Setting key, e.g. "outputPath"
   * @return Script-specific key, e.g. "quantumInput/GAMESS/outputPath"
   * @todo Display names are not necessarily unique, but paths are too long.
   * Maybe add a namespace qualifier to the script display names?
   */
  QString settingsKey(const QString& identifier) const;

  /**
   * Write the input file(s) to disk. Prompts user for target location.
   * @{
   */
  void saveSingleFile(const QString& fileName);
  void saveDirectory();
  /**@}*/

  /**
   * Run any pending update, and check that the previewed files can be saved or
   * submitted. Tells the user if they cannot.
   * @return True if the files match the current molecule and options, or the
   * user chose to keep their own edits.
   */
  bool ensurePreviewCurrent();

  /** Get batch job options from MoleQueueDialog. */
  QJsonObject promptForBatchJobOptions() const;

  /**
   * Make signal/slot connections.
   */
  void connectButtons();

  Ui::InputGeneratorWidget* m_ui;
  bool m_updatePending;
  bool m_resizeOnShow;
  /** Window widths with the preview shown or hidden (0 = not yet known). */
  int m_shownWidth;
  int m_hiddenWidth;
  /** Splitter sizes when the preview was last hidden. */
  QList<int> m_splitterSizes;
  /** True while the overwrite prompt is open (blocks nested prompts). */
  bool m_promptingOverwrite = false;
  /** False if the last update failed, so the text edits are out of date. */
  bool m_previewCurrent = false;
  /** The main file among m_textEdits. The generator forgets it on failure. */
  QString m_mainFileName;
  QList<QTextEdit*> m_dirtyTextEdits;
  QtGui::InterfaceScript m_inputGenerator;
};

} // namespace MoleQueue
} // namespace Avogadro

#endif // AVOGADRO_MOLEQUEUE_INPUTGENERATORWIDGET_H
