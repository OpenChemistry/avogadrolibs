/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTPLUGINS_SUPERCELLDIALOG_H
#define AVOGADRO_QTPLUGINS_SUPERCELLDIALOG_H

#include <avogadro/core/avogadrocore.h>
#include <avogadro/core/crystaltools.h>
#include <avogadro/core/vector.h>

#include <avogadro/qtgui/molecule.h>

#include <QtCore/QPointer>
#include <QtWidgets/QDialog>

namespace Avogadro {

namespace QtPlugins {

namespace Ui {
class SupercellDialog;
}

/**
 * @brief The SupercellDialog class provides a dialog for
 * building a supercell or a packing view of a crystal.
 */

class SupercellDialog : public QDialog
{
  Q_OBJECT
public:
  SupercellDialog(QWidget* p = nullptr);
  ~SupercellDialog() override;

  SupercellDialog(const SupercellDialog&) = delete;
  SupercellDialog& operator=(const SupercellDialog&) = delete;

  /** Show the dialog for @a mol. @return True if it was packed. */
  bool buildSupercell(Avogadro::QtGui::Molecule& mol);

  /** Set up the controls and their defaults for @a mol. */
  void setMolecule(Avogadro::QtGui::Molecule& mol);

  /** @return Why only the atoms present will be packed, or an empty string. */
  static QString fillNote(Core::CrystalTools::FillStatus status);

protected:
  void showEvent(QShowEvent* event) override;

public slots:
  /** Pack the molecule. The dialog stays open if that is not possible. */
  void accept() override;

private slots:
  /**
   * Disable the OK button while any axis has an empty range, or while the
   * requested range is certain to generate too many atoms.
   */
  void rangeChanged();

  /** Update the controls that depend on the kind of packing. */
  void packingChanged();

private:
  Core::CrystalTools::PackingMode packingMode() const;
  /** The lower fractional limits in the spin boxes. */
  Vector3 rangeMin() const;
  /** The upper fractional limits in the spin boxes. */
  Vector3 rangeMax() const;

  /** Make room for the wrapped text, which a layout does not do by itself. */
  void fitHeight();

  Ui::SupercellDialog* m_ui;

  QPointer<QtGui::Molecule> m_molecule;
  /** Atoms per cell before any filling, used to size the request. */
  Index m_siteCount = 0;
};

} // namespace QtPlugins
} // namespace Avogadro
#endif // AVOGADRO_QTPLUGINS_SUPERCELLDIALOG_H
