/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef PROPMODEL_H
#define PROPMODEL_H

#include <QtCore/QAbstractTableModel>
#include <QtCore/QList>
#include <QtCore/QObject>
#include <QtCore/QString>

#include <avogadro/core/angleiterator.h>
#include <avogadro/core/conformerquantity.h>
#include <avogadro/core/dihedraliterator.h>
#include <avogadro/core/matrix.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <optional>

namespace Avogadro {

namespace Core {
class PropertyMap;
}

namespace QtGui {
class Molecule;
}

enum PropertyType
{
  Other = 0,
  AtomType,
  BondType,
  AngleType,
  TorsionType,
  ConformerType,
  ResidueType,
  MoleculeType,
};

class PropertyModel : public QAbstractTableModel
{
  Q_OBJECT

public slots:
  void updateTable(unsigned int flags);

private slots:
  // Redraw when the application-wide energy unit changes under an open table.
  void energyUnitsChanged();

  // Let go of a molecule that has been destroyed. The table can outlive it,
  // and is woken by things the molecule knows nothing about.
  void moleculeDestroyed();

public:
public:
  explicit PropertyModel(PropertyType type, QObject* parent = nullptr);

  int rowCount(const QModelIndex& parent = QModelIndex()) const override;
  int columnCount(const QModelIndex& parent = QModelIndex()) const override;
  QVariant data(const QModelIndex& index, int role) const override;
  Qt::ItemFlags flags(const QModelIndex& index) const override;
  bool setData(const QModelIndex& index, const QVariant& value,
               int role = Qt::EditRole) override;
  QVariant headerData(int section, Qt::Orientation orientation,
                      int role = Qt::DisplayRole) const override;
  Qt::DropActions supportedDropActions() const override;

  void setMolecule(QtGui::Molecule* molecule);

  // Return what type of model this is
  PropertyType type() const { return m_type; };
  bool isColorIndex(const QModelIndex& index) const;

  // Value type for a new user-created custom property column.
  enum class CustomPropertyType
  {
    Double,
    Int,
    String
  };

  // Returns true if this model holds per-entity properties that the user can
  // extend with custom columns (atom, bond, residue, conformer tables).
  bool supportsCustomProperties() const;

  // Create a new (empty) custom property column with the given @p name and
  // value @p type, then refresh the table. Returns false if the name is empty,
  // already in use, or the model does not support custom properties.
  bool addCustomProperty(const QString& name, CustomPropertyType type);

  // Partial charge type selection
  QStringList availableChargeTypes() const;
  void setChargeType(const QString& type);
  QString chargeType() const { return m_chargeType; }

  // Bracket a selection change made by this table's own view. Clicking a row
  // selects that atom, which must not change what the RMSF was measured over.
  void setOwnSelectionChange(bool own) { m_ownSelectionChange = own; }

  // Generate all data pertaining to angles and torsions
  void updateCache() const;

  // Get the angle for a given index
  Core::Angle getAngle(unsigned int angle) const;
  Real getAngleValue(unsigned int angle) const;

  // Get the torson for a given index
  Core::Dihedral getTorsion(unsigned int torsion) const;
  Real getTorsionValue(unsigned int torsion) const;

private:
  PropertyType m_type;
  QtGui::Molecule* m_molecule;
  QString m_chargeType; // user-selected charge type override (empty = auto)

  // Custom (per-entity) property columns from Molecule::*Properties()
  struct CustomColumn
  {
    enum Type
    {
      Double,
      Int,
      String,
      Matrix
    };
    std::string name;
    Type type;
  };

  // Rebuild the cache after a change that may add or remove columns, and tell
  // the views.
  void refreshCache();

  // The RMSF column is there for an atom table with several coordinate sets.
  // Only changed inside a model reset, so the column count is stable.
  bool m_hasFluctuations = false;
  // The RMSF of each atom, computed on first use since it walks the whole
  // trajectory, and kept while only the displayed set changes.
  mutable std::optional<std::vector<double>> m_fluctuations;
  // The selection as it was when last made somewhere else, and the atoms the
  // RMSF counts as a result.
  std::vector<Index> m_selectedAtoms;
  // Unique ids, which survive renumbering, of those atoms and of the ones that
  // were selected last, which differ once the table makes a selection.
  std::vector<Index> m_selectedIds;
  std::vector<Index> m_lastSelectedIds;
  Core::ConformerAtoms m_countedAtoms;
  bool m_selectionOnly = false;
  bool m_ownSelectionChange = false;

  // The unique ids of the selected atoms, and the atoms that still have one of
  // the given ids, in ascending order.
  std::vector<Index> selectedUniqueIds() const;
  std::vector<Index> atomsWithUniqueIds(const std::vector<Index>& ids) const;
  // Take the current selection as the one made somewhere else.
  void rememberSelection();
  // Start over from the molecule's current selection and coordinate sets.
  void resetFluctuations();
  // Returns true if the RMSF column needs repainting after this change.
  bool updateFluctuations(unsigned int flags, bool renumbered,
                          bool countsChanged);
  // NaN for an atom that was not measured.
  double fluctuation(Index atom) const;

  mutable bool m_validCache;
  // The partial charge column, computed once for the whole molecule rather
  // than once per cell. Reset whenever the molecule or charge type changes;
  // a failed calculation is cached too (as fewer rows than atoms).
  mutable std::optional<MatrixX> m_chargeCache;
  // The conformer table's columns are not fixed: they are whatever Core says
  // this molecule can be measured for, so the table and the conformer plot
  // offer the same list. Frame is left out -- the row headers already number
  // the conformers.
  mutable std::vector<Core::ConformerQuantity> m_conformerQuantities;
  // One value per coordinate set for each of those columns, evaluated when the
  // cache is rebuilt: data() is called once per cell, and re-walking the whole
  // trajectory for each of them would be quadratic.
  mutable std::vector<std::vector<double>> m_conformerValues;
  mutable std::vector<Core::Angle> m_angles;
  mutable std::vector<Core::Dihedral> m_torsions;
  mutable std::vector<CustomColumn> m_customColumns;

  // The per-entity property map backing this table (atom, bond, residue, or
  // conformer), or nullptr for computed tables (angle, torsion).
  Core::PropertyMap* propertyMap();
  const Core::PropertyMap* propertyMap() const;
  // Number of rows (entities) in this table for the current molecule.
  Index entityCount() const;
  int baseColumnCount() const;

  // Track structure counts to detect actual structural changes vs
  // coordinate-only
  mutable Index m_lastAtomCount = 0;
  mutable Index m_lastBondCount = 0;
  mutable size_t m_lastConformerCount = 0;

  QString secStructure(unsigned int type) const;

  // Formatted partial charge for one atom, from the cached charge column.
  QString partialCharge(int atom) const;

  // Each returns false when the edit could not be carried out -- a value
  // that is not a number, or a geometry that cannot reach it, such as an
  // atom held in place by a ring.
  bool setBondLength(unsigned int index, double value);
  bool setAngle(unsigned int index, double newValue);
  bool setTorsion(unsigned int index, double newValue);

  /*
   * For each category (atom, bond etc), an enum specifies which columns hold
   * which data.
   */

  // Atom Data
  enum AtomColumn
  {
    AtomDataElement = 0,
    AtomDataValence,
    AtomDataFormalCharge,
    AtomDataPartialCharge,
    AtomDataX,
    AtomDataY,
    AtomDataZ,
    AtomDataLabel,
    AtomDataIsotope,
    AtomDataColor,
    // Only present with several coordinate sets; see m_hasFluctuations.
    AtomDataRmsf,
  };

  // Bond Data
  enum BondColumn
  {
    BondDataType = 0,
    BondDataAtom1,
    BondDataAtom2,
    BondDataOrder,
    BondDataLength,
    BondDataLabel
  };

  // Angle Data
  enum AngleColumn
  {
    AngleDataType = 0,
    AngleDataAtom1,
    AngleDataAtom2,
    AngleDataAtom3,
    AngleDataValue
  };

  // Torsion Data
  enum TorsionColumn
  {
    TorsionDataType = 0,
    TorsionDataAtom1,
    TorsionDataAtom2,
    TorsionDataAtom3,
    TorsionDataAtom4,
    TorsionDataValue
  };

  // Residue Data
  enum ResidueColumn
  {
    ResidueDataName = 0,
    ResidueDataID,
    ResidueDataChain,
    ResidueDataSecStructure,
    ResidueDataLabel,
    ResidueDataColor,
    ResidueDataHeterogen
  };
};

} // end namespace Avogadro

#endif
