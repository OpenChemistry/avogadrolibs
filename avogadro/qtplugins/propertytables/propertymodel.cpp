/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "propertymodel.h"

#include <avogadro/qtgui/fragmenttools.h>

#include <avogadro/calc/chargemanager.h>
#include <avogadro/core/array.h>
#include <avogadro/core/atom.h>
#include <avogadro/core/conformerquantity.h>
#include <avogadro/core/bond.h>
#include <avogadro/core/elements.h>
#include <avogadro/core/propertymap.h>
#include <avogadro/core/residue.h>
#include <avogadro/qtgui/conformerquantitytranslator.h>
#include <avogadro/qtgui/energyunits.h>
#include <avogadro/qtgui/molecule.h>

#include <avogadro/core/angleiterator.h>
#include <avogadro/core/angletools.h>
#include <avogadro/core/dihedraliterator.h>

#include <QtCore/QDebug>
#include <QtCore/QLocale>
#include <QtCore/QRegularExpression>
#include <QtGui/QColor>
#include <QtWidgets/QColorDialog>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <optional>

namespace Avogadro {

using Avogadro::Core::Array;
using Avogadro::QtGui::Molecule;
using QtGui::Molecule;
using QtGui::RWAtom;
using QtGui::RWBond;
using std::numeric_limits;
using std::pair;
using std::vector;

using SecondaryStructure = Avogadro::Core::Residue::SecondaryStructure;

// element, valence, formal charge, partial charge, x, y, z, label, isotope,
// color. An RMSF column follows when there are several coordinate sets.
const int AtomColumns = 10;
// type, atom 1, atom 2, bond order, length, label
const int BondColumns = 6;
// type, atom 1, atom 2, atom 3, angle
const int AngleColumns = 5;
// type, atom 1, atom 2, atom 3, atom 4, dihedral
const int TorsionColumns = 6;
// name, number, chain, secondary structure, label, heterogen, color
const int ResidueColumns = 7;
// The conformer table has no fixed columns: Core decides what this molecule
// can be measured for, and the conformer plot offers the same list.

inline double distance(Vector3 v1, Vector3 v2)
{
  Vector3 v3 = v1 - v2;
  return v3.norm();
}

// Decimals the numeric columns show, and the editor keeps.
const int CoordinateDecimals = 4;
const int LengthDecimals = 3;
const int AngleDecimals = 3;

// The text an editor opens with: the displayed value in the user's locale,
// but without group separators or the lock, which would not parse back.
inline QString editText(double value, int decimals)
{
  QLocale locale;
  locale.setNumberOptions(QLocale::OmitGroupSeparator);
  return locale.toString(value, 'f', decimals);
}

// A number as the C locale spells it at the given decimals, for comparing
// what the table shows. Negative zero and a tiny negative both read "-0.000"
// otherwise, which would turn an unchanged cell into an edit.
inline QString comparableText(double value, int decimals)
{
  QString text = QString::number(value, 'f', decimals);
  const bool allZero = std::none_of(text.cbegin(), text.cend(), [](QChar c) {
    return c >= QLatin1Char('1') && c <= QLatin1Char('9');
  });
  if (text.startsWith('-') && allZero)
    text.remove(0, 1);
  return text;
}

// A whole number in [low, high], from a number or from text read in the user's
// locale and then with the C locale. A fraction is refused rather than rounded.
std::optional<long long> parseInteger(const QVariant& value, long long low,
                                      long long high)
{
  auto inRange = [&](long long number) -> std::optional<long long> {
    if (number < low || number > high)
      return std::nullopt;
    return number;
  };

  switch (value.typeId()) {
    case QMetaType::Int:
    case QMetaType::Long:
    case QMetaType::LongLong:
    case QMetaType::Short:
    case QMetaType::SChar:
      return inRange(value.toLongLong());
    case QMetaType::UInt:
    case QMetaType::ULong:
    case QMetaType::ULongLong:
    case QMetaType::UShort:
    case QMetaType::UChar: {
      const qulonglong number = value.toULongLong();
      if (number > static_cast<qulonglong>(high))
        return std::nullopt;
      return inRange(static_cast<long long>(number));
    }
    case QMetaType::Double:
    case QMetaType::Float: {
      const double number = value.toDouble();
      if (!std::isfinite(number) || number != std::floor(number) ||
          number < static_cast<double>(low) ||
          number > static_cast<double>(high))
        return std::nullopt;
      return static_cast<long long>(number);
    }
    case QMetaType::QString:
      break;
    default:
      return std::nullopt;
  }

  const QString text = value.toString().trimmed();
  if (text.isEmpty())
    return std::nullopt;
  for (QLocale locale : { QLocale(), QLocale::c() }) {
    locale.setNumberOptions(QLocale::RejectGroupSeparator);
    bool ok = false;
    const long long number = locale.toLongLong(text, &ok);
    if (ok)
      return inRange(number);
  }
  return std::nullopt;
}

// A number typed into a cell, or handed over directly. Text is read in the
// user's locale first and then with a period, so either spelling works; group
// separators are refused, since "1,5" would otherwise be 15 in en_US.
std::optional<double> parseNumber(const QVariant& value)
{
  switch (value.typeId()) {
    case QMetaType::Double:
    case QMetaType::Float:
    case QMetaType::Int:
    case QMetaType::UInt:
    case QMetaType::Long:
    case QMetaType::ULong:
    case QMetaType::LongLong:
    case QMetaType::ULongLong:
    case QMetaType::Short:
    case QMetaType::UShort: {
      const double number = value.toDouble();
      if (!std::isfinite(number))
        return std::nullopt;
      return number;
    }
    case QMetaType::QString:
      break;
    default:
      return std::nullopt;
  }

  QString text = value.toString();
  text.remove(QStringLiteral("🔒"));
  text = text.trimmed();
  if (text.isEmpty())
    return std::nullopt;

  for (QLocale locale : { QLocale(), QLocale::c() }) {
    locale.setNumberOptions(QLocale::RejectGroupSeparator);
    bool ok = false;
    const double number = locale.toDouble(text, &ok);
    if (ok && std::isfinite(number))
      return number;
  }
  return std::nullopt;
}

// The atomic number for what was typed into the element column: a number, a
// symbol in any case, a name, or one of the dummy atom's spellings (0 is
// deliberate). Custom elements are not offered here.
std::optional<int> parseElement(const QVariant& value)
{
  const int elementCount = Core::Elements::elementCount();
  auto fromInteger = [&](const QVariant& number) -> std::optional<int> {
    const auto parsed = parseInteger(number, 0, elementCount - 1);
    if (!parsed)
      return std::nullopt;
    return static_cast<int>(*parsed);
  };

  if (value.typeId() != QMetaType::QString)
    return fromInteger(value);

  const QString text = value.toString().trimmed();
  if (text.isEmpty())
    return std::nullopt;

  // Only plain digits are a number here; "+6" or "1.5" are not elements.
  static const QRegularExpression digits("^[0-9]+$");
  if (digits.match(text).hasMatch())
    return fromInteger(text);

  // The same dummy spellings as the CIF reader, plus the table's own.
  const QString upper = text.toUpper();
  if (upper == "X" || upper == "XX" || upper == "DU" || upper == "Q" ||
      upper == "*")
    return 0;

  const QString normalized = text.left(1).toUpper() + text.mid(1).toLower();
  const std::string key = normalized.toStdString();
  int number = Core::Elements::atomicNumberFromSymbol(key);
  if (number < 0 || number >= elementCount)
    number = Core::Elements::atomicNumberFromName(key);
  if (number < 0 || number >= elementCount)
    return std::nullopt;
  return number;
}

inline QString angleTypeString(unsigned char a, unsigned char b,
                               unsigned char c)
{
  return QString("%1%2%3")
    .arg(Core::Elements::symbol(a))
    .arg(Core::Elements::symbol(b))
    .arg(Core::Elements::symbol(c));
}

inline QString torsionTypeString(unsigned char a, unsigned char b,
                                 unsigned char c, unsigned char d)
{
  return QString("%1%2%3%4")
    .arg(Core::Elements::symbol(a))
    .arg(Core::Elements::symbol(b))
    .arg(Core::Elements::symbol(c))
    .arg(Core::Elements::symbol(d));
}

PropertyModel::PropertyModel(PropertyType type, QObject* parent)
  : QAbstractTableModel(parent), m_type(type), m_molecule(nullptr)
{
  // The energy unit is application-wide, so it can change while this table is
  // open -- from this table's own context menu, or from the conformer plot's
  // combos in another window.
  if (m_type == ConformerType) {
    connect(QtGui::EnergyUnits::instance(), &QtGui::EnergyUnits::unitsChanged,
            this, &PropertyModel::energyUnitsChanged);
  }
}

void PropertyModel::energyUnitsChanged()
{
  // The cached values stay as they are -- they are in the file's units, and
  // the conversion happens on the way out in data(). Only what is drawn needs
  // redoing, headings included: the unit is named there.
  const int columns = columnCount();
  const int rows = rowCount();
  if (columns == 0 || rows == 0)
    return;

  emit headerDataChanged(Qt::Horizontal, 0, columns - 1);
  emit dataChanged(index(0, 0), index(rows - 1, columns - 1),
                   { Qt::DisplayRole, Qt::UserRole });
}

Core::PropertyMap* PropertyModel::propertyMap()
{
  if (m_molecule == nullptr)
    return nullptr;
  switch (m_type) {
    case AtomType:
      return &m_molecule->atomProperties();
    case BondType:
      return &m_molecule->bondProperties();
    case ResidueType:
      return &m_molecule->residueProperties();
    case ConformerType:
      return &m_molecule->conformerProperties();
    default:
      return nullptr;
  }
}

const Core::PropertyMap* PropertyModel::propertyMap() const
{
  return const_cast<PropertyModel*>(this)->propertyMap();
}

Index PropertyModel::entityCount() const
{
  if (m_molecule == nullptr)
    return 0;
  switch (m_type) {
    case AtomType:
      return m_molecule->atomCount();
    case BondType:
      return m_molecule->bondCount();
    case ResidueType:
      return m_molecule->residueCount();
    case ConformerType:
      return m_molecule->coordinate3dCount();
    case AngleType:
      return m_angles.size();
    case TorsionType:
      return m_torsions.size();
    default:
      return 0;
  }
}

bool PropertyModel::supportsCustomProperties() const
{
  return propertyMap() != nullptr;
}

bool PropertyModel::addCustomProperty(const QString& name,
                                      CustomPropertyType type)
{
  if (m_molecule == nullptr)
    return false;

  const QString trimmed = name.trimmed();
  if (trimmed.isEmpty())
    return false;

  Core::PropertyMap* pm = propertyMap();
  if (pm == nullptr)
    return false;

  const std::string key = trimmed.toStdString();

  // Reject a name that collides with an existing column (custom or built-in).
  if (pm->hasDoubles(key) || pm->hasInts(key) || pm->hasStrings(key) ||
      pm->hasMatrices(key))
    return false;
  for (int col = 0; col < baseColumnCount(); ++col) {
    if (headerData(col, Qt::Horizontal, Qt::DisplayRole).toString() == trimmed)
      return false;
  }

  const Index count = entityCount();
  switch (type) {
    case CustomPropertyType::Double:
      pm->createDoubles(key, count);
      break;
    case CustomPropertyType::Int:
      pm->createInts(key, count);
      break;
    case CustomPropertyType::String:
      pm->createStrings(key, count);
      break;
    default:
      // Unknown/invalid type: nothing was created, report failure.
      return false;
  }

  // The new column changes the column set; invalidate so the view rebuilds it
  // lazily on the next query.
  m_validCache = false;
  m_chargeCache.reset();
  beginResetModel();
  endResetModel();

  m_molecule->emitChanged(Molecule::Properties | Molecule::Modified);
  return true;
}

int PropertyModel::baseColumnCount() const
{
  switch (m_type) {
    case AtomType:
      return AtomColumns + (m_hasFluctuations ? 1 : 0);
    case BondType:
      return BondColumns;
    case AngleType:
      return AngleColumns;
    case TorsionType:
      return TorsionColumns;
    case ResidueType:
      return ResidueColumns;
    case ConformerType:
      if (!m_validCache)
        updateCache();
      return static_cast<int>(m_conformerQuantities.size());
    default:
      return 0;
  }
}

int PropertyModel::rowCount(const QModelIndex& parent) const
{
  Q_UNUSED(parent);

  if (!m_validCache)
    updateCache();

  return static_cast<int>(entityCount());
}

int PropertyModel::columnCount(const QModelIndex& parent) const
{
  Q_UNUSED(parent);
  if (!m_validCache)
    updateCache();
  return baseColumnCount() + static_cast<int>(m_customColumns.size());
}

QString partialChargeType(Molecule* molecule)
{
  // The dialog can outlive the molecule, and its header still asks.
  if (molecule == nullptr)
    return QString();

  return QString::fromStdString(
    Calc::ChargeManager::instance().recommendedModel(*molecule));
}

QString formatChargeType(QString type)
{
  if (type == "gfn2")
    return "GFN2";
  else if (type == "am1bcc")
    return "AM1BCC";
  else if (type == "mmff94")
    return "MMFF94";
  else if (type == "gasteiger")
    return "Gasteiger";
  else if (type.startsWith("eem"))
    return "EEM";
  else if (type == "qeq")
    return "QEq";
  else if (type.toLower() == "mulliken")
    return "Mulliken";
  else if (type.toLower() == "lowdin")
    return "Löwdin";
  else if (type.toLower() == "loewdin")
    return "Löwdin";
  else if (type.toLower() == "chelpg")
    return "CHELPG";
  else if (type.toLower() == "hirshfeld")
    return "Hirshfeld";
  else if (type.toLower() == "resp")
    return "RESP";
  else if (type.toLower() == "mbis")
    return "MBIS";
  else if (type.toLower() == "abcg2")
    return "ABCG2";
  else if (type.toLower() == "cm5")
    return "CM5";
  else
    return type;
}

// All partial charges for the molecule, from the molecule itself if it already
// has this type (e.g., read from a file like Mulliken charges), otherwise from
// the charge manager. A failed calculation returns fewer rows than atoms.
MatrixX partialCharges(Molecule* molecule, const QString& overrideType)
{
  if (molecule == nullptr)
    return MatrixX();

  std::string type = overrideType.isEmpty()
                       ? partialChargeType(molecule).toStdString()
                       : overrideType.toStdString();

  // we need to use the original case from the molecule
  std::set<std::string> types = molecule->partialChargeTypes();
  return types.find(type) != types.end()
           ? molecule->partialCharges(type)
           : Calc::ChargeManager::instance().partialCharges(type, *molecule);
}

// Charge models can be slow (some run an external process), and data() is
// called once per cell, so compute the whole column once and reuse it until
// the molecule or the charge type changes.
QString PropertyModel::partialCharge(int atom) const
{
  if (m_molecule == nullptr)
    return QString();

  if (!m_chargeCache)
    m_chargeCache = partialCharges(m_molecule, m_chargeType);
  const MatrixX& charges = *m_chargeCache;

  // a failed calculation returns fewer rows than atoms
  if (atom < 0 || atom >= charges.rows() || charges.cols() < 1)
    return QString();

  return QString("%L1").arg(static_cast<float>(charges(atom, 0)), 0, 'f', 3);
}

std::vector<Index> PropertyModel::selectedUniqueIds() const
{
  // One pass over the table, since atomUniqueId() searches it for each atom.
  const Core::Array<Index>& atoms = m_molecule->atomUniqueIds();
  std::vector<Index> ids;
  for (Index id = 0; id < atoms.size(); ++id) {
    if (atoms[id] != MaxIndex && m_molecule->atomSelected(atoms[id]))
      ids.push_back(id);
  }
  return ids;
}

std::vector<Index> PropertyModel::atomsWithUniqueIds(
  const std::vector<Index>& ids) const
{
  std::vector<Index> atoms;
  for (Index id : ids) {
    const auto atom = m_molecule->atomByUniqueId(id);
    if (atom.isValid())
      atoms.push_back(atom.index());
  }
  std::sort(atoms.begin(), atoms.end());
  return atoms;
}

void PropertyModel::rememberSelection()
{
  m_selectedAtoms = m_molecule->selectedAtoms();
  m_selectedIds = selectedUniqueIds();
  m_lastSelectedIds = m_selectedIds;
}

void PropertyModel::resetFluctuations()
{
  m_fluctuations.reset();
  m_selectedAtoms.clear();
  m_selectedIds.clear();
  m_lastSelectedIds.clear();
  m_countedAtoms = Core::ConformerAtoms();
  m_selectionOnly = false;
  m_hasFluctuations = false;
  if (m_type != AtomType || m_molecule == nullptr)
    return;

  rememberSelection();
  m_selectionOnly = Core::conformerSelectionOnly(*m_molecule);
  m_countedAtoms = Core::conformerAtoms(*m_molecule, m_selectedAtoms);
  m_hasFluctuations = m_molecule->coordinate3dCount() > 1;
}

bool PropertyModel::updateFluctuations(unsigned int flags, bool renumbered,
                                       bool countsChanged)
{
  const bool selectionOnly = Core::conformerSelectionOnly(*m_molecule);
  const bool externalSelection =
    (flags & Molecule::Selection) && !m_ownSelectionChange;
  const bool newSelection =
    externalSelection || selectionOnly != m_selectionOnly;

  // Showing another coordinate set, as playback does, changes no result.
  if (!newSelection && !renumbered && !countsChanged &&
      Molecule::isFrameChangeOnly(flags))
    return false;

  // Inserted atoms arrive selected without a word about the selection, so when
  // renumbering, keep the remembered atoms only if it is otherwise untouched.
  if (newSelection || (renumbered && m_molecule->selectedAtoms() !=
                                       atomsWithUniqueIds(m_lastSelectedIds)))
    rememberSelection();
  else if (renumbered)
    m_selectedAtoms = atomsWithUniqueIds(m_selectedIds);
  else if (flags & Molecule::Selection)
    m_lastSelectedIds = selectedUniqueIds();
  m_selectionOnly = selectionOnly;

  Core::ConformerAtoms counted =
    Core::conformerAtoms(*m_molecule, m_selectedAtoms);
  const bool scopeChanged = counted != m_countedAtoms;
  m_countedAtoms = std::move(counted);

  constexpr unsigned int geometry = Molecule::Atoms | Molecule::Bonds |
                                    Molecule::UnitCell | Molecule::Added |
                                    Molecule::Removed | Molecule::Moved |
                                    Molecule::Modified | Molecule::Reordered;
  if (!scopeChanged && !countsChanged && !(flags & geometry))
    return false;

  const bool stale = scopeChanged || m_fluctuations.has_value();
  m_fluctuations.reset();
  return stale;
}

double PropertyModel::fluctuation(Index atom) const
{
  if (!m_fluctuations)
    m_fluctuations = Core::atomFluctuations(*m_molecule, m_countedAtoms);
  if (atom >= m_fluctuations->size())
    return std::numeric_limits<double>::quiet_NaN();
  return (*m_fluctuations)[atom];
}

// Qt calls this for multiple "roles" across row / columns in the index
//   we also combine multiple types into this class, so lots of special cases
QVariant PropertyModel::data(const QModelIndex& index, int role) const
{
  if (!index.isValid() || m_molecule == nullptr)
    return QVariant();

  int row = index.row();
  int col = index.column();

  // Simple lambda to convert QFlags to variant as in Qt 6 this needs help.
  auto toVariant = [&](auto flags) {
    return static_cast<Qt::Alignment::Int>(flags);
  };

  // handle text alignments
  if (role == Qt::TextAlignmentRole) {
    if (m_type == ConformerType) {
      return toVariant(Qt::AlignRight | Qt::AlignVCenter); // energies
    } else if (m_type == AtomType) {
      if (index.column() == AtomDataColor ||
          (m_hasFluctuations && index.column() == AtomDataRmsf))
        return toVariant(Qt::AlignRight | Qt::AlignVCenter);
      else
        return toVariant(Qt::AlignHCenter | Qt::AlignVCenter);
    } else if (m_type == BondType) {
      if (index.column() == BondDataLength)
        return toVariant(Qt::AlignRight | Qt::AlignVCenter); // bond length
      else
        return toVariant(Qt::AlignHCenter | Qt::AlignVCenter);
    } else if (m_type == AngleType) {
      if (index.column() == AngleDataValue)
        return toVariant(Qt::AlignRight | Qt::AlignVCenter); // angle
      else
        return toVariant(Qt::AlignHCenter | Qt::AlignVCenter);
    } else if (m_type == TorsionType) {
      if (index.column() == TorsionDataValue)
        return toVariant(Qt::AlignRight | Qt::AlignVCenter); // dihedral angle
      else
        return toVariant(Qt::AlignHCenter | Qt::AlignVCenter);
    } else if (m_type == ResidueType) {
      return toVariant(Qt::AlignHCenter | Qt::AlignVCenter);
    } else if (m_type == ConformerType) {
      return toVariant(Qt::AlignRight |
                       Qt::AlignVCenter); // RMSD or other properties
    }
  }

  if (role == Qt::DecorationRole) {
    // color for atom and residue
    if (m_type == AtomType && col == AtomDataColor && row >= 0 &&
        row < static_cast<int>(m_molecule->atomCount())) {

      auto c = m_molecule->color(row);
      QColor color(c[0], c[1], c[2]);
      return color;
    } else if (m_type == ResidueType && col == ResidueDataColor && row >= 0 &&
               row < static_cast<int>(m_molecule->residueCount())) {

      auto c = m_molecule->residue(row).color();
      QColor color(c[0], c[1], c[2]);
      return color;
    }
  }

  if (role == Qt::ToolTipRole && isColorIndex(index))
    return tr("Click to change color");

  if (role != Qt::UserRole && role != Qt::DisplayRole && role != Qt::EditRole)
    return QVariant();

  // Custom property columns (per-entity)
  if (col >= baseColumnCount()) {
    if (!m_validCache)
      updateCache();
    int idx = col - baseColumnCount();
    if (idx < 0 || idx >= static_cast<int>(m_customColumns.size()))
      return QVariant();
    const CustomColumn& cc = m_customColumns[idx];
    const Core::PropertyMap* pm = propertyMap();
    if (pm == nullptr)
      return QVariant();

    switch (cc.type) {
      case CustomColumn::Double: {
        auto v = pm->getDouble(cc.name, row);
        if (!v.has_value())
          return QVariant();
        if (role == Qt::UserRole || role == Qt::EditRole)
          return *v;
        return QString("%L1").arg(*v, 0, 'g', 6);
      }
      case CustomColumn::Int: {
        auto v = pm->getInt(cc.name, row);
        if (!v.has_value())
          return QVariant();
        return *v;
      }
      case CustomColumn::String: {
        auto v = pm->getString(cc.name, row);
        if (!v.has_value())
          return QVariant();
        return QString::fromStdString(*v);
      }
      case CustomColumn::Matrix: {
        if (!pm->hasMatrix(cc.name, row))
          return QVariant();
        MatrixX m = pm->getMatrix(cc.name, row).value_or(MatrixX());
        return QString("[%1×%2 matrix]")
          .arg(static_cast<int>(m.rows()))
          .arg(static_cast<int>(m.cols()));
      }
    }
    return QVariant();
  }

  if (m_type == AtomType) {
    // Check the column before converting it: an out-of-range value is
    // undefined behavior for an enum without a fixed underlying type.
    if (row < 0 || row >= static_cast<int>(m_molecule->atomCount()) ||
        col < 0 || col >= baseColumnCount()) {
      return QVariant(); // invalid index
    }
    auto column = static_cast<AtomColumn>(col);

    QString format("%L1");

    // Return Data
    switch (column) {
      case AtomDataElement:
        return Core::Elements::symbol(m_molecule->atomicNumber(row));
      case AtomDataValence:
        return QVariant::fromValue(m_molecule->bonds(row).size());
      case AtomDataFormalCharge:
        return m_molecule->formalCharge(row);
      case AtomDataPartialCharge:
        return partialCharge(row);
      case AtomDataX:
        if (role == Qt::UserRole)
          // Return the x coordinate as a double for sorting
          return m_molecule->atomPosition3d(row).x();
        else if (role == Qt::EditRole)
          return editText(m_molecule->atomPosition3d(row).x(),
                          CoordinateDecimals);
        else // format fixed to 4 decimals
        {
          auto formatted =
            QString("%L1").arg(m_molecule->atomPosition3d(row).x(), 0, 'f', 4);
          if (m_molecule->frozenAtom(row) || m_molecule->frozenAtomAxis(row, 0))
            formatted += "🔒";
          return formatted;
        }

      case AtomDataY:
        if (role == Qt::UserRole)
          // Return the y coordinate as a double for sorting
          return m_molecule->atomPosition3d(row).y();
        else if (role == Qt::EditRole)
          return editText(m_molecule->atomPosition3d(row).y(),
                          CoordinateDecimals);
        else // format fixed to 4 decimals
        {
          auto formatted =
            QString("%L1").arg(m_molecule->atomPosition3d(row).y(), 0, 'f', 4);
          if (m_molecule->frozenAtom(row) || m_molecule->frozenAtomAxis(row, 1))
            formatted += "🔒";
          return formatted;
        }
      case AtomDataZ:
        if (role == Qt::UserRole)
          // Return the z coordinate as a double for sorting
          return m_molecule->atomPosition3d(row).z();
        else if (role == Qt::EditRole)
          return editText(m_molecule->atomPosition3d(row).z(),
                          CoordinateDecimals);
        else // format fixed to 4 decimals
        {
          auto formatted =
            QString("%L1").arg(m_molecule->atomPosition3d(row).z(), 0, 'f', 4);
          if (m_molecule->frozenAtom(row) || m_molecule->frozenAtomAxis(row, 2))
            formatted += "🔒";
          return formatted;
        }
      case AtomDataLabel:
        return m_molecule->atomLabel(row).c_str();
      case AtomDataIsotope: {
        int isotope = m_molecule->isotope(row);
        if (isotope > 0)
          return isotope;
        else
          return QVariant();
      }
      case AtomDataRmsf: {
        const double value = fluctuation(row);
        if (std::isnan(value))
          return QVariant();
        if (role == Qt::UserRole)
          return value;
        return QString("%L1").arg(value, 0, 'f', 3);
      }
      case AtomDataColor:
      default:
        return QVariant(); // nothing to show
    }

  } else if (m_type == BondType) {

    if (row < 0 || row >= static_cast<int>(m_molecule->bondCount()) ||
        col < 0 || col >= BondColumns) {
      return QVariant(); // invalid index
    }
    auto column = static_cast<BondColumn>(col);

    auto bond = m_molecule->bond(row);
    auto atom1 = bond.atom1();
    auto atom2 = bond.atom2();
    bool isConstrained = false;

    // check constraints for this bond
    for (auto& constraint : m_molecule->constraints()) {
      if (constraint.type() == Core::Constraint::DistanceConstraint &&
          constraint.matches(atom1.index(), atom2.index())) {
        isConstrained = true;
        break;
      }
    }

    switch (column) {
      case BondDataType:
        return QString("%1-%2")
          .arg(Core::Elements::symbol(atom1.atomicNumber()))
          .arg(Core::Elements::symbol(atom2.atomicNumber()));
      case BondDataAtom1:
        return QVariant::fromValue(atom1.index() + 1);
      case BondDataAtom2:
        return QVariant::fromValue(atom2.index() + 1);
      case BondDataOrder:
        return bond.order();
      case BondDataLabel:
        return m_molecule->bondLabel(row).c_str();
      default: // length, rounded to 4 decimals
        if (role == Qt::UserRole)
          // Return the bond length as a double for sorting
          return distance(atom1.position3d(), atom2.position3d());
        else if (role == Qt::EditRole)
          return editText(distance(atom1.position3d(), atom2.position3d()),
                          LengthDecimals);
        else {
          QString formatted = QString("%L1").arg(
            distance(atom1.position3d(), atom2.position3d()), 0, 'f', 3);
          if (isConstrained)
            formatted += "🔒";
          return formatted;
        }
    }
  } else if (m_type == ResidueType) {

    if (row < 0 || row >= static_cast<int>(m_molecule->residueCount()) ||
        col < 0 || col >= ResidueColumns) {
      return QVariant(); // invalid index
    }
    auto column = static_cast<ResidueColumn>(col);

    auto residue = m_molecule->residue(row);
    // name, number, chain, secondary structure
    // color is handled above
    switch (column) {
      case ResidueDataName:
        return residue.residueName().c_str();
      case ResidueDataID:
        return QVariant::fromValue(residue.residueId());
      case ResidueDataChain:
        return QString(residue.chainId());
      case ResidueDataSecStructure:
        return secStructure(residue.secondaryStructure());
      case ResidueDataLabel:
        return m_molecule->residueLabel(row).c_str();
      case ResidueDataHeterogen:
        return QString(residue.isHeterogen() ? "X" : "");
      default:
        return QVariant();
    }
  } else if (m_type == AngleType) {

    if (row < 0 || row >= static_cast<int>(m_angles.size()) || col < 0 ||
        col >= AngleColumns)
      return QVariant(); // invalid index
    auto column = static_cast<AngleColumn>(col);

    auto angle = m_angles[row];
    auto atomNumber1 = m_molecule->atomicNumber(std::get<0>(angle));
    auto atomNumber2 = m_molecule->atomicNumber(std::get<1>(angle));
    auto atomNumber3 = m_molecule->atomicNumber(std::get<2>(angle));

    Vector3 a1 = m_molecule->atomPosition3d(std::get<0>(angle));
    Vector3 a2 = m_molecule->atomPosition3d(std::get<1>(angle));
    Vector3 a3 = m_molecule->atomPosition3d(std::get<2>(angle));

    bool isConstrained = false;

    // check constraints for this angle
    for (auto& constraint : m_molecule->constraints()) {
      if (constraint.type() == Core::Constraint::AngleConstraint &&
          constraint.matches(std::get<0>(angle), std::get<1>(angle),
                             std::get<2>(angle))) {
        isConstrained = true;
        break;
      }
    }

    switch (column) {
      case AngleDataType:
        return angleTypeString(atomNumber1, atomNumber2, atomNumber3);
      case AngleDataAtom1:
        return QVariant::fromValue(std::get<0>(angle) + 1);
      case AngleDataAtom2:
        return QVariant::fromValue(std::get<1>(angle) + 1);
      case AngleDataAtom3:
        return QVariant::fromValue(std::get<2>(angle) + 1);
      case AngleDataValue:
        if (role == Qt::UserRole)
          // Return the angle as a double for sorting
          return calculateAngle(a1, a2, a3);
        else if (role == Qt::EditRole)
          return editText(calculateAngle(a1, a2, a3), AngleDecimals);
        else { // format fixed to 3 decimals
          QString formatted =
            QString("%L1").arg(calculateAngle(a1, a2, a3), 0, 'f', 3);
          if (isConstrained)
            formatted += "🔒";
          return formatted;
        }
      default:
        return QVariant();
    }

  } else if (m_type == TorsionType) {

    if (row < 0 || row >= static_cast<int>(m_torsions.size()) || col < 0 ||
        col >= TorsionColumns)
      return QVariant(); // invalid index
    auto column = static_cast<TorsionColumn>(col);

    auto torsion = m_torsions[row];
    auto atomNumber1 = m_molecule->atomicNumber(std::get<0>(torsion));
    auto atomNumber2 = m_molecule->atomicNumber(std::get<1>(torsion));
    auto atomNumber3 = m_molecule->atomicNumber(std::get<2>(torsion));
    auto atomNumber4 = m_molecule->atomicNumber(std::get<3>(torsion));

    Vector3 a1 = m_molecule->atomPosition3d(std::get<0>(torsion));
    Vector3 a2 = m_molecule->atomPosition3d(std::get<1>(torsion));
    Vector3 a3 = m_molecule->atomPosition3d(std::get<2>(torsion));
    Vector3 a4 = m_molecule->atomPosition3d(std::get<3>(torsion));

    bool isConstrained = false;

    // check constraints for this torsion
    for (auto& constraint : m_molecule->constraints()) {
      if (constraint.type() == Core::Constraint::TorsionConstraint &&
          constraint.matches(std::get<0>(torsion), std::get<1>(torsion),
                             std::get<2>(torsion), std::get<3>(torsion))) {
        isConstrained = true;
        break;
      }
    }

    switch (column) {
      case TorsionDataType:
        return torsionTypeString(atomNumber1, atomNumber2, atomNumber3,
                                 atomNumber4);

      case TorsionDataAtom1:
        return QVariant::fromValue(std::get<0>(torsion) + 1);
      case TorsionDataAtom2:
        return QVariant::fromValue(std::get<1>(torsion) + 1);
      case TorsionDataAtom3:
        return QVariant::fromValue(std::get<2>(torsion) + 1);
      case TorsionDataAtom4:
        return QVariant::fromValue(std::get<3>(torsion) + 1);
      case TorsionDataValue:
        if (role == Qt::UserRole)
          // Return the dihedral angle as a double for sorting
          return calculateDihedral(a1, a2, a3, a4);
        else if (role == Qt::EditRole)
          return editText(calculateDihedral(a1, a2, a3, a4), AngleDecimals);
        else { // format fixed to 3 decimals
          QString format =
            QString("%L1").arg(calculateDihedral(a1, a2, a3, a4), 0, 'f', 3);
          if (isConstrained)
            format += "🔒";
          return format;
        }
      default:
        return QVariant();
    }
  } else if (m_type == ConformerType) {
    if (col < 0 || col >= static_cast<int>(m_conformerValues.size()))
      return QVariant(); // invalid index

    const std::vector<double>& values = m_conformerValues[col];
    // A file can carry fewer energies or gradients than it has geometries, so
    // the last rows of such a column simply have nothing in them.
    if (row < 0 || row >= static_cast<int>(values.size()))
      return QVariant();

    const Core::ConformerQuantity& quantity = m_conformerQuantities[col];
    const bool isEnergy =
      quantity.type() == Core::ConformerQuantity::Type::Energy;

    // Energies arrive in the unit the file used, which nothing but the user
    // knows; the conversion is shared with the conformer plot, so both show
    // the same number.
    double value = values[row];
    if (isEnergy)
      value = QtGui::EnergyUnits::instance()->convert(value, *m_molecule);

    if (role == Qt::UserRole)
      // The number itself, for sorting: the formatted string below would sort
      // as text, putting 10 before 9.
      return value;

    // Energies are the small differences between large numbers, so they get
    // more decimals than a distance or a temperature needs.
    const int decimals = isEnergy ? 4 : 3;
    const QString unit = QString::fromStdString(quantity.unit());
    if (unit.isEmpty())
      return QString("%L1").arg(value, 0, 'f', decimals);
    return QString("%L1 %2").arg(value, 0, 'f', decimals).arg(unit);
  }

  return QVariant();
}

QVariant PropertyModel::headerData(int section, Qt::Orientation orientation,
                                   int role) const
{
  // handle text alignments
  if (role == Qt::TextAlignmentRole) {
    if (orientation == Qt::Vertical) {
      return Qt::AlignHCenter; // XYZ coordinates
    }
  }

  // Say which atoms a column was measured over.
  if (role == Qt::ToolTipRole && orientation == Qt::Horizontal &&
      m_type == ConformerType && m_molecule != nullptr) {
    if (!m_validCache)
      updateCache();
    if (section >= 0 &&
        section < static_cast<int>(m_conformerQuantities.size()) &&
        m_conformerQuantities[section].usesConformerAtoms()) {
      const Core::ConformerAtoms atoms = Core::conformerAtoms(*m_molecule);
      QString tip = QtGui::ConformerQuantityTranslator::countedAtoms(atoms);
      if (m_conformerQuantities[section].type() ==
          Core::ConformerQuantity::Type::Rmsd) {
        const bool rotated = !Core::fillsUnitCell(*m_molecule, atoms.scope);
        tip += QLatin1Char('\n') +
               QtGui::ConformerQuantityTranslator::alignment(rotated);
      }
      return tip;
    }
  }

  if (role == Qt::ToolTipRole && orientation == Qt::Horizontal &&
      m_hasFluctuations && section == AtomDataRmsf && m_molecule != nullptr) {
    return QtGui::ConformerQuantityTranslator::countedAtoms(m_countedAtoms);
  }

  if (role != Qt::DisplayRole)
    return QVariant();

  // Custom property column headers (per-entity types only)
  if (orientation == Qt::Horizontal && !m_validCache)
    updateCache();
  if (orientation == Qt::Horizontal && section >= baseColumnCount()) {
    int idx = section - baseColumnCount();
    if (idx >= 0 && idx < static_cast<int>(m_customColumns.size()))
      return QString::fromStdString(m_customColumns[idx].name);
    return QVariant();
  }

  if (m_type == AtomType) {
    if (orientation == Qt::Horizontal) {

      unsigned int column = static_cast<AtomColumn>(section);
      switch (column) {
        case AtomDataElement:
          return tr("Element");
        case AtomDataValence:
          return tr("Valence");
        case AtomDataFormalCharge:
          return tr("Formal Charge");
        case AtomDataPartialCharge: {
          QString charge =
            tr("%1 Partial Charge", "e.g. MMFF94 Partial Charge or "
                                    "Gasteiger Partial Charge");
          QString type = m_chargeType.isEmpty() ? partialChargeType(m_molecule)
                                                : m_chargeType;
          return charge.arg(formatChargeType(type));
        }
        case AtomDataX:
          return tr("X (Å)");
        case AtomDataY:
          return tr("Y (Å)");
        case AtomDataZ:
          return tr("Z (Å)");
        case AtomDataLabel:
          return tr("Label");
        case AtomDataIsotope:
          return tr("Isotope");
        case AtomDataColor:
          return tr("Color");
        case AtomDataRmsf:
          return tr("RMSF (Å)", "root mean square fluctuation");
      }
    } else
      return tr("Atom") + QString(" %1").arg(section + 1);

  } else if (m_type == BondType) {
    if (orientation == Qt::Horizontal) {
      unsigned int column = static_cast<BondColumn>(section);
      switch (column) {
        case BondDataType:
          return tr("Type");
        case BondDataAtom1:
          return tr("Start Atom");
        case BondDataAtom2:
          return tr("End Atom");
        case BondDataOrder:
          return tr("Bond Order");
        case BondDataLabel:
          return tr("Label");
        default: // A bond length
          return tr("Length (Å)", "in Angstrom");
      }
    } else
      // Bond ordering starts at 0
      return tr("Bond") + QString(" %1").arg(section + 1);
  } else if (m_type == ResidueType) {

    if (orientation == Qt::Horizontal) {
      unsigned int column = static_cast<ResidueColumn>(section);
      switch (column) {
        case ResidueDataName:
          return tr("Name");
        case ResidueDataID:
          return tr("ID");
        case ResidueDataChain:
          return tr("Chain");
        case ResidueDataSecStructure:
          return tr("Secondary Structure");
        case ResidueDataHeterogen:
          return tr("Heterogen");
        case ResidueDataLabel:
          return tr("Label");
        case ResidueDataColor:
          return tr("Color");
      }
    } else // row headers
      return QString("%L1").arg(section + 1);
  } else if (m_type == AngleType) {

    if (orientation == Qt::Horizontal) {
      unsigned int column = static_cast<AngleColumn>(section);
      switch (column) {
        case AngleDataType:
          return tr("Type");
        case AngleDataAtom1:
          return tr("Atom 1");
        case AngleDataAtom2:
          return tr("Vertex");
        case AngleDataAtom3:
          return tr("Atom 3");
        case AngleDataValue:
          return tr("Angle (°)");
      }
    } else // row headers
      return QString("%L1").arg(section + 1);
  } else if (m_type == TorsionType) {
    if (orientation == Qt::Horizontal) {
      unsigned int column = static_cast<TorsionColumn>(section);
      switch (column) {
        case TorsionDataType:
          return tr("Type");
        case TorsionDataAtom1:
          return tr("Atom 1");
        case TorsionDataAtom2:
          return tr("Atom 2");
        case TorsionDataAtom3:
          return tr("Atom 3");
        case TorsionDataAtom4:
          return tr("Atom 4");
        case TorsionDataValue:
          return tr("Angle (°)");
      }
    } else // row headers
      return QString("%L1").arg(section + 1);
  } else if (m_type == ConformerType) {
    if (orientation == Qt::Horizontal) {
      if (section < 0 ||
          section >= static_cast<int>(m_conformerQuantities.size()))
        return QVariant();
      const Core::ConformerQuantity& quantity = m_conformerQuantities[section];
      // Only an energy needs telling: every other unit here comes from
      // Avogadro rather than from whatever wrote the file.
      const QString unit =
        (quantity.type() == Core::ConformerQuantity::Type::Energy)
          ? QtGui::EnergyUnits::instance()->displaySymbol()
          : QString();
      // The same translator the conformer plot labels its axes with, so a
      // column and an axis showing the same thing are named the same thing.
      return QtGui::ConformerQuantityTranslator::label(quantity, unit);
    } else // row headers
      return QString("%L1").arg(section + 1);
  }

  return QVariant();
}

Qt::ItemFlags PropertyModel::flags(const QModelIndex& index) const
{
  if (!index.isValid()) {
    // The root index carries the drop permission for the table as a whole:
    // the view tests it before it will accept a row dropped between two
    // others. flags() is overridden outright here, so QAbstractItemModel's
    // default of Qt::ItemIsDropEnabled for the root never applies -- without
    // this, no drop indicator appears and dropEvent() is never reached.
    if (m_type == AtomType)
      return Qt::ItemIsEnabled | Qt::ItemIsDropEnabled;
    return Qt::ItemIsEnabled;
  }

  // Only the atom table supports drag-to-reorder rows.
  const Qt::ItemFlags dragFlag =
    (m_type == AtomType) ? Qt::ItemIsDragEnabled : Qt::ItemFlags();

  // return QAbstractItemModel::flags(index) | Qt::ItemIsEditable
  // for the types and columns that can be edited
  auto editable =
    Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsEditable | dragFlag;

  // Custom property columns: editable for double/int/string, read-only for
  // matrix
  if (index.column() >= baseColumnCount()) {
    if (!m_validCache)
      updateCache();
    int idx = index.column() - baseColumnCount();
    if (idx >= 0 && idx < static_cast<int>(m_customColumns.size())) {
      if (m_customColumns[idx].type != CustomColumn::Matrix)
        return editable;
      return Qt::ItemIsEnabled | Qt::ItemIsSelectable | dragFlag;
    }
    return Qt::ItemIsEnabled | Qt::ItemIsSelectable | dragFlag;
  }

  if (m_type == AtomType) {
    if (index.column() == AtomDataElement ||
        index.column() == AtomDataFormalCharge || index.column() == AtomDataX ||
        index.column() == AtomDataY || index.column() == AtomDataZ ||
        index.column() == AtomDataLabel || index.column() == AtomDataIsotope ||
        index.column() == AtomDataColor)
      return editable;
  } else if (m_type == BondType) {
    if (index.column() == BondDataOrder || index.column() == BondDataLength ||
        index.column() == BondDataLabel)
      return editable;
  } else if (m_type == ResidueType) {
    if (index.column() == ResidueDataLabel ||
        index.column() == ResidueDataColor)
      return editable;
  } else if (m_type == AngleType) {
    if (index.column() == AngleDataValue)
      return editable;
  } else if (m_type == TorsionType) {
    if (index.column() == TorsionDataValue)
      return editable;
  }

  return QAbstractItemModel::flags(index) | dragFlag;
}

Qt::DropActions PropertyModel::supportedDropActions() const
{
  // The view's internal drag-and-drop plumbing checks this before it will
  // let a drop proceed, even though the actual reordering happens in
  // PropertyView::dropEvent rather than through dropMimeData().
  return m_type == AtomType ? Qt::MoveAction : Qt::DropActions();
}

bool PropertyModel::setData(const QModelIndex& index, const QVariant& value,
                            int role)
{
  if (!index.isValid() || m_molecule == nullptr)
    return false;

  if (role != Qt::EditRole)
    return false;

  // Every branch below indexes the molecule (or the angle and torsion
  // lists) by row without checking it.
  if (index.row() < 0 || index.row() >= rowCount() || index.column() < 0 ||
      index.column() >= columnCount())
    return false;

  // If an item is actually editable, we should invalidate the cache
  // We can still use the cached data -- we just invalidate now
  // So that we can call "return" and have the cache invalid when we leave
  m_validCache = false;
  m_chargeCache.reset();
  auto* undoMolecule = m_molecule->undoMolecule();

  // Custom property columns
  if (index.column() >= baseColumnCount()) {
    updateCache();
    int idx = index.column() - baseColumnCount();
    if (idx < 0 || idx >= static_cast<int>(m_customColumns.size()))
      return false;
    const CustomColumn& cc = m_customColumns[idx];
    Core::PropertyMap* pm = propertyMap();
    if (pm == nullptr)
      return false;

    bool ok = false;
    switch (cc.type) {
      case CustomColumn::Double: {
        double d = value.toDouble(&ok);
        if (!ok)
          return false;
        pm->setDouble(cc.name, index.row(), d);
        break;
      }
      case CustomColumn::Int: {
        int i = value.toInt(&ok);
        if (!ok)
          return false;
        pm->setInt(cc.name, index.row(), i);
        break;
      }
      case CustomColumn::String:
        pm->setString(cc.name, index.row(), value.toString().toStdString());
        break;
      case CustomColumn::Matrix:
      default:
        return false;
    }

    emit dataChanged(index, index);
    m_molecule->emitChanged(Molecule::Properties | Molecule::Modified);
    return true;
  }

  if (m_type == AtomType) {
    switch (static_cast<AtomColumn>(index.column())) {
      case AtomDataFormalCharge: {
        // Stored as a signed char, so anything wider would wrap.
        const auto charge =
          parseInteger(value, std::numeric_limits<signed char>::min(),
                       std::numeric_limits<signed char>::max());
        if (!charge)
          return false;
        if (*charge == m_molecule->formalCharge(index.row()))
          return true;
        undoMolecule->setFormalCharge(index.row(),
                                      static_cast<signed char>(*charge));
        break;
      }
      case AtomDataElement: { // atomic number
        const auto atomicNumber = parseElement(value);
        if (!atomicNumber)
          return false;
        // The same element is not an edit.
        if (*atomicNumber == m_molecule->atomicNumber(index.row()))
          return true;
        undoMolecule->setAtomicNumber(
          index.row(), static_cast<unsigned char>(*atomicNumber));
        break;
      }
      case AtomDataX:
      case AtomDataY:
      case AtomDataZ: {
        // Only a coordinate edit moves the atom; other columns must not
        // leave a position step on the undo stack.
        const auto coordinate = parseNumber(value);
        if (!coordinate)
          return false;
        Vector3 v = m_molecule->atomPosition3d(index.row());
        const int axis = index.column() - AtomDataX;
        // An unchanged cell must not move the atom to its rounded display.
        if (comparableText(*coordinate, CoordinateDecimals) ==
            comparableText(v[axis], CoordinateDecimals))
          return true;
        v[axis] = *coordinate;
        undoMolecule->setAtomPosition3d(index.row(), v);
        break;
      }
      case AtomDataLabel:
        undoMolecule->setAtomLabel(index.row(), value.toString().toStdString());
        break;
      case AtomDataIsotope: {
        bool ok;
        int isotope = value.toInt(&ok);
        // Isotopes are stored as unsigned short; a value outside that range
        // would wrap around instead of being refused.
        if (ok && isotope >= 0 &&
            isotope <= std::numeric_limits<unsigned short>::max()) {
          undoMolecule->setIsotope(index.row(),
                                   static_cast<unsigned short>(isotope));
        } else {
          return false;
        }
        break;
      }
      case AtomDataColor: {
        // get the current color for the dialog
        Vector3ub currentColor = m_molecule->color(index.row());
        QColor currentQColor(currentColor[0], currentColor[1], currentColor[2]);
        QColor newQColor = QColorDialog::getColor(currentQColor, nullptr,
                                                  "Select Color for Atom");
        if (newQColor.isValid()) {
          Vector3ub newColor;
          newColor[0] = static_cast<unsigned char>(newQColor.red());
          newColor[1] = static_cast<unsigned char>(newQColor.green());
          newColor[2] = static_cast<unsigned char>(newQColor.blue());
          undoMolecule->setColor(index.row(), newColor);
        }
        break;
      }
      default:
        return false;
    }

    // cleanup atom changes
    emit dataChanged(index, index);
    m_molecule->emitChanged(Molecule::Atoms);
    return true;
  } else if (m_type == BondType) {
    switch (static_cast<BondColumn>(index.column())) {
      case BondDataOrder: {
        const auto order = parseInteger(value, 1, 6);
        if (!order)
          return false;
        if (*order == m_molecule->bondOrder(index.row()))
          return true;
        undoMolecule->setBondOrder(index.row(),
                                   static_cast<unsigned char>(*order));
        break;
      }
      case BondDataLength: {
        const auto length = parseNumber(value);
        if (!length)
          return false;
        auto bond = m_molecule->bond(index.row());
        const double current =
          distance(bond.atom1().position3d(), bond.atom2().position3d());
        if (comparableText(*length, LengthDecimals) ==
            comparableText(current, LengthDecimals))
          return true;
        if (!setBondLength(index.row(), *length))
          return false;
        break;
      }
      case BondDataLabel:
        undoMolecule->setBondLabel(index.row(), value.toString().toStdString());
        break;
      default:
        return false;
    }

    emit dataChanged(index, index);
    m_molecule->emitChanged(Molecule::Bonds);
    return true;
  } else if (m_type == ResidueType) {
    if (index.column() == ResidueDataLabel) {
      m_molecule->setResidueLabel(index.row(), value.toString().toStdString());
      emit dataChanged(index, index);
      m_molecule->emitChanged(Molecule::Residues);
      return true;
    } else if (index.column() == ResidueDataColor) {
      // get the current color for the dialog
      Vector3ub currentColor = m_molecule->residue(index.row()).color();
      QColor currentQColor(currentColor[0], currentColor[1], currentColor[2]);
      QColor newQColor = QColorDialog::getColor(currentQColor, nullptr,
                                                "Select Color for Residue");
      if (newQColor.isValid()) {
        Vector3ub newColor;
        newColor[0] = static_cast<unsigned char>(newQColor.red());
        newColor[1] = static_cast<unsigned char>(newQColor.green());
        newColor[2] = static_cast<unsigned char>(newQColor.blue());
        undoMolecule->setResidueColor(index.row(), newColor);
        emit dataChanged(index, index);
        m_molecule->emitChanged(Molecule::Residues);
        return true;
      }
    } // end editing residues
  } else if (m_type == AngleType) {
    if (index.column() == AngleDataValue) {
      const auto angle = parseNumber(value);
      if (!angle)
        return false;
      if (comparableText(*angle, AngleDecimals) ==
          comparableText(getAngleValue(index.row()), AngleDecimals))
        return true;
      if (!setAngle(index.row(), *angle))
        return false;
      emit dataChanged(index, index);
      m_molecule->emitChanged(Molecule::Atoms);
      return true;
    }
  } else if (m_type == TorsionType) {
    if (index.column() == TorsionDataValue) {
      const auto angle = parseNumber(value);
      if (!angle)
        return false;
      if (comparableText(*angle, AngleDecimals) ==
          comparableText(getTorsionValue(index.row()), AngleDecimals))
        return true;
      if (!setTorsion(index.row(), *angle))
        return false;
      emit dataChanged(index, index);
      m_molecule->emitChanged(Molecule::Atoms);
      return true;
    }
  }

  return false;
}

bool PropertyModel::isColorIndex(const QModelIndex& index) const
{
  if (!index.isValid())
    return false;

  if (m_type == AtomType)
    return index.column() == AtomDataColor;
  if (m_type == ResidueType)
    return index.column() == ResidueDataColor;

  return false;
}

bool PropertyModel::setBondLength(unsigned int index, double length)
{
  if (m_molecule == nullptr)
    return false;

  if (index >= m_molecule->bondCount())
    return false;

  auto* undoMolecule = m_molecule->undoMolecule();
  auto bond = undoMolecule->bond(index);

  // The second atom and the fragment hanging off it move; the first anchors.
  const std::array<Index, 2> chain = { undoMolecule->atomUniqueId(bond.atom1()),
                                       undoMolecule->atomUniqueId(
                                         bond.atom2()) };
  if (QtGui::FragmentTools::setChainDistance(*undoMolecule, chain, length) !=
      QtGui::FragmentTools::CoordinateEditResult::Ok)
    return false;

  m_molecule->emitChanged(QtGui::Molecule::Modified | QtGui::Molecule::Atoms);
  return true;
}

bool PropertyModel::setAngle(unsigned int index, double newValue)
{
  if (m_molecule == nullptr || index >= m_angles.size())
    return false;

  // the index refers to the angle
  auto angle = m_angles[index];
  auto* undoMolecule = m_molecule->undoMolecule();
  auto atom1 = undoMolecule->atom(std::get<0>(angle));
  auto atom2 = undoMolecule->atom(std::get<1>(angle));
  auto atom3 = undoMolecule->atom(std::get<2>(angle));

  // This table rotates everything on the vertex's side of the first bond,
  // which carries the vertex's other substituents along with the far atom.
  // The chain API picks that fragment on its own, since the row is always
  // bonded atom1-atom2-atom3.
  const std::array<Index, 3> chain = { undoMolecule->atomUniqueId(atom1),
                                       undoMolecule->atomUniqueId(atom2),
                                       undoMolecule->atomUniqueId(atom3) };
  return QtGui::FragmentTools::setChainAngle(*undoMolecule, chain, newValue) ==
         QtGui::FragmentTools::CoordinateEditResult::Ok;
}

bool PropertyModel::setTorsion(unsigned int index, double newValue)
{
  if (m_molecule == nullptr || index >= m_torsions.size())
    return false;

  auto torsion = m_torsions[index];
  auto* undoMolecule = m_molecule->undoMolecule();
  auto atom1 = undoMolecule->atom(std::get<0>(torsion));
  auto atom2 = undoMolecule->atom(std::get<1>(torsion));
  auto atom3 = undoMolecule->atom(std::get<2>(torsion));
  auto atom4 = undoMolecule->atom(std::get<3>(torsion));

  // A torsion twists the whole side of the central bond, so that the
  // geometry around the two atoms on the axis stays rigid. The chain API
  // picks that side on its own, since the row is always bonded.
  const std::array<Index, 4> chain = { undoMolecule->atomUniqueId(atom1),
                                       undoMolecule->atomUniqueId(atom2),
                                       undoMolecule->atomUniqueId(atom3),
                                       undoMolecule->atomUniqueId(atom4) };
  return QtGui::FragmentTools::setChainTorsion(*undoMolecule, chain,
                                               newValue) ==
         QtGui::FragmentTools::CoordinateEditResult::Ok;
}

QStringList PropertyModel::availableChargeTypes() const
{
  QStringList result;
  if (m_molecule == nullptr)
    return result;

  // add types available from charge calculators
  const auto options =
    Calc::ChargeManager::instance().identifiersForMolecule(*m_molecule);
  for (const auto& model : options) {
    std::string t = Calc::ChargeManager::instance().nameForModel(model);
    QString name = QString::fromStdString(t);
    if (!result.contains(name))
      result << name;
  }

  return result;
}

void PropertyModel::setChargeType(const QString& type)
{
  m_chargeType = type;
  m_chargeCache.reset();
  // refresh the partial charge column and header
  beginResetModel();
  endResetModel();
}

void PropertyModel::setMolecule(QtGui::Molecule* molecule)
{
  if (molecule && molecule != m_molecule) {
    // Stop listening to the molecule being replaced -- its destroyed signal
    // would otherwise arrive later and clear the pointer to this one.
    if (m_molecule)
      m_molecule->disconnect(this);

    m_molecule = molecule;
    m_chargeCache.reset();

    // Initialize structure tracking for change detection
    m_lastAtomCount = molecule->atomCount();
    m_lastBondCount = molecule->bondCount();
    m_lastConformerCount = molecule->coordinate3dCount();

    updateCache();
    resetFluctuations();

    connect(m_molecule, &QtGui::Molecule::changed, this,
            &PropertyModel::updateTable);
    // The molecule's own signals stop arriving when it is destroyed, but this
    // model is also woken by the application-wide energy unit, which knows
    // nothing about either. Without this the next such change would walk a
    // pointer to a molecule that is gone.
    connect(m_molecule, &QObject::destroyed, this,
            &PropertyModel::moleculeDestroyed);
  }
}

void PropertyModel::moleculeDestroyed()
{
  beginResetModel();
  m_molecule = nullptr;
  m_chargeCache.reset();
  resetFluctuations();
  // Everything cached describes a molecule that no longer exists;
  // updateCache() empties all of it when there is none.
  updateCache();
  endResetModel();
}

QString PropertyModel::secStructure(unsigned int type) const
{
  switch (type) {
    case SecondaryStructure::piHelix:
      return tr("π Helix", "pi helix");
    case SecondaryStructure::bend:
      return tr("Bend", "protein bend secondary structure");
    case SecondaryStructure::alphaHelix:
      return tr("α Helix", "alpha helix");
    case SecondaryStructure::betaSheet:
      return tr("β Sheet", "beta sheet");
    case SecondaryStructure::helix310:
      return tr("3-10 helix", "3-10 helix");
    case SecondaryStructure::betaBridge:
      return tr("β Bridge", "beta bridge");
    case SecondaryStructure::turn:
      return tr("Turn", "protein turn secondary structure");
    case SecondaryStructure::coil:
      return tr("Coil", "protein coil secondary structure");
    default:
      return QString(); // implied unknown
  }
}

void PropertyModel::updateTable(unsigned int flags)
{
  // Any change (even coordinates alone) can change the partial charges.
  m_chargeCache.reset();

  // During animation/vibration, coordinates change rapidly but the table
  // structure (number of atoms, bonds, etc.) remains the same. We can skip
  // updates when only coordinates changed (Atoms flag without Added/Removed).
  //
  // Note: Some code (e.g., vibrations) incorrectly uses Added flag for
  // coordinate changes. We detect actual structural changes by checking
  // if the counts changed.
  bool structureChanged = false;
  bool atomCountChanged = false;
  bool countsChanged = false;

  if (m_molecule != nullptr) {
    // Check if the actual structure changed (not just coordinates)
    Index currentAtomCount = m_molecule->atomCount();
    Index currentBondCount = m_molecule->bondCount();

    atomCountChanged = currentAtomCount != m_lastAtomCount;
    if (atomCountChanged || currentBondCount != m_lastBondCount) {
      structureChanged = true;
      countsChanged = true;
      m_lastAtomCount = currentAtomCount;
      m_lastBondCount = currentBondCount;
    }
  }

  // A new coordinate set adds a row to the conformer table without touching
  // atoms or bonds, and a second one adds the atom table's RMSF column.
  if (m_molecule != nullptr &&
      m_molecule->coordinate3dCount() != m_lastConformerCount) {
    m_lastConformerCount = m_molecule->coordinate3dCount();
    countsChanged = true;
    if (m_type == ConformerType ||
        (m_type == AtomType && (m_lastConformerCount > 1) != m_hasFluctuations))
      structureChanged = true;
  }

  // A reorder changes no counts, so the check above cannot see it; the flag
  // is the only signal that the rows now mean different atoms.
  if (flags & Molecule::Reordered)
    structureChanged = true;

  bool fluctuationsStale = false;
  if (m_type == AtomType && m_molecule != nullptr) {
    const bool renumbered =
      atomCountChanged || (flags & Molecule::Reordered) != 0;
    fluctuationsStale = updateFluctuations(flags, renumbered, countsChanged);
  }

  if (!structureChanged) {
    const bool conformers = m_type == ConformerType && m_molecule != nullptr;
    if (conformers) {
      // Every conformer is already in the table, so showing another one, as
      // playback does, leaves the cache good. Rebuilding it walks the whole
      // trajectory.
      if (Molecule::isFrameChangeOnly(flags))
        return;
      // Likewise a selection that no column is measured over.
      if (flags == Molecule::Selection &&
          !Core::conformerSelectionOnly(*m_molecule))
        return;
    }

    // A constraint or property change (e.g. an isotope, including its undo)
    // adds no rows and moves no atoms, but the lock a constrained value
    // carries, or the property itself, is part of what the cell says.
    unsigned int repaint = Molecule::Constraints | Molecule::Properties;
    // The conformer columns also depend on the selection and the unit cell.
    if (conformers)
      repaint |= Molecule::Selection | Molecule::UnitCell;

    if (flags & repaint) {
      refreshCache();
    } else {
      // For coordinate-only changes, just invalidate the cache
      // This avoids race conditions during rapid animation updates
      m_validCache = false;
    }

    if (fluctuationsStale && m_hasFluctuations && rowCount() > 0) {
      emit headerDataChanged(Qt::Horizontal, AtomDataRmsf, AtomDataRmsf);
      emit dataChanged(index(0, AtomDataRmsf),
                       index(rowCount() - 1, AtomDataRmsf));
    }
    return;
  }

  // For structural changes, do a full model reset
  // Use beginResetModel/endResetModel to ensure thread-safe updates
  updateCache();
  beginResetModel();
  if (m_type == AtomType && m_molecule != nullptr)
    m_hasFluctuations = m_molecule->coordinate3dCount() > 1;
  endResetModel();
}

void PropertyModel::refreshCache()
{
  const auto columnNames = [this]() {
    std::vector<std::string> names;
    for (const auto& quantity : m_conformerQuantities)
      names.push_back(quantity.identifier());
    for (const auto& column : m_customColumns)
      names.push_back(column.name);
    return names;
  };

  const std::vector<std::string> oldNames = columnNames();
  auto quantities = m_conformerQuantities;
  auto values = m_conformerValues;
  auto customColumns = m_customColumns;

  updateCache();

  if (columnNames() == oldNames) {
    const int rows = rowCount(QModelIndex());
    const int columns = columnCount(QModelIndex());
    if (rows > 0 && columns > 0)
      emit dataChanged(index(0, 0), index(rows - 1, columns - 1));
    return;
  }

  // Columns came or went, which views only follow through a reset. Put the old
  // ones back until it has begun.
  const auto swapColumns = [&]() {
    m_conformerQuantities.swap(quantities);
    m_conformerValues.swap(values);
    m_customColumns.swap(customColumns);
  };
  swapColumns();
  beginResetModel();
  swapColumns();
  endResetModel();
}

void PropertyModel::updateCache() const
{
  m_validCache = true;
  m_angles.clear();
  m_torsions.clear();
  m_customColumns.clear();
  m_conformerQuantities.clear();
  m_conformerValues.clear();

  if (m_molecule == nullptr)
    return;

  if (m_type == AngleType) {
    Core::AngleIterator aIter(m_molecule);
    auto angle = aIter.begin();
    while (angle != aIter.end()) {
      m_angles.push_back(angle);
      angle = ++aIter;
    }
  } else if (m_type == TorsionType) {
    Core::DihedralIterator dIter(m_molecule);
    auto torsion = dIter.begin();
    while (torsion != dIter.end()) {
      m_torsions.push_back(torsion);
      torsion = ++dIter;
    }
  } else if (m_type == ConformerType) {
    // Speed and temperature are read back out of properties worked out from
    // the trajectory, so they have to exist before anything is evaluated.
    // Core skips the work when nothing has changed since last time.
    Core::ensureConformerVelocities(*m_molecule);

    for (const auto& quantity : Core::conformerQuantities(*m_molecule)) {
      // The row headers already number the conformers, so a column doing the
      // same would say nothing.
      if (quantity.type() == Core::ConformerQuantity::Type::Frame)
        continue;

      std::vector<double> values =
        Core::evaluateConformerQuantity(*m_molecule, quantity);
      // A quantity the molecule turns out to hold nothing for earns no column
      // rather than an empty one.
      if (values.empty())
        continue;

      m_conformerQuantities.push_back(quantity);
      m_conformerValues.push_back(std::move(values));
    }
  }

  // Gather custom property columns (per-entity) for entity-based types
  const Core::PropertyMap* pm = propertyMap();
  if (pm != nullptr) {
    for (const auto& name : pm->doubleNames())
      m_customColumns.push_back({ name, CustomColumn::Double });
    for (const auto& name : pm->intNames())
      m_customColumns.push_back({ name, CustomColumn::Int });
    for (const auto& name : pm->stringNames())
      m_customColumns.push_back({ name, CustomColumn::String });
    for (const auto& name : pm->matrixNames())
      m_customColumns.push_back({ name, CustomColumn::Matrix });
  }
}

Core::Angle PropertyModel::getAngle(unsigned int angle) const
{
  if (angle >= m_angles.size())
    return Core::Angle();

  return m_angles[angle];
}

Real PropertyModel::getAngleValue(unsigned int angle) const
{
  if (m_molecule == nullptr || angle >= m_angles.size())
    return 0.0;

  auto a = m_angles[angle];
  auto atom1 = m_molecule->undoMolecule()->atom(std::get<0>(a));
  auto atom2 = m_molecule->undoMolecule()->atom(std::get<1>(a));
  auto atom3 = m_molecule->undoMolecule()->atom(std::get<2>(a));
  Vector3 a1 = atom1.position3d();
  Vector3 a2 = atom2.position3d();
  Vector3 a3 = atom3.position3d();
  return calculateAngle(a1, a2, a3);
}

Core::Dihedral PropertyModel::getTorsion(unsigned int torsion) const
{
  if (torsion >= m_torsions.size())
    return Core::Dihedral();

  return m_torsions[torsion];
}

Real PropertyModel::getTorsionValue(unsigned int torsion) const
{
  if (m_molecule == nullptr || torsion >= m_torsions.size())
    return 0.0;

  auto t = m_torsions[torsion];
  auto atom1 = m_molecule->undoMolecule()->atom(std::get<0>(t));
  auto atom2 = m_molecule->undoMolecule()->atom(std::get<1>(t));
  auto atom3 = m_molecule->undoMolecule()->atom(std::get<2>(t));
  auto atom4 = m_molecule->undoMolecule()->atom(std::get<3>(t));
  Vector3 a1 = atom1.position3d();
  Vector3 a2 = atom2.position3d();
  Vector3 a3 = atom3.position3d();
  Vector3 a4 = atom4.position3d();
  return calculateDihedral(a1, a2, a3, a4);
}

} // end namespace Avogadro
