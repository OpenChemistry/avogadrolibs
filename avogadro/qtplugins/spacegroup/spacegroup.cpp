/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "spacegroup.h"

#include <cmath>

#include <avogadro/core/avospglib.h>
#include <avogadro/core/crystaltools.h>
#include <avogadro/core/spacegroups.h>
#include <avogadro/core/unitcell.h>

#include <avogadro/qtgui/commandregistry.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>
#include <avogadro/qtgui/richtextdelegate.h>
#include <avogadro/qtgui/utilities.h>

#include <QAction>
#include <QDebug>
#include <QtWidgets/QAbstractItemView>
#include <QtWidgets/QDialogButtonBox>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QInputDialog>
#include <QtWidgets/QLayout>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QScrollBar>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QTableView>
#include <QtWidgets/QVBoxLayout>

#include <QtCore/QRegularExpression>
#include <QtCore/QSet>
#include <QtCore/QSortFilterProxyModel>
#include <QtCore/QStringList>

#include <QtGui/QFont>
#include <QtGui/QStandardItemModel>

#include <sstream>
#include <string>
#include <vector>

using Avogadro::Core::AvoSpglib;
using Avogadro::QtGui::Molecule;
using Avogadro::QtGui::RichTextDelegate;

namespace Avogadro::QtPlugins {

namespace {

// Computed data that an automatic fill would discard (it is cleared whenever
// atoms are added). Partial charges are deliberately not counted.
bool hasDerivedData(const QtGui::Molecule& molecule)
{
  return molecule.cubeCount() > 0 || molecule.meshCount() > 0 ||
         molecule.basisSet() != nullptr ||
         !molecule.vibrationFrequencies().empty();
}

// The international table number that a file reader kept because the file
// did not say which setting of the space group it uses (0 if none).
unsigned short knownInternationalNumber(const Molecule* molecule)
{
  if (molecule == nullptr)
    return 0;
  // a missing key gives a null variant, which is not an int either
  const Core::Variant value =
    molecule->data(Core::SpaceGroups::internationalNumberKey());
  if (value.type() != Core::Variant::Int)
    return 0;
  int number = value.toInt();
  return (number >= 1 && number <= 230) ? static_cast<unsigned short>(number)
                                        : 0;
}

// The space group that the options of a command name: the hallNumber or the
// spaceGroup option. Without either, @p hallNumber is 0 and the molecule has
// to know its space group already. Returns false, with @p error set, if the
// options are invalid. An invalid one is an error, not a reason to fall back
// on the space group of the molecule.
bool hallNumberFromOptions(const QVariantMap& options,
                           unsigned short& hallNumber, QString& error)
{
  hallNumber = 0;
  const bool hasHallNumber = options.contains(QStringLiteral("hallNumber"));
  const bool hasSpaceGroup = options.contains(QStringLiteral("spaceGroup"));

  if (hasHallNumber && hasSpaceGroup) {
    error = Avogadro::QtPlugins::SpaceGroup::tr(
      "Give either hallNumber or spaceGroup, not both.");
    return false;
  }

  if (hasHallNumber) {
    const QVariant value = options.value(QStringLiteral("hallNumber"));
    const int type = value.typeId();
    const bool isNumber = type == QMetaType::Int || type == QMetaType::UInt ||
                          type == QMetaType::LongLong ||
                          type == QMetaType::ULongLong ||
                          type == QMetaType::Double || type == QMetaType::Float;
    double number = isNumber ? value.toDouble() : 0.0;
    if (!isNumber || number != std::floor(number) || number < 1.0 ||
        number > Core::SpaceGroups::lastHallNumber) {
      error = Avogadro::QtPlugins::SpaceGroup::tr(
                "hallNumber must be an integer from 1 to %1.")
                .arg(Core::SpaceGroups::lastHallNumber);
      return false;
    }
    hallNumber = static_cast<unsigned short>(number);
  } else if (hasSpaceGroup) {
    const QVariant value = options.value(QStringLiteral("spaceGroup"));
    if (value.typeId() != QMetaType::QString) {
      error = Avogadro::QtPlugins::SpaceGroup::tr(
        "spaceGroup must be a space group symbol (a string).");
      return false;
    }
    const QString symbol = value.toString();
    hallNumber = Core::SpaceGroups::hallNumber(symbol.toStdString());
    if (hallNumber == 0) {
      error = Avogadro::QtPlugins::SpaceGroup::tr(
                "spaceGroup \"%1\" does not name a single space "
                "group setting; use hallNumber (1 to %2) or a "
                "symbol that includes the setting, e.g. \"F d "
                "-3 m :2\".")
                .arg(symbol)
                .arg(Core::SpaceGroups::lastHallNumber);
      return false;
    }
  }
  return true;
}

} // namespace

SpaceGroup::SpaceGroup(QObject* parent_)
  : Avogadro::QtGui::ExtensionPlugin(parent_), m_molecule(nullptr),
    m_spgTol(1e-5), m_perceiveSpaceGroupAction(new QAction(this)),
    m_reduceToPrimitiveAction(new QAction(this)),
    m_conventionalizeCellAction(new QAction(this)),
    m_symmetrizeAction(new QAction(this)),
    m_fillUnitCellAction(new QAction(this)),
    m_fillTranslationalCellAction(new QAction(this)),
    m_reduceToAsymmetricUnitAction(new QAction(this)),
    m_setToleranceAction(new QAction(this))
{
  m_perceiveSpaceGroupAction->setText(tr("Perceive Space Group…"));
  connect(m_perceiveSpaceGroupAction, &QAction::triggered, this,
          &SpaceGroup::perceiveSpaceGroup);
  m_actions.push_back(m_perceiveSpaceGroupAction);
  m_perceiveSpaceGroupAction->setProperty("menu priority", 90);

  m_reduceToPrimitiveAction->setText(tr("Reduce to Primitive"));
  connect(m_reduceToPrimitiveAction, &QAction::triggered, this,
          &SpaceGroup::reduceToPrimitive);
  m_actions.push_back(m_reduceToPrimitiveAction);
  m_reduceToPrimitiveAction->setProperty("menu priority", 80);

  m_conventionalizeCellAction->setText(tr("Conventionalize Cell"));
  connect(m_conventionalizeCellAction, &QAction::triggered, this,
          &SpaceGroup::conventionalizeCell);
  m_actions.push_back(m_conventionalizeCellAction);
  m_conventionalizeCellAction->setProperty("menu priority", 70);

  m_symmetrizeAction->setText(tr("Symmetrize"));
  connect(m_symmetrizeAction, &QAction::triggered, this,
          &SpaceGroup::symmetrize);
  m_actions.push_back(m_symmetrizeAction);
  m_symmetrizeAction->setProperty("menu priority", 60);

  m_reduceToAsymmetricUnitAction->setText(tr("Reduce to Asymmetric Unit"));
  connect(m_reduceToAsymmetricUnitAction, &QAction::triggered, this,
          &SpaceGroup::reduceToAsymmetricUnit);
  m_actions.push_back(m_reduceToAsymmetricUnitAction);
  m_reduceToAsymmetricUnitAction->setProperty("menu priority", 40);

  m_setToleranceAction->setText(tr("Set Tolerance…"));
  connect(m_setToleranceAction, &QAction::triggered, this,
          &SpaceGroup::setTolerance);
  m_actions.push_back(m_setToleranceAction);
  m_setToleranceAction->setProperty("menu priority", 0);

  // should fall next to the "Wrap Atoms to Unit Cell" action on Crystal menu
  m_fillUnitCellAction->setText(tr("Fill Unit Cell…"));
  connect(m_fillUnitCellAction, &QAction::triggered, this,
          &SpaceGroup::fillUnitCell);
  m_actions.push_back(m_fillUnitCellAction);
  m_fillUnitCellAction->setProperty("menu priority", 185);

  m_fillTranslationalCellAction->setText(tr(
    "Fill Translation Cell…", "fill the translationally unique repeat unit"));
  connect(m_fillTranslationalCellAction, &QAction::triggered, this,
          &SpaceGroup::fillTranslationalCell);
  m_actions.push_back(m_fillTranslationalCellAction);
  m_fillTranslationalCellAction->setProperty("menu priority", 184);

  updateActions();

  registerSpaceGroupCommands();
}

SpaceGroup::~SpaceGroup()
{
  qDeleteAll(m_actions);
  m_actions.clear();
}

QList<QAction*> SpaceGroup::actions() const
{
  return m_actions;
}

QStringList SpaceGroup::menuPath(QAction* action) const
{
  if (action == m_fillUnitCellAction || action == m_fillTranslationalCellAction)
    return QStringList() << tr("&Crystal");

  return QStringList() << tr("&Crystal") << tr("Space Group");
}

void SpaceGroup::registerSpaceGroupCommands()
{
  using QtGui::CommandArguments;
  using QtGui::CommandArgumentSpec;
  using QtGui::CommandSpec;

  const auto makeFillSpec = [this](const QString& name,
                                   const QString& description, bool allCopies) {
    CommandSpec spec;
    spec.name = name;
    spec.description = description;
    spec.arguments = {
      CommandArgumentSpec::integer(
        QStringLiteral("hallNumber"),
        tr("Hall space-group setting number (1 to %1; this is the Hall "
           "setting number, not the 1-230 International Tables number).")
          .arg(Core::SpaceGroups::lastHallNumber))
        .withRange(1, Core::SpaceGroups::lastHallNumber),
      CommandArgumentSpec::string(
        QStringLiteral("spaceGroup"),
        tr("Space group symbol including setting (e.g., \"F d -3 m :2\")."))
    };
    spec.handler = [this, allCopies](const CommandArguments& args) {
      const bool hasHall = args.has(QStringLiteral("hallNumber"));
      const bool hasSymbol = args.has(QStringLiteral("spaceGroup"));
      if (hasHall && hasSymbol) {
        emit commandFailed(
          tr("Give either hallNumber or spaceGroup, not both."));
        return;
      }

      unsigned short hallNumber = 0;
      if (hasHall) {
        hallNumber = static_cast<unsigned short>(
          args.integer(QStringLiteral("hallNumber")));
      } else if (hasSymbol) {
        const QString symbol = args.string(QStringLiteral("spaceGroup"));
        hallNumber = Core::SpaceGroups::hallNumber(symbol.toStdString());
        if (hallNumber == 0) {
          emit commandFailed(
            tr("spaceGroup \"%1\" does not name a single space group setting; "
               "use hallNumber (1 to %2) or a symbol that includes the "
               "setting, e.g. \"F d -3 m :2\".")
              .arg(symbol)
              .arg(Core::SpaceGroups::lastHallNumber));
          return;
        }
      }

      QString error;
      QString warning;
      if (!performFill(allCopies, FillSource::Command, hallNumber, &error,
                       &warning)) {
        emit commandFailed(error);
        return;
      }

      QVariantMap result;
      result[QStringLiteral("atomCount")] =
        static_cast<int>(m_molecule->atomCount());
      if (!warning.isEmpty())
        result[QStringLiteral("warning")] = warning;
      emit commandFinished(
        tr("Filled crystal cell (%1 atoms).").arg(m_molecule->atomCount()),
        result);
    };
    return spec;
  };

  CommandSpec fillUnitCellSpec = makeFillSpec(
    QStringLiteral("fillUnitCell"),
    tr("Fill symmetric atoms and boundary images based on the crystal space "
       "group, giving the full displayed cell."),
    true);
  commandRegistry().add(std::move(fillUnitCellSpec));

  CommandSpec fillTranslationalCellSpec = makeFillSpec(
    QStringLiteral("fillTranslationalCell"),
    tr("Fill symmetric atoms without boundary duplicates based on the crystal "
       "space group, giving the minimal repeat unit."),
    false);
  commandRegistry().add(std::move(fillTranslationalCellSpec));
}

bool SpaceGroup::handleCommand(const QString& command,
                               const QVariantMap& options)
{
  return commandRegistry().handle(command, options, m_molecule);
}

const QString SpaceGroup::toleranceToString()
{
  // Convert to scientific notation to extract mantissa and exponent
  int exponent = static_cast<int>(std::floor(std::log10(m_spgTol)));
  double mantissa = m_spgTol / std::pow(10.0, exponent);

  // UTF-8 superscript characters
  const QString superscriptDigits[] = {
    QStringLiteral("⁰"), QStringLiteral("¹"), QStringLiteral("²"),
    QStringLiteral("³"), QStringLiteral("⁴"), QStringLiteral("⁵"),
    QStringLiteral("⁶"), QStringLiteral("⁷"), QStringLiteral("⁸"),
    QStringLiteral("⁹")
  };
  const QString superscriptMinus = QStringLiteral("⁻");

  // Build the exponent string with superscripts
  QString expStr;
  int absExp = std::abs(exponent);
  if (exponent < 0)
    expStr += superscriptMinus;

  const QString digits = QString::number(absExp);
  for (const QChar& c : digits) {
    expStr += superscriptDigits[c.digitValue()];
  }

  return QStringLiteral("%1 × 10%2").arg(mantissa, 0, 'f', 1).arg(expStr);
}

const QString SpaceGroup::symbolToString(unsigned short hallNumber,
                                         bool replaceOverlines)
{
  QString symbol(Core::SpaceGroups::internationalShort(hallNumber));

  // Replace -N notation with N̅ (number with combining overline U+0305)
  // for rotoinversion axes in Hermann-Mauguin symbols
  if (replaceOverlines) {
    QString htmlOverline(
      "<span style=\"text-decoration: overline;\">%1</span>");
    symbol.replace(QStringLiteral("-1"), htmlOverline.arg(QStringLiteral("1")));
    symbol.replace(QStringLiteral("-2"), htmlOverline.arg(QStringLiteral("2")));
    symbol.replace(QStringLiteral("-3"), htmlOverline.arg(QStringLiteral("3")));
    symbol.replace(QStringLiteral("-4"), htmlOverline.arg(QStringLiteral("4")));
    symbol.replace(QStringLiteral("-6"), htmlOverline.arg(QStringLiteral("6")));
  }

  // Replace screw axis notation with subscripts
  // e.g., "21" -> "2₁", "42" -> "4₂", etc.
  // Unicode subscript digits: ₁=U+2081, ₂=U+2082, ₃=U+2083, ₄=U+2084, ₅=U+2085
  symbol.replace(QStringLiteral("2_1"), QStringLiteral("2₁"));
  symbol.replace(QStringLiteral("3_1"), QStringLiteral("3₁"));
  symbol.replace(QStringLiteral("3_2"), QStringLiteral("3₂"));
  symbol.replace(QStringLiteral("4_1"), QStringLiteral("4₁"));
  symbol.replace(QStringLiteral("4_2"), QStringLiteral("4₂"));
  symbol.replace(QStringLiteral("4_3"), QStringLiteral("4₃"));
  symbol.replace(QStringLiteral("6_1"), QStringLiteral("6₁"));
  symbol.replace(QStringLiteral("6_2"), QStringLiteral("6₂"));
  symbol.replace(QStringLiteral("6_3"), QStringLiteral("6₃"));
  symbol.replace(QStringLiteral("6_4"), QStringLiteral("6₄"));
  symbol.replace(QStringLiteral("6_5"), QStringLiteral("6₅"));

  return symbol;
}

const QString SpaceGroup::hallSymbolToString(unsigned short hallNumber)
{
  // Format a Hall symbol like "-P 2yc" with proper super/subscripts and
  // overlines
  QString symbol(Core::SpaceGroups::hallSymbol(hallNumber));
  QString newSymbol;

  // Superscript characters for axis directions
  const QSet<QChar> superscriptChars = { 'x', 'y', 'z' };

  // HTML template for overline
  QString htmlOverline("<span style=\"text-decoration: overline;\">%1</span>");

  // Split by spaces and process each token
  const QStringList tokens = symbol.split(' ');
  bool firstToken = true;

  for (const QString& token : tokens) {
    if (!firstToken)
      newSymbol += ' ';
    firstToken = false;

    // Parenthesized tokens like "(0 0 1)" are output as-is
    if (token.startsWith('(')) {
      newSymbol += token;
      continue;
    }

    QString mainPart;
    QString superPart;
    QString subPart;
    QString tailPart; // For *, ″ (from =), etc. that don't get subscripted
    bool pastMain = false;

    for (int i = 0; i < token.length(); ++i) {
      QChar c = token[i];

      // "-" means overline on the next character
      if (c == '-' && i + 1 < token.length()) {
        QChar next = token[i + 1];
        mainPart += htmlOverline.arg(next);
        ++i; // Skip the next character since we processed it
        pastMain = true;
        continue;
      }

      if (!pastMain) {
        // This is the main rotation/lattice symbol - keep as-is
        mainPart += c;
        pastMain = true;
      } else {
        // Past the main symbol: x/y/z → superscript, others → subscript
        if (superscriptChars.contains(c)) {
          superPart += c;
        } else if (c == '*' || c == ')') {
          tailPart += c;
        } else if (c == '=') {
          // Double-prime character
          tailPart += QStringLiteral("″");
        } else {
          subPart += c;
        }
      }
    }

    // Build the token: main + superscripts + grouped subscript + tail
    newSymbol += mainPart;
    if (!superPart.isEmpty()) {
      newSymbol +=
        QStringLiteral("<sup>") + superPart + QStringLiteral("</sup>");
    }
    if (!subPart.isEmpty()) {
      newSymbol += QStringLiteral("<sub>") + subPart + QStringLiteral("</sub>");
    }
    newSymbol += tailPart;
  }

  return newSymbol;
}

void SpaceGroup::fillHeuristic()
{
  // Don't re-fill when we just performed a reduce/conventionalize/symmetrize
  if (m_blockFillHeuristic)
    return;

  // add a heuristic to completely fill the cell if it's a solid
  // (vs. a molecule) — skip if the cell was already filled
  // A file that arrives with computed data (grids, surfaces, orbitals,
  // vibrations) describes the cell as it was calculated, and filling the cell
  // would discard that data, so leave it alone.
  if (m_molecule != nullptr && m_molecule->unitCell() &&
      !hasDerivedData(*m_molecule)) {
    // check if there's carbon and hydrogen atoms and at least 5 total atoms
    bool hasCarbon = false;
    bool hasHydrogen = false;

    for (unsigned int i = 0; i < m_molecule->atomCount(); ++i) {
      if (m_molecule->atom(i).atomicNumber() == 6)
        hasCarbon = true;
      else if (m_molecule->atom(i).atomicNumber() == 1)
        hasHydrogen = true;

      if (hasCarbon && hasHydrogen)
        break;
    }

    if (m_molecule->atomCount() <= 250 &&
        (m_molecule->atomCount() <= 5 || !(hasCarbon && hasHydrogen))) {
      performFill(true, FillSource::Heuristic);
    }
  }
}

void SpaceGroup::setMolecule(QtGui::Molecule* mol)
{
  if (m_molecule == mol)
    return;

  if (m_molecule)
    m_molecule->disconnect(this);

  m_molecule = mol;

  if (m_molecule)
    connect(m_molecule, &QtGui::Molecule::changed, this,
            &SpaceGroup::moleculeChanged);

  updateActions();

  // possibly fill the cell
  fillHeuristic();
}

void SpaceGroup::moleculeChanged(unsigned int c)
{
  Q_ASSERT(m_molecule == qobject_cast<Molecule*>(sender()));

  auto changes = static_cast<Molecule::MoleculeChanges>(c);

  if (changes & Molecule::UnitCell) {
    if (changes & Molecule::Added || changes & Molecule::Removed)
      updateActions();

    // Only fill when a new crystal is imported (not on every modification)
    if (changes & Molecule::NewCrystal)
      fillHeuristic();
  }
}

void SpaceGroup::updateActions()
{
  // Disable everything for nullptr molecules.
  if (!m_molecule) {
    foreach (QAction* action, m_actions)
      action->setEnabled(false);
    return;
  }

  if (m_molecule->unitCell()) {
    foreach (QAction* action, m_actions)
      action->setEnabled(true);

  } else {
    foreach (QAction* action, m_actions)
      action->setEnabled(false);
  }
}

void SpaceGroup::perceiveSpaceGroup()
{
  // only do this if we don't have a Hall number set
  if (m_molecule == nullptr)
    return;

  if (m_molecule->hallNumber() != 0) {
    // Ask if the user wants to overwrite the current space group
    std::string hallSymbol =
      Core::SpaceGroups::hallSymbol(m_molecule->hallNumber());

    QMessageBox::StandardButton reply;
    reply = QMessageBox::question(nullptr, tr("Perceive Space Group"),
                                  tr("The space group is already set to: %1.\n"
                                     "Would you like to overwrite it?")
                                    .arg(hallSymbol.c_str()),
                                  QMessageBox::Yes | QMessageBox::No);
    if (reply == QMessageBox::No)
      return;
  }

  unsigned short hallNumber = AvoSpglib::getHallNumber(*m_molecule, m_spgTol);
  unsigned short intNum = Core::SpaceGroups::internationalNumber(hallNumber);
  std::string hallSymbol = Core::SpaceGroups::hallSymbol(hallNumber);
  QString intShort = symbolToString(hallNumber);

  // Success!
  if (hallNumber != 0) {
    // Let's make the message
    QString message = tr("Space group perception succeeded:\n"
                         "Tolerance: %1  Å\n"
                         "Space Group: %2\n"
                         "Hall symbol: %3\n"
                         "International symbol: %4")
                        .arg(toleranceToString())
                        .arg(intNum)
                        .arg(hallSymbol.c_str())
                        .arg(intShort);

    // Now let's make the Message Box
    QMessageBox::information(nullptr, tr("Perceive Space Group"), message);
  }
  // Failure
  else {
    // Ask if the user wants to try again with a different tolerance
    QMessageBox::StandardButton reply;
    reply = QMessageBox::question(nullptr, tr("Failure"),
                                  tr("Space group perception failed.\n"
                                     "Would you like to try again with a "
                                     "different tolerance?"),
                                  QMessageBox::Yes | QMessageBox::No);
    if (reply == QMessageBox::Yes) {
      setTolerance();
      perceiveSpaceGroup(); // Recursion!
    }
  }
}

void SpaceGroup::reduceToPrimitive()
{
  // Confirm the tolerance
  QMessageBox::StandardButton reply;
  reply = QMessageBox::question(nullptr, tr("Primitive Reduction"),
                                tr("The tolerance is currently set to: %1.\n"
                                   "Proceed with this tolerance?")
                                  .arg(toleranceToString()),
                                QMessageBox::Yes | QMessageBox::No);
  if (reply == QMessageBox::No)
    setTolerance();

  // Primitive reduction (with boundary copies in the same undo step)
  m_blockFillHeuristic = true;
  bool success =
    m_molecule->undoMolecule()->reduceCellToPrimitive(m_spgTol, 0.25);
  m_blockFillHeuristic = false;

  if (!success) {
    // Print an error message.
    QMessageBox retMsgBox;
    retMsgBox.setText(tr("Primitive reduction failed.\n"
                         "Please check your crystal and try again "
                         "with a different tolerance."));
    retMsgBox.exec();
  }
}

void SpaceGroup::conventionalizeCell()
{
  // Confirm the tolerance
  QMessageBox::StandardButton reply;
  reply = QMessageBox::question(nullptr, tr("Conventionalize Cell"),
                                tr("The tolerance is currently set to: %1.\n"
                                   "Proceed with this tolerance?")
                                  .arg(toleranceToString()),
                                QMessageBox::Yes | QMessageBox::No);
  if (reply == QMessageBox::No)
    setTolerance();

  // Conventionalize the cell (with boundary copies in the same undo step)
  m_blockFillHeuristic = true;
  bool success =
    m_molecule->undoMolecule()->conventionalizeCell(m_spgTol, 0.25);
  m_blockFillHeuristic = false;

  if (!success) {
    // Print an error message.
    QMessageBox retMsgBox;
    retMsgBox.setText(tr("Conventionalize cell failed.\n"
                         "Please check your crystal and try again "
                         "with a different tolerance."));
    retMsgBox.exec();
  }
}

void SpaceGroup::symmetrize()
{
  // Confirm the tolerance
  QMessageBox::StandardButton reply;
  reply = QMessageBox::question(nullptr, tr("Symmetrize Cell"),
                                tr("The tolerance is currently set to: %1.\n"
                                   "Proceed with this tolerance?")
                                  .arg(toleranceToString()),
                                QMessageBox::Yes | QMessageBox::No);
  if (reply == QMessageBox::No)
    setTolerance();

  m_blockFillHeuristic = true;
  bool success = m_molecule->undoMolecule()->symmetrizeCell(m_spgTol, 0.25);
  m_blockFillHeuristic = false;

  if (!success) {
    // Print an error message.
    QMessageBox retMsgBox;
    retMsgBox.setText(tr("Symmetrization failed.\n"
                         "Please check your crystal and try again "
                         "with a different tolerance."));
    retMsgBox.exec();
  }
}

bool SpaceGroup::performFill(bool allCopies, FillSource source,
                             unsigned short requestedHall,
                             QString* errorMessage, QString* warningMessage)
{
  if (m_molecule == nullptr)
    return false;

  if (!m_molecule->unitCell()) {
    if (errorMessage)
      *errorMessage = tr("The molecule has no unit cell.");
    return false;
  }

  // Only a menu action, or an automatic fill with a user to answer, may ask
  // questions; a command never does.
  const bool mayPrompt =
    source == FillSource::Menu ||
    (source == FillSource::Heuristic && !QtGui::Utilities::dialogsSkipped());

  // A file whose symmetry operations match no table entry keeps them instead
  // of a Hall number: use them, without asking, for every source. Their
  // setting is exactly the file's, so there is nothing to conventionalize.
  if (requestedHall == 0 && m_molecule->hallNumber() == 0) {
    const std::vector<std::string> operations =
      Core::SpaceGroups::storedOperations(*m_molecule);
    if (!operations.empty()) {
      // 0.25 indicates the distance in A that two atoms must be apart
      if (m_molecule->undoMolecule()->fillUnitCellFromOperations(
            operations, 0.25, allCopies))
        return true;
      if (errorMessage)
        *errorMessage = tr("The symmetry operations of the file could not be "
                           "applied.");
      return false;
    }
  }

  // an explicit request wins over what the molecule knows
  unsigned short hallNumber =
    requestedHall != 0 ? requestedHall : m_molecule->hallNumber();

  if (hallNumber == 0) {
    if (!mayPrompt) {
      // A command is told what it left out; an automatic fill just does not
      // happen.
      if (source == FillSource::Command) {
        if (errorMessage)
          *errorMessage = tr("The space group of the molecule is not known: "
                             "give the hallNumber (1 to %1) or spaceGroup "
                             "parameter.")
                            .arg(Core::SpaceGroups::lastHallNumber);
      } else {
        qDebug() << "SpaceGroup: not filling the unit cell, the space group "
                    "is unknown and dialogs are skipped.";
      }
      return false;
    }

    // If it's not set, ask the user to select a space group. If the file
    // gave the number, only its settings are listed first.
    hallNumber = selectSpaceGroup(knownInternationalNumber(m_molecule));
  }
  // If the hall number is zero, the user canceled
  if (hallNumber == 0)
    return false;

  if (!checkPrimitiveCell(hallNumber, mayPrompt, source, warningMessage))
    return false;

  // allCopies fills all copies, including edges and corners
  // 0.25 indicates the distance in A that two atoms must be apart
  return m_molecule->undoMolecule()->fillUnitCell(hallNumber, 0.25, allCopies);
}

void SpaceGroup::fillUnitCell()
{
  if (m_molecule)
    performFill(true, FillSource::Menu);
}

void SpaceGroup::fillTranslationalCell()
{
  if (m_molecule)
    performFill(false, FillSource::Menu);
}

void SpaceGroup::reduceToAsymmetricUnit()
{
  // A file whose symmetry operations match no table entry keeps them: offer
  // to reduce with them, as the perceived space group may be another setting.
  const std::vector<std::string> operations =
    Core::SpaceGroups::storedOperations(*m_molecule);
  if (!operations.empty()) {
    QString name = QString::fromStdString(
      m_molecule->data(Core::SpaceGroups::fileNameKey()).toString());
    QString question =
      name.isEmpty()
        ? tr("Reduce to the asymmetric unit with the symmetry operations "
             "of the file?")
        : tr("Reduce to the asymmetric unit with the symmetry operations "
             "of the file (%1)?")
            .arg(name);
    QMessageBox::StandardButton answer =
      QMessageBox::question(nullptr, tr("Reduce to Asymmetric Unit"), question,
                            QMessageBox::Yes | QMessageBox::No);
    if (answer == QMessageBox::Yes) {
      m_molecule->undoMolecule()->reduceCellToAsymmetricUnitFromOperations(
        operations, m_spgTol);
      return;
    }
  }

  // Let's gather some information about the space group first
  unsigned short hallNumber = AvoSpglib::getHallNumber(*m_molecule, m_spgTol);
  unsigned short intNum = Core::SpaceGroups::internationalNumber(hallNumber);
  std::string hallSymbol = Core::SpaceGroups::hallSymbol(hallNumber);
  QString intShort = symbolToString(hallNumber);

  // Ask the user if he/she wants to use this space group
  QString message =
    tr("With a tolerance of %1  Å, "
       "the space group information was perceived to be the following:\n"
       "International number: %2\n"
       "Hall symbol: %3\n"
       "International symbol: %4\n\n"
       "Proceed with this space group?")
      .arg(toleranceToString())
      .arg(intNum)
      .arg(hallSymbol.c_str())
      .arg(intShort);
  QMessageBox::StandardButton reply;
  reply = QMessageBox::question(nullptr, tr("Reduce to Asymmetric Unit"),
                                message, QMessageBox::Yes | QMessageBox::No);

  // If the user does not want to use the perceived space group,
  // let the user set it.
  if (reply == QMessageBox::No)
    hallNumber = selectSpaceGroup();

  // If 0 was set, that means the user canceled
  if (hallNumber == 0)
    return;

  // Perform the operation!
  m_molecule->undoMolecule()->reduceCellToAsymmetricUnit(hallNumber, m_spgTol);
}

void SpaceGroup::setTolerance()
{
  bool ok;
  double tol = QInputDialog::getDouble(nullptr,
                                       tr("Avogadro2"),              // title
                                       tr("Select tolerance in Å:"), // label
                                       m_spgTol,                     // initial
                                       1e-5,                         // min
                                       0.5,                          // max
                                       5,                            // decimals
                                       &ok);
  if (!ok)
    return;

  m_spgTol = tol;
}

const QString SpaceGroup::crystalSystem(unsigned short hallNumber)
{
  auto cs = Core::SpaceGroups::crystalSystem(hallNumber);
  switch (cs) {
    case Core::Triclinic:
      return tr("Triclinic");
    case Core::Monoclinic:
      return tr("Monoclinic");
    case Core::Orthorhombic:
      return tr("Orthorhombic");
    case Core::Tetragonal:
      return tr("Tetragonal");
    case Core::Trigonal:
      return tr("Trigonal");
    case Core::Rhombohedral:
      return tr("Rhombohedral");
    case Core::Hexagonal:
      return tr("Hexagonal");
    case Core::Cubic:
      return tr("Cubic");
    default:
      return tr("Unknown");
  }
}

bool SpaceGroup::checkPrimitiveCell(unsigned short hallNumber, bool mayPrompt,
                                    FillSource source, QString* warningMessage)
{
  // Check if the cell appears to be primitive but the space group expects
  // a centered cell. This can cause unexpected atom duplication.
  std::string hallSymbol = Core::SpaceGroups::hallSymbol(hallNumber);
  if (!hallSymbol.empty()) {
    // Centered lattices (F, I, A, B, C) expect a conventional cell. Whether
    // the angles look wrong depends on the crystal system.
    Core::UnitCell* uc = m_molecule->unitCell();
    if (uc) {
      const bool nonConventionalAngles =
        Core::SpaceGroups::cellLooksPrimitive(hallNumber, *uc);

      if (nonConventionalAngles) {
        if (!mayPrompt) {
          // Nobody to ask. A command asked for this space group, so use it
          // on the cell as it is (the answer "No" below). An automatic fill
          // does nothing rather than add atoms that may be wrong.
          const bool proceed = source == FillSource::Command;
          if (proceed && warningMessage != nullptr) {
            *warningMessage =
              tr("The unit cell appears to be primitive, but space group %1 "
                 "expects a centered conventional cell; filled without "
                 "conventionalizing.")
                .arg(hallSymbol.c_str());
          }
          qWarning() << "SpaceGroup: the cell looks primitive but space "
                        "group"
                     << hallSymbol.c_str() << "is centered;"
                     << (proceed ? "filling without conventionalizing."
                                 : "not filling automatically.");
          return proceed;
        }

        QMessageBox::StandardButton reply;
        reply = QMessageBox::warning(
          nullptr, tr("Primitive Cell Detected"),
          tr("The current unit cell appears to be a primitive cell "
             "(non-90° angles), but the space group %1 expects a "
             "centered conventional cell.\n\n"
             "Filling the unit cell may create unexpected duplicate atoms.\n\n"
             "Would you like to create a conventional cell first?")
            .arg(hallSymbol.c_str()),
          QMessageBox::Yes | QMessageBox::No | QMessageBox::Cancel);

        if (reply == QMessageBox::Cancel)
          return false;
        if (reply == QMessageBox::Yes) {
          // Conventionalize first, then fill
          if (!m_molecule->undoMolecule()->conventionalizeCell(m_spgTol)) {
            QMessageBox::warning(nullptr, tr("Error"),
                                 tr("Failed to conventionalize the cell."));
            return false;
          }
        }
        // If No, continue with fill anyway (user's choice)
      }
    }
  }
  return true;
}

unsigned short SpaceGroup::selectSpaceGroup(unsigned short internationalNumber)
{
  QStandardItemModel spacegroups;
  QStringList modelHeader;
  modelHeader << tr("International") << tr("Hall") << tr("Hermann-Mauguin")
              << tr("Crystal System");
  spacegroups.setHorizontalHeaderLabels(modelHeader);
  for (unsigned short i = 1; i <= 530; ++i) {
    QList<QStandardItem*> row;
    // Use setData with int type so the column sorts numerically
    auto* intItem = new QStandardItem();
    intItem->setData(Core::SpaceGroups::internationalNumber(i),
                     Qt::DisplayRole);
    intItem->setEditable(false);
    intItem->setTextAlignment(Qt::AlignCenter);
    auto* hallItem = new QStandardItem(hallSymbolToString(i));
    hallItem->setEditable(false);
    hallItem->setTextAlignment(Qt::AlignCenter);
    // true = replace the overlines with HTML
    auto* hmItem = new QStandardItem(symbolToString(i, true));
    hmItem->setEditable(false);
    hmItem->setTextAlignment(Qt::AlignCenter);
    auto* csItem = new QStandardItem(crystalSystem(i));
    csItem->setEditable(false);
    csItem->setTextAlignment(Qt::AlignCenter);
    row << intItem << hallItem << hmItem << csItem;
    spacegroups.appendRow(row);
  }

  // Create a proxy model for filtering
  QSortFilterProxyModel proxyModel;
  proxyModel.setSourceModel(&spacegroups);
  proxyModel.setFilterCaseSensitivity(Qt::CaseInsensitive);
  proxyModel.setFilterKeyColumn(-1); // Search all columns

  QDialog dialog;
  dialog.setLayout(new QVBoxLayout);
  dialog.setWindowTitle(tr("Select Space Group"));

  // Add search box
  auto* searchBox = new QLineEdit;
  searchBox->setClearButtonEnabled(true);

  // Pre-filter by crystal system based on unit cell parameters, unless the
  // file already told us the international number
  if (internationalNumber != 0) {
    searchBox->setText(QString::number(internationalNumber));
  } else if (m_molecule && m_molecule->unitCell()) {
    Core::UnitCell* uc = m_molecule->unitCell();
    double a = uc->a();
    double b = uc->b();
    double c = uc->c();
    double alpha = uc->alpha() * 180.0 / M_PI;
    double beta = uc->beta() * 180.0 / M_PI;
    double gamma = uc->gamma() * 180.0 / M_PI;
    double angTol = 1.0;  // degrees
    double lenTol = 0.01; // fractional

    bool eq_ab = std::abs(a - b) < lenTol * a;
    bool eq_bc = std::abs(b - c) < lenTol * b;
    bool eq_abc = eq_ab && eq_bc;
    bool a90 = std::abs(alpha - 90.0) < angTol;
    bool b90 = std::abs(beta - 90.0) < angTol;
    bool g90 = std::abs(gamma - 90.0) < angTol;
    bool g120 = std::abs(gamma - 120.0) < angTol;
    bool eq_angles =
      std::abs(alpha - beta) < angTol && std::abs(beta - gamma) < angTol;

    if (eq_abc && a90 && b90 && g90)
      searchBox->setText(tr("Cubic"));
    else if (eq_ab && a90 && b90 && g120)
      searchBox->setText(tr("Hexagonal"));
    else if (eq_ab && a90 && b90 && g90)
      searchBox->setText(tr("Tetragonal"));
    else if (eq_abc && eq_angles && !a90)
      searchBox->setText(tr("Rhombohedral"));
    else if (a90 && b90 && g90)
      searchBox->setText(tr("Orthorhombic"));
    else if ((a90 && g90 && !b90) || (a90 && b90 && !g90) ||
             (!a90 && b90 && g90))
      searchBox->setText(tr("Monoclinic"));
  }

  dialog.layout()->addWidget(searchBox);

  auto* view = new QTableView;

  // Rich text delegate for symbol
  auto* symbolDelegate = new RichTextDelegate(this);
  view->setItemDelegateForColumn(1, symbolDelegate);
  view->setItemDelegateForColumn(2, symbolDelegate);

  QFont font = view->font();
  font.setPointSize(font.pointSize() + 1);
  view->setFont(font);
  view->setAlternatingRowColors(true);
  view->setSelectionBehavior(QAbstractItemView::SelectRows);
  view->setSelectionMode(QAbstractItemView::SingleSelection);
  view->setCornerButtonEnabled(false);
  view->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
  view->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
  view->verticalHeader()->hide();
  view->setModel(&proxyModel);
  view->setSortingEnabled(true);
  view->sortByColumn(0, Qt::AscendingOrder);
  view->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
  dialog.layout()->addWidget(view);
  view->resizeColumnsToContents();
  view->resizeRowsToContents();
  view->setMinimumWidth(view->horizontalHeader()->length() +
                        view->verticalScrollBar()->sizeHint().width());

  // Connect search box to filter: once the user types, any column matches
  QObject::connect(searchBox, &QLineEdit::textChanged, &proxyModel,
                   [&proxyModel](const QString& text) {
                     proxyModel.setFilterKeyColumn(-1);
                     proxyModel.setFilterFixedString(text);
                   });
  // Apply the pre-populated filter
  if (internationalNumber != 0) {
    // exactly this number in the first column: "74" is not "174"
    proxyModel.setFilterKeyColumn(0);
    proxyModel.setFilterRegularExpression(QRegularExpression(
      QStringLiteral("^%1$").arg(QString::number(internationalNumber))));
  } else {
    proxyModel.setFilterFixedString(searchBox->text());
  }
  if (proxyModel.rowCount() > 0)
    view->selectRow(0);

  connect(view, &QAbstractItemView::activated, &dialog, &QDialog::accept);
  auto* buttons =
    new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
  connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
  connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
  dialog.layout()->addWidget(buttons);
  if (dialog.exec() != QDialog::Accepted)
    return 0;

  // Map the proxy index back to the source model to get the hall number
  QModelIndex proxyIndex = view->currentIndex();
  QModelIndex sourceIndex = proxyModel.mapToSource(proxyIndex);
  return sourceIndex.row() + 1;
}

} // namespace Avogadro::QtPlugins
