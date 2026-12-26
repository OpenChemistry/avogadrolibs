/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "interfacescript.h"

#include <avogadro/core/coordinateblockgenerator.h>
#include <avogadro/core/hiddenatoms.h>
#include <avogadro/core/molecule.h>

#include <avogadro/io/fileformat.h>
#include <avogadro/io/fileformatmanager.h>

#include <avogadro/qtgui/colortheme.h>
#include <avogadro/qtgui/gaussiansetconcurrent.h>
#include <avogadro/qtgui/generichighlighter.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/pythonscript.h>
#include <avogadro/qtgui/rwmolecule.h>
#include <avogadro/qtgui/slatersetconcurrent.h>

#include <QtCore/QDebug>
#include <QtCore/QFile>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QMutex>
#include <QtCore/QSet>

#include <QtGui/QColor>
#include <QtGui/QFontDatabase>

#include <QtWidgets/QMessageBox>

#include <map>
#include <string>
#include <unordered_map>

namespace Avogadro::QtGui {

using QtGui::GenericHighlighter;
using QtGui::PythonScript;

// Serialize a 4x4 matrix as nested rows, matching what CjsonFormat writes for
// a Variant::Matrix, so a script sees one shape whether the CJSON came from a
// file or from the live camera.
static QJsonArray matrixToJson(const Matrix4f& matrix)
{
  QJsonArray rows;
  for (int i = 0; i < 4; ++i) {
    QJsonArray row;
    for (int j = 0; j < 4; ++j)
      row.append(static_cast<double>(matrix(i, j)));
    rows.append(row);
  }
  return rows;
}

// Strip any leading non-JSON output (e.g. deprecation warnings printed to
// stdout by third-party libraries). Find the first '{' or '['.
static void stripLeadingNonJson(QByteArray& data)
{
  qsizetype jsonObj = data.indexOf('{');
  qsizetype jsonArr = data.indexOf('[');
  qsizetype jsonStart = (jsonObj < 0)   ? jsonArr
                        : (jsonArr < 0) ? jsonObj
                                        : qMin(jsonObj, jsonArr);
  if (jsonStart > 0) {
    if (!qEnvironmentVariableIsEmpty("AVO_PYTHON_SCRIPT_DEBUG")) {
      qDebug() << "InterfaceScript: stripping leading non-JSON output:\n"
               << data.left(jsonStart);
    }
    data = data.mid(jsonStart);
  }
}

// True the first time @p key is added to @p seen. The sets are shared by every
// InterfaceScript, which may live on different threads.
static bool firstTimeSeen(QSet<QString>& seen, const QString& key)
{
  static QMutex mutex;
  QMutexLocker locker(&mutex);
  if (seen.contains(key))
    return false;
  seen.insert(key);
  return true;
}

InterfaceScript::InterfaceScript(const QString& scriptFilePath_,
                                 QObject* parent_)
  : QObject(parent_), m_interpreter(new PythonScript(scriptFilePath_, this)),
    m_moleculeExtension(QStringLiteral("Unknown"))
{
}

InterfaceScript::InterfaceScript(QObject* parent_)
  : QObject(parent_), m_interpreter(new PythonScript(this)),
    m_moleculeExtension(QStringLiteral("Unknown"))
{
}

InterfaceScript::~InterfaceScript() {}

bool InterfaceScript::debug() const
{
  return m_interpreter->debug();
}

QJsonObject InterfaceScript::options() const
{
  m_errors.clear();
  if (!m_optionsLoaded) {
    qDeleteAll(m_highlightStyles.values());
    m_highlightStyles.clear();

    // Retrieve/set options
    QByteArray json = m_interpreter->execute(
      QStringList() << QStringLiteral("--print-options"));

    if (m_interpreter->hasErrors()) {
      m_errors << m_interpreter->errorList();
      return m_options;
    }

    QJsonDocument doc;
    if (!parseJson(json, doc))
      return m_options;

    if (!doc.isObject()) {
      m_errors << tr("script --print-options output must be an JSON object "
                     "at top level. Received:\n%1")
                    .arg(json.constData());
      return m_options;
    }

    m_options = doc.object();
    m_optionsLoaded = true;

    if (m_options.contains(QStringLiteral("highlightStyles")) &&
        m_options.value(QStringLiteral("highlightStyles")).isArray()) {
      // Deprecated: only packages supply highlight styles now (declared in
      // pyproject.toml); --print-options is a single-file script mechanism.
      static QSet<QString> warnedScripts;
      const QString scriptPath(scriptFilePath());
      if (firstTimeSeen(warnedScripts, scriptPath)) {
        qWarning() << "Supplying highlightStyles through --print-options is "
                      "deprecated; packages should declare them with "
                      "highlight-styles in pyproject.toml. Script:"
                   << scriptPath;
      }
      if (!parseHighlightStyles(
            m_options.value(QStringLiteral("highlightStyles")).toArray())) {
        qDebug() << "Failed to parse highlighting styles.";
      }
    }
  }

  // Check if the generator needs to read a molecule.
  m_moleculeExtension = QLatin1String("cjson");
  if (m_options.contains(QStringLiteral("inputMoleculeFormat")) &&
      m_options[QStringLiteral("inputMoleculeFormat")].isString()) {
    m_moleculeExtension =
      m_options[QStringLiteral("inputMoleculeFormat")].toString();
  }

  return m_options;
}

QString InterfaceScript::displayName() const
{
  m_errors.clear();
  if (m_displayName.isEmpty()) {
    if (m_interpreter->isPackageMode()) {
      m_displayName = m_interpreter->packageDisplayName().trimmed();
      if (m_displayName.isEmpty())
        m_displayName = m_interpreter->packageIdentifier().trimmed();
    } else {
      m_displayName = QString(m_interpreter->execute(
        QStringList() << QStringLiteral("--display-name")));
      m_errors << m_interpreter->errorList();
      m_displayName = m_displayName.trimmed();
    }
  }

  return m_displayName;
}

void InterfaceScript::setDisplayName(const QString& name)
{
  m_displayName = name.trimmed();
}

QString InterfaceScript::menuPath() const
{
  m_errors.clear();
  if (m_menuPath.isEmpty()) {
    m_menuPath = QString(
      m_interpreter->execute(QStringList() << QStringLiteral("--menu-path")));
    m_errors << m_interpreter->errorList();
    m_menuPath = m_menuPath.trimmed();
  }

  return m_menuPath;
}

QString InterfaceScript::scriptFilePath() const
{
  return m_interpreter->scriptFilePath();
}

void InterfaceScript::setScriptFilePath(const QString& scriptFile)
{
  reset();
  m_interpreter->setScriptFilePath(scriptFile);
}

void InterfaceScript::setOptionsJson(const QJsonObject& opts)
{
  m_options = opts;
  m_optionsLoaded = true;

  // Same default as options() applies when the key is absent.
  m_moleculeExtension = QLatin1String("cjson");
  if (m_options.contains(QStringLiteral("inputMoleculeFormat")) &&
      m_options[QStringLiteral("inputMoleculeFormat")].isString()) {
    m_moleculeExtension =
      m_options[QStringLiteral("inputMoleculeFormat")].toString();
  }

  // The caller's styles replace any parsed earlier.
  qDeleteAll(m_highlightStyles.values());
  m_highlightStyles.clear();
  if (m_options.contains(QStringLiteral("highlightStyles")) &&
      m_options.value(QStringLiteral("highlightStyles")).isArray()) {
    if (!parseHighlightStyles(
          m_options.value(QStringLiteral("highlightStyles")).toArray())) {
      qDebug() << "Failed to parse highlighting styles.";
    }
  }
}

void InterfaceScript::reset()
{
  m_interpreter->setDefaultPythonInterpreter();
  m_interpreter->setScriptFilePath(QString());
  m_moleculeExtension = QLatin1String("Unknown");
  m_displayName = QString();
  m_options = QJsonObject();
  m_optionsLoaded = false;
  m_warnings.clear();
  m_errors.clear();
  m_filenames.clear();
  m_mainFileName.clear();
  m_files.clear();
  qDeleteAll(m_fileHighlighters.values());
  m_fileHighlighters.clear();
  qDeleteAll(m_highlightStyles.values());
  m_highlightStyles.clear();
}

void InterfaceScript::setCamera(const Matrix4f& modelView,
                                const Matrix4f& projection)
{
  m_modelView = modelView;
  m_projection = projection;
  m_hasCamera = true;
}

void InterfaceScript::insertCamera(QJsonObject& cjson) const
{
  if (!m_hasCamera)
    return;

  // Overwrite rather than merge: the molecule may carry matrices from the file
  // it was read from, and the live camera is what the user is looking at.
  QJsonObject properties = cjson.value(QStringLiteral("properties")).toObject();
  properties.insert(QStringLiteral("modelView"), matrixToJson(m_modelView));
  properties.insert(QStringLiteral("projection"), matrixToJson(m_projection));
  cjson.insert(QStringLiteral("properties"), properties);
}

bool InterfaceScript::includesHiddenAtoms() const
{
  return m_options.value(QStringLiteral("hiddenAtoms")).toString() ==
         QLatin1String("include");
}

bool InterfaceScript::includesPeriodicImages() const
{
  return m_options.value(QStringLiteral("periodicImages")).toString() ==
         QLatin1String("include");
}

const Core::Molecule* InterfaceScript::visibleMolecule(
  const Core::Molecule& mol, Core::Molecule& copy, bool skipIfNoMolecule)
{
  m_visibleMap.clear();
  m_fullAtomCount = 0;

  // The options say whether the script wants the hidden atoms, and whether it
  // is sent a molecule at all.
  if (!m_optionsLoaded)
    options();

  if ((skipIfNoMolecule && m_moleculeExtension == QLatin1String("None")) ||
      includesHiddenAtoms() || !Core::hasHiddenAtoms(mol))
    return &mol;

  copy = Core::moleculeWithoutHiddenAtoms(mol, &m_visibleMap);
  if (copy.atomCount() == 0) {
    m_visibleMap.clear();
    m_errors << tr("Every atom is on a hidden layer, so there is nothing to "
                   "send to the script. Show a layer and try again.");
    return nullptr;
  }
  m_fullAtomCount = mol.atomCount();
  return &copy;
}

bool InterfaceScript::originalAtomIndex(double visibleIndex, Index fullCount,
                                        Index& original) const
{
  // Rejects negatives, NaN and anything beyond the range of an Index
  if (!(visibleIndex >= 0.0) || visibleIndex >= 4294967296.0)
    return false;
  auto index = static_cast<Index>(visibleIndex);
  if (!m_visibleMap.empty()) {
    if (index >= m_visibleMap.size())
      return false;
    index = m_visibleMap[index];
  }
  if (index >= fullCount)
    return false;
  original = index;
  return true;
}

bool InterfaceScript::applyVisiblePositions(const Core::Molecule& returned,
                                            QtGui::Molecule* guiMol)
{
  if (guiMol == nullptr || guiMol->atomCount() != m_fullAtomCount) {
    m_errors << tr("The molecule changed while the script was running, so "
                   "its result was not applied.");
    return false;
  }
  bool matches = returned.atomCount() == m_visibleMap.size();
  for (Index i = 0; matches && i < returned.atomCount(); ++i)
    matches = returned.atomicNumber(i) == guiMol->atomicNumber(m_visibleMap[i]);
  if (!matches) {
    m_errors << tr("The script changed the number of atoms while some atoms "
                   "were hidden, so its result was not applied. Show all "
                   "layers and run the command again.");
    return false;
  }

  // Same atoms in the same order: take the new positions, and leave the
  // hidden atoms where they were.
  guiMol->undoMolecule()->setAtomPositions3d(
    Core::scatterPositions(returned.atomPositions3d(),
                           guiMol->atomPositions3d(), m_visibleMap),
    m_displayName);
  guiMol->emitChanged(Molecule::Atoms | Molecule::Moved);
  return true;
}

bool InterfaceScript::runCommand(const QJsonObject& options_,
                                 Core::Molecule* mol)
{
  m_errors.clear();
  m_warnings.clear();
  m_filenames.clear();
  qDeleteAll(m_fileHighlighters.values());
  m_fileHighlighters.clear();
  m_mainFileName.clear();
  m_files.clear();

  // A script that is sent no molecule at all has nothing to leave out
  Core::Molecule visibleCopy;
  const Core::Molecule* toSend = visibleMolecule(*mol, visibleCopy, true);
  if (toSend == nullptr) {
    qWarning() << "InterfaceScript::runCommand:" << m_errors.join("\n");
    return false;
  }

  // Add the molecule file to the options
  QJsonObject allOptions(options_);
  if (!insertMolecule(allOptions, *toSend)) {
    // No process will be started, so commandFinished() will never run to drain
    // m_errors. Report here or the failure is invisible.
    qWarning() << "InterfaceScript::runCommand: could not supply the molecule "
                  "to the script:"
               << m_errors.join("\n");
    return false;
  }

  // UniqueConnection: the connections are only torn down on the failure path
  // below, so running the same instance again would otherwise stack duplicates
  // and deliver every signal once per previous run.
  connect(m_interpreter, &PythonScript::finished, this,
          &::Avogadro::QtGui::InterfaceScript::commandFinished,
          Qt::UniqueConnection);
  connect(m_interpreter, &PythonScript::asyncProgress, this,
          &::Avogadro::QtGui::InterfaceScript::handleProgress,
          Qt::UniqueConnection);
  // Package-mode scripts take no command-line flag; the identifier is already
  // the positional argument and JSON arrives on stdin (mirrors
  // InputGenerator::generateInput() which passes QStringList()).
  QStringList runArgs;
  if (!m_interpreter->isPackageMode())
    runArgs << QStringLiteral("--run-command");
  // Scan stdout for progress envelopes, and keep stderr on its own channel so
  // library chatter (pixi, warnings, progress bars) cannot corrupt the result.
  m_interpreter->setProgressScanning(true);
  if (!m_interpreter->asyncExecute(runArgs, QJsonDocument(allOptions).toJson(),
                                   /* mergedChannels = */ false)) {
    disconnect(m_interpreter, &PythonScript::finished, this,
               &::Avogadro::QtGui::InterfaceScript::commandFinished);
    disconnect(m_interpreter, &PythonScript::asyncProgress, this,
               &::Avogadro::QtGui::InterfaceScript::handleProgress);
    m_errors << m_interpreter->errorList();
    return false;
  }
  return true;
}

void InterfaceScript::handleProgress(const QJsonObject& payload)
{
  const QString message =
    payload.value(QStringLiteral("message")).toString(QString());
  // -1 marks "not supplied" - the bar keeps whatever state it had.
  const int value = payload.value(QStringLiteral("value")).toInt(-1);
  const int maximum = payload.value(QStringLiteral("maximum")).toInt(-1);

  emit progress(message, value, maximum);
}

void InterfaceScript::commandFinished()
{
  emit finished();
}

bool InterfaceScript::processCommand(Core::Molecule* mol)
{
  if (m_interpreter == nullptr)
    return false;

  QByteArray json(m_interpreter->asyncResponse());

  if (m_interpreter->hasErrors()) {
    m_errors << m_interpreter->errorList();
    return false;
  }

  QJsonDocument doc;
  if (!parseJson(json, doc)) {
    // The script ran with separate channels, so a python traceback never
    // reached stdout. Surface it here or the failure has no explanation.
    const QByteArray stderrOutput = m_interpreter->asyncStandardError();
    if (!stderrOutput.isEmpty())
      m_errors << tr("Script standard error:\n%1")
                    .arg(QString::fromUtf8(stderrOutput));
    return false;
  }

  // Update cache
  if (doc.isObject()) {
    QJsonObject obj = doc.object();

    // Check for any warnings:
    if (obj.contains(QStringLiteral("warnings"))) {
      if (obj[QStringLiteral("warnings")].isArray()) {
        foreach (const QJsonValue& warning, obj["warnings"].toArray()) {
          if (warning.isString())
            m_warnings << warning.toString();
          else
            m_errors << tr("Non-string warning returned.");
        }
      } else {
        m_errors << tr("'warnings' member is not an array.");
      }
    }

    m_moleculeExtension = "cjson";
    if (obj.contains("moleculeFormat") && obj["moleculeFormat"].isString()) {
      m_moleculeExtension = obj["moleculeFormat"].toString();
    }

    // Pull out the molecule the script returned, if it returned one at all.
    // Commands that only report a message (e.g. exporting an image) must leave
    // the current molecule untouched rather than replacing it with an empty
    // one.
    QString moleculeString;
    if (m_moleculeExtension == "cjson") {
      QJsonObject cjsonObj = obj["cjson"].toObject();
      if (!cjsonObj.isEmpty()) {
        QJsonDocument doc2(cjsonObj);
        moleculeString = QString(doc2.toJson(QJsonDocument::Compact));
      }
    } else if (obj.contains(m_moleculeExtension) &&
               obj[m_moleculeExtension].isString()) {
      moleculeString = obj[m_moleculeExtension].toString();
    }

    auto* guiMol = dynamic_cast<QtGui::Molecule*>(mol);

    if (!moleculeString.isEmpty()) {
      Io::FileFormatManager& formats = Io::FileFormatManager::instance();
      QScopedPointer<Io::FileFormat> format(
        formats.newFormatFromFileExtension(m_moleculeExtension.toStdString()));

      if (format.isNull()) {
        m_errors << tr("Error reading molecule representation: "
                       "Unrecognized file format: %1")
                      .arg(m_moleculeExtension);
        return false;
      }

      QtGui::Molecule newMol(guiMol->parent());
      if (!format->readString(moleculeString.toStdString(), newMol)) {
        // A failed parse can still leave atoms behind (a truncated xyz file
        // reads several before it gives up), so this has to stop before
        // anything touches guiMol: replacing the user's molecule with a
        // fragment of what the script meant to return loses their structure.
        m_errors << tr("Error reading molecule representation: %1")
                      .arg(QString::fromStdString(format->error()));
        return false;
      }

      // check if the script wants us to perceive bonds first
      if (obj["bond"].toBool()) {
        newMol.perceiveBondsSimple();
        newMol.perceiveBondOrders();
      }

      const bool readProperties = obj["readProperties"].toBool();
      const bool hiddenLeftOut = !m_visibleMap.empty();

      // Atoms were left out of what the script saw, so a result that
      // describes the whole molecule cannot be applied to the whole molecule.
      if (hiddenLeftOut && readProperties) {
        m_errors << tr("The script returned properties, but some atoms were "
                       "hidden, so they describe only part of the molecule. "
                       "Show all layers and run the command again.");
        return false;
      }
      const bool append = obj["append"].toBool();
      if (hiddenLeftOut && !readProperties && !append) {
        // Same atoms back: take the new positions, leave the hidden atoms.
        if (!applyVisiblePositions(newMol, guiMol))
          return false;
      } else if (readProperties) {
        // readProperties() frees the basis set it replaces, which a
        // background orbital or surface calculation may still be reading.
        if (newMol.basisSet() != nullptr) {
          GaussianSetConcurrent::cancelAllCalculations();
          SlaterSetConcurrent::cancelAllCalculations();
        }
        guiMol->readProperties(newMol);
        guiMol->emitChanged(Molecule::Properties | Molecule::Added);
      } else if (append) {
        guiMol->undoMolecule()->appendMolecule(newMol, m_displayName);
      } else { // replace the whole molecule
        Molecule::MoleculeChanges changes =
          (Molecule::Atoms | Molecule::Bonds | Molecule::Added |
           Molecule::Removed | Molecule::Replaced);
        guiMol->undoMolecule()->modifyMolecule(newMol, changes, m_displayName);
      }
    }

    // select some atoms
    if (obj.contains("selectedAtoms") && obj["selectedAtoms"].isArray()) {
      QJsonArray selectedList = obj["selectedAtoms"].toArray();
      for (auto&& i : selectedList) {
        Index index = 0;
        if (i.isDouble() &&
            originalAtomIndex(i.toDouble(), guiMol->atomCount(), index))
          guiMol->undoMolecule()->setAtomSelected(index, true);
      }
      // Only the selection changed. Atoms alone would count as a structural
      // edit and discard the vibrations or orbitals the script just returned.
      guiMol->emitChanged(Molecule::Selection);
    }

    // check if there are messages for the user
    auto extractMessage = [](const QJsonValue& val) -> QString {
      if (val.isString())
        return val.toString();
      if (val.isArray()) {
        QString result;
        const QJsonArray arr = val.toArray();
        for (const auto& item : arr) {
          if (item.isString())
            result += item.toString() + '\n';
        }
        return result;
      }
      return {};
    };

    if (obj.contains("message")) {
      QString message = extractMessage(obj["message"]);
      if (!message.isEmpty()) {
        QMessageBox::information(qobject_cast<QWidget*>(parent()),
                                 tr("%1 Message").arg(m_displayName), message);
      }
    }
    if (obj.contains("warning")) {
      QString message = extractMessage(obj["warning"]);
      if (!message.isEmpty()) {
        QMessageBox::warning(qobject_cast<QWidget*>(parent()),
                             tr("%1 Warning").arg(m_displayName), message);
      }
    }
    if (obj.contains("error")) {
      QString message = extractMessage(obj["error"]);
      if (!message.isEmpty()) {
        QMessageBox::critical(qobject_cast<QWidget*>(parent()),
                              tr("%1 Error").arg(m_displayName), message);
      }
    }
  }
  return true;
}

bool InterfaceScript::generateInput(const QJsonObject& options_,
                                    const Core::Molecule& mol)
{
  m_errors.clear();
  m_warnings.clear();
  m_filenames.clear();
  qDeleteAll(m_fileHighlighters.values());
  m_fileHighlighters.clear();
  m_mainFileName.clear();
  m_files.clear();

  // The user options as the script declared them, used below to choose
  // between the geometry keywords it may have left in the file.
  const QJsonObject scriptOptions(
    options_.value(QStringLiteral("options")).toObject());

  // Everything the script gets, geometry keywords included, leaves out the
  // atoms on hidden layers unless it asked for them.
  Core::Molecule visibleCopy;
  const Core::Molecule* source = visibleMolecule(mol, visibleCopy, false);
  if (source == nullptr)
    return false;

  // A periodic structure displays translational duplicates (an atom at
  // fractional 0.0 and its image at 1.0). The script gets the cell without
  // them, unless it asked for every atom. Nothing below may use @p mol for
  // geometry: everything goes through @p source.
  Core::Molecule uniqueCopy;
  if (source->unitCell() != nullptr && !includesPeriodicImages()) {
    uniqueCopy = Core::moleculeWithoutPeriodicImages(*source);
    if (uniqueCopy.atomCount() < source->atomCount())
      source = &uniqueCopy;
  }

  // Each step above checks the stored spin against its own atoms, so the
  // hidden-atom step can drop a multiplicity that fits the final cell. Check
  // the user's value once, against the atoms and charge the script gets.
  if (source != &mol && mol.hasData("totalSpinMultiplicity")) {
    Core::Molecule& sent = source == &uniqueCopy ? uniqueCopy : visibleCopy;
    sent.setData("totalSpinMultiplicity", mol.data("totalSpinMultiplicity"));
    Core::dropMisfitSpin(sent);
  }

  // Input generators get no molecule unless they ask for one with
  // inputMoleculeFormat, as with MoleQueue::InputGenerator; the geometry
  // keywords below are filled in from @p source either way.
  QJsonObject allOptions(options_);
  if (m_options.value(QStringLiteral("inputMoleculeFormat")).isString() &&
      !insertMolecule(allOptions, *source, false))
    return false;

  // Package-mode generators take no command-line flag; JSON arrives on stdin
  // (mirrors runCommand() and InputGenerator::generateInput()).
  QStringList generateArgs;
  if (!m_interpreter->isPackageMode()) {
    // Deprecated: single-file input generator scripts are being phased out
    // in favor of packages.
    static QSet<QString> warnedScripts;
    const QString scriptPath(scriptFilePath());
    if (firstTimeSeen(warnedScripts, scriptPath)) {
      qWarning() << "Single-file input generator scripts (--generate-input) "
                    "are deprecated; please provide the generator as a "
                    "package. Script:"
                 << scriptPath;
    }
    generateArgs << QStringLiteral("--generate-input");
  }

  QByteArray json(m_interpreter->execute(
    generateArgs, QJsonDocument(allOptions).toJson(QJsonDocument::Compact)));

  if (m_interpreter->hasErrors()) {
    m_errors << m_interpreter->errorList();
    return false;
  }

  QJsonDocument doc;
  if (!parseJson(json, doc))
    return false;

  // Update cache
  bool result = true;
  if (doc.isObject()) {
    QJsonObject obj = doc.object();

    // Check for any warnings:
    if (obj.contains(QStringLiteral("warnings"))) {
      if (obj[QStringLiteral("warnings")].isArray()) {
        foreach (const QJsonValue& warning, obj["warnings"].toArray()) {
          if (warning.isString())
            m_warnings << warning.toString();
          else
            m_errors << tr("Non-string warning returned.");
        }
      } else {
        m_errors << tr("'warnings' member is not an array.");
      }
    }

    // Extract input file text:
    if (obj.contains(QStringLiteral("files"))) {
      if (obj[QStringLiteral("files")].isArray()) {
        foreach (const QJsonValue& file, obj["files"].toArray()) {
          if (file.isObject()) {
            QJsonObject fileObj = file.toObject();
            if (fileObj[QStringLiteral("filename")].isString()) {
              QString fileName = fileObj[QStringLiteral("filename")].toString();
              QString contents;
              if (fileObj[QStringLiteral("contents")].isString()) {
                contents = fileObj[QStringLiteral("contents")].toString();
              } else if (fileObj[QStringLiteral("filePath")].isString()) {
                QFile refFile(fileObj[QStringLiteral("filePath")].toString());
                if (refFile.exists() && refFile.open(QFile::ReadOnly)) {
                  contents = QString(refFile.readAll());
                } else {
                  contents = tr("Reference file '%1' does not exist.")
                               .arg(refFile.fileName());
                  m_warnings << tr("Error populating file %1: %2")
                                  .arg(fileName, contents);
                }
              } else {
                m_errors << tr("File '%1' poorly formed. Missing string "
                               "'contents' or 'filePath' members.")
                              .arg(fileName);
                contents = m_errors.back();
                result = false;
              }
              replaceKeywords(contents, *source, scriptOptions);
              m_filenames << fileName;
              m_files.insert(fileObj[QStringLiteral("filename")].toString(),
                             contents);

              // Concatenate the requested styles for this input file.
              if (fileObj[QStringLiteral("highlightStyles")].isArray()) {
                auto* highlighter(new GenericHighlighter(this));
                foreach (const QJsonValue& styleVal,
                         fileObj["highlightStyles"].toArray()) {
                  if (styleVal.isString()) {
                    QString styleName(styleVal.toString());
                    if (m_highlightStyles.contains(styleName)) {
                      *highlighter += *m_highlightStyles[styleName];
                    } else {
                      qDebug() << "Cannot find highlight style '" << styleName
                               << "' for file '" << fileName << "'";
                    }
                  }
                }
                if (highlighter->ruleCount() > 0)
                  m_fileHighlighters[fileName] = highlighter;
                else
                  highlighter->deleteLater();
              } else if (m_highlightStyles.contains(
                           QStringLiteral("default"))) {
                auto* highlighter(new GenericHighlighter(this));
                *highlighter += *m_highlightStyles[QStringLiteral("default")];
                if (highlighter->ruleCount() > 0)
                  m_fileHighlighters[fileName] = highlighter;
                else
                  highlighter->deleteLater();
              }
            } else {
              result = false;
              m_errors << tr("Malformed file entry: filename/contents missing"
                             " or not strings:\n%1")
                            .arg(QString(QJsonDocument(fileObj).toJson()));
            } // end if/else filename and contents are strings
          } else {
            result = false;
            m_errors << tr("Malformed file entry at index %1: Not an object.")
                          .arg(m_filenames.size());
          } // end if/else file is JSON object
        }   // end foreach file
      } else {
        result = false;
        m_errors << tr("'files' member not an array.");
      } // end if obj["files"] is JSON array
    } else {
      result = false;
      m_errors << tr("'files' member missing.");
    } // end if obj contains "files"

    // Extract main input filename:
    if (obj.contains(QStringLiteral("mainFile"))) {
      if (obj[QStringLiteral("mainFile")].isString()) {
        QString mainFile = obj[QStringLiteral("mainFile")].toString();
        if (m_filenames.contains(mainFile)) {
          m_mainFileName = mainFile;
        } else {
          result = false;
          m_errors << tr("'mainFile' member does not refer to an entry in "
                         "'files'.");
        } // end if/else mainFile is known
      } else {
        result = false;
        m_errors << tr("'mainFile' member must be a string.");
      } // end if/else mainFile is string
    } else {
      // If no mainFile is specified and there is only one file, use it as the
      // main file. Otherwise, don't set a main input file -- all files will
      // be treated as supplemental input files
      if (m_filenames.size() == 1)
        m_mainFileName = m_filenames.first();
    } // end if/else object contains mainFile
  } else {
    result = false;
    m_errors << tr("Response must be a JSON object at top-level.");
  }

  if (result == false)
    m_errors << tr("Script output:\n%1").arg(QString(json));

  return result;
}

int InterfaceScript::numberOfInputFiles() const
{
  return m_filenames.size();
}

QStringList InterfaceScript::fileNames() const
{
  return m_filenames;
}

QString InterfaceScript::mainFileName() const
{
  return m_mainFileName;
}

QString InterfaceScript::fileContents(const QString& fileName) const
{
  return m_files.value(fileName, QString());
}

GenericHighlighter* InterfaceScript::createFileHighlighter(
  const QString& fileName) const
{
  GenericHighlighter* toClone(m_fileHighlighters.value(fileName, nullptr));
  return toClone ? new GenericHighlighter(*toClone) : toClone;
}

void InterfaceScript::setDebug(bool d)
{
  m_interpreter->setDebug(d);
}

bool InterfaceScript::parseJson(const QByteArray& json,
                                QJsonDocument& doc) const
{
  // Parse a stripped copy, so that a failure still reports everything the
  // script printed: the leading text may be what explains it.
  QByteArray stripped(json);
  stripLeadingNonJson(stripped);

  QJsonParseError error;
  doc = QJsonDocument::fromJson(stripped, &error);

  if (error.error != QJsonParseError::NoError) {
    const qsizetype offset = json.size() - stripped.size() + error.offset;
    m_errors << tr("Parse error at offset %L1: '%2'\nRaw JSON:\n\n%3")
                  .arg(offset)
                  .arg(error.errorString(), QString(json));
    return false;
  }
  return true;
}

bool InterfaceScript::insertMolecule(QJsonObject& json,
                                     const Core::Molecule& mol,
                                     bool includeCubes) const
{
  // Update the cached options if the format is not set
  if (m_moleculeExtension == QLatin1String("Unknown"))
    options();

  if (m_moleculeExtension == QLatin1String("None"))
    return true;

  // Always insert the selected atoms
  QJsonArray selectedList;
  for (Index i = 0; i < mol.atomCount(); ++i) {
    if (mol.atomSelected(i))
      selectedList.append(static_cast<qint64>(i));
  }
  json.insert("selectedAtoms", selectedList);

  // insert the total charge
  json.insert("charge", mol.totalCharge());

  // insert the spin multiplicity
  json.insert("spin", mol.totalSpinMultiplicity());

  Io::FileFormatManager& formats = Io::FileFormatManager::instance();
  QScopedPointer<Io::FileFormat> format(
    formats.newFormatFromFileExtension(m_moleculeExtension.toStdString()));
  QScopedPointer<Io::FileFormat> cjsonFormat(
    formats.newFormatFromFileExtension("cjson"));

  // If we want something *other* than CJSON, check that we can supply that
  // format
  if (format.isNull()) {
    m_errors << tr("Error writing molecule representation to string: "
                   "Unrecognized file format: %1")
                  .arg(m_moleculeExtension);
    return false;
  }

  // Cubes can be hundreds of MB and input generators never use them (CJSON
  // never writes meshes).
  if (!includeCubes) {
    cjsonFormat->setOptions(R"({"cubes": false})");
    if (m_moleculeExtension == QLatin1String("cjson"))
      format->setOptions(R"({"cubes": false})");
  }

  std::string str;
  if (!format->writeString(str, mol)) {
    m_errors << tr("Error writing molecule representation to string: %1")
                  .arg(QString::fromStdString(format->error()));
    return false;
  }

  // if we need a different format, insert it
  if (m_moleculeExtension != QLatin1String("cjson")) {
    json.insert(m_moleculeExtension, QJsonValue(QString::fromStdString(str)));
  }

  // We will *always* write the CJSON representation
  // Embed CJSON as actual JSON, rather than a string,
  // .. so we'll have to re-parse it
  // Use a separate string: reusing the one above would leave a tail of the
  // other format behind whenever it is the longer of the two.
  std::string cjsonStr;
  cjsonFormat->writeString(cjsonStr, mol);
  QJsonParseError error;
  QJsonDocument doc = QJsonDocument::fromJson(cjsonStr.c_str(), &error);
  if (error.error != QJsonParseError::NoError) {
    m_errors << tr("Error generating cjson object: Parse error at offset %1: "
                   "%2\nRaw JSON:\n\n%3")
                  .arg(error.offset)
                  .arg(error.errorString(), QString::fromStdString(str));
    return false;
  }

  if (!doc.isObject()) {
    m_errors << tr("Error generator cjson object: Parsed JSON is not an "
                   "object:\n%1")
                  .arg(QString::fromStdString(str));
    return false;
  }

  QJsonObject cjson = doc.object();
  insertCamera(cjson);
  json.insert("cjson", cjson);

  return true;
}

QString InterfaceScript::generateCoordinateBlock(
  const QString& spec, const Core::Molecule& mol) const
{
  Core::CoordinateBlockGenerator gen;
  gen.setMolecule(&mol);
  gen.setSpecification(spec.toStdString());
  std::string tmp(gen.generateCoordinateBlock());
  if (!tmp.empty())
    tmp.resize(tmp.size() - 1); // Pop off the trailing newline
  return QString::fromStdString(tmp);
}

QString InterfaceScript::generateZMatrixBlock(const QString& spec,
                                              const Core::Molecule& mol,
                                              bool padded) const
{
  Core::CoordinateBlockGenerator gen;
  gen.setMolecule(&mol);
  gen.setMode(padded ? Core::CoordinateBlockGenerator::Mode::ZMatrixPadded
                     : Core::CoordinateBlockGenerator::Mode::ZMatrix);
  gen.setSpecification(spec.toStdString());
  std::string tmp(gen.generateCoordinateBlock());
  if (!tmp.empty())
    tmp.resize(tmp.size() - 1); // Pop off the trailing newline

  // A z-matrix describes each atom against atoms already written down, which
  // the molecule's own atom order does not always allow. The geometry is
  // right either way, but the numbering in the file is then not the
  // numbering on screen, and anything the user counts off the structure --
  // frozen atoms, a scan coordinate -- would be counted wrong.
  if (gen.atomsReordered()) {
    const QString warning(
      tr("The z-matrix lists the atoms in a different order from the "
         "molecule, so atom numbers in this file do not match the ones shown "
         "in Avogadro."));
    if (!m_warnings.contains(warning))
      m_warnings << warning;
  }

  const Core::Array<Index> linearRows = gen.linearRows();
  if (!linearRows.empty()) {
    QStringList rowNumbers;
    for (Index row : linearRows)
      rowNumbers << QString::number(row + 1);
    const QString warning(
      tr("A linear fragment leaves the angle or torsion on z-matrix row(s) %1 "
         "undetermined. The geometry is written correctly, but these "
         "coordinates cannot be varied, and a program that rebuilds Cartesian "
         "coordinates from them may not reproduce this structure exactly. "
         "Adding a dummy atom off the axis avoids this.",
         "", static_cast<int>(linearRows.size()))
        .arg(rowNumbers.join(QLatin1String(", "))));
    if (!m_warnings.contains(warning))
      m_warnings << warning;
  }

  return QString::fromStdString(tmp);
}

namespace {

/**
 * Whether @p value names the z-matrix entry of a "Coordinates" option.
 *
 * The value is the script's own string rather than anything shown on screen,
 * so this is not matching translated text. It stays generous about spelling
 * because the option is a convention that third-party scripts follow by
 * hand.
 */
bool isZMatrixValue(const QString& value)
{
  const QString lower = value.toLower();
  return lower.contains(QLatin1String("z-matrix")) ||
         lower.contains(QLatin1String("zmatrix")) ||
         lower.contains(QLatin1String("zmat")) ||
         lower.contains(QLatin1String("internal"));
}

/**
 * Remove @p keyword from @p str, taking the line with it when the keyword is
 * all that line holds.
 *
 * The unused one of a pair of geometry keywords sits on a line of its own, so
 * deleting just the keyword would leave a blank line behind -- which Gaussian,
 * for one, reads as the end of the molecule specification.
 */
void removeKeywordLine(QString& str, const QString& keyword)
{
  qsizetype index = str.indexOf(keyword);
  while (index >= 0) {
    qsizetype start = index;
    qsizetype end = index + keyword.size();

    // Take the whole line only when nothing else shares it.
    const qsizetype lineStart = str.lastIndexOf(QLatin1Char('\n'), index) + 1;
    qsizetype lineEnd = str.indexOf(QLatin1Char('\n'), end);
    if (lineEnd < 0)
      lineEnd = str.size();
    const QStringView before =
      QStringView(str).mid(lineStart, start - lineStart);
    const QStringView after = QStringView(str).mid(end, lineEnd - end);
    if (before.trimmed().isEmpty() && after.trimmed().isEmpty()) {
      start = lineStart;
      end = (lineEnd < str.size()) ? lineEnd + 1 : lineEnd;
    }

    str.remove(start, end - start);
    index = str.indexOf(keyword, start);
  }
}

} // namespace

void InterfaceScript::replaceKeywords(QString& str, const Core::Molecule& mol,
                                      const QJsonObject& options) const
{
  // Simple keywords:
  str.replace(QLatin1String("$$atomCount$$"), QString::number(mol.atomCount()));
  str.replace(QLatin1String("$$bondCount$$"), QString::number(mol.bondCount()));

  // A script that can write either kind of geometry block puts both keywords
  // in the file and declares a "Coordinates" option to choose between them.
  // With no such option the Cartesian block is written, as it always was.
  const QJsonValue coordinates = options.value(QStringLiteral("Coordinates"));
  const bool wantZMatrix =
    coordinates.isString() && isZMatrixValue(coordinates.toString());

  // Find each coordinate block keyword in the file, then generate and replace
  // it with the appropriate values.
  static const QRegularExpression coordParser(
    R"(\$\$(coords|zmat|zmatpad):([^\$]*)\$\$)");

  // Only a file offering both forms has anything to choose between. One that
  // offers a single form gets it whatever the option says: a file whose only
  // geometry keyword was dropped would go to the program with no molecule in
  // it at all, which is worse than the wrong kind of coordinates.
  bool haveCartesian = false;
  bool haveZMatrix = false;
  QRegularExpressionMatchIterator surveyor = coordParser.globalMatch(str);
  while (surveyor.hasNext()) {
    if (surveyor.next().captured(1) == QLatin1String("coords"))
      haveCartesian = true;
    else
      haveZMatrix = true;
  }
  const bool choosing = haveCartesian && haveZMatrix;

  QRegularExpressionMatch match;
  int ind = 0;
  // Not sure while this needs to be a while statement since we replace all in
  // one go? We never iterate ind...
  while ((match = coordParser.match(str, ind)).hasMatch()) {
    // Extract spec and prepare the replacement
    const QString keyword = match.captured(0);
    const QString name = match.captured(1);
    const QString spec = match.captured(2);
    const bool isZMatrix = (name != QLatin1String("coords"));

    // Replace all blocks with this signature
    if (choosing && isZMatrix != wantZMatrix) {
      removeKeywordLine(str, keyword);
    } else if (isZMatrix) {
      str.replace(keyword, generateZMatrixBlock(
                             spec, mol, name == QLatin1String("zmatpad")));
    } else {
      str.replace(keyword, generateCoordinateBlock(spec, mol));
    }

  } // end for coordinate block
}

bool InterfaceScript::parseHighlightStyles(const QJsonArray& json) const
{
  bool result(true);
  foreach (QJsonValue styleVal, json) {
    if (!styleVal.isObject()) {
      qDebug() << "Non-object in highlightStyles array.";
      result = false;
      continue;
    }
    QJsonObject styleObj(styleVal.toObject());

    if (!styleObj.contains(QStringLiteral("style"))) {
      qDebug() << "Style object missing 'style' member.";
      result = false;
      continue;
    }
    if (!styleObj.value(QStringLiteral("style")).isString()) {
      qDebug() << "Style object contains non-string 'style' member.";
      result = false;
      continue;
    }
    QString styleName(styleObj.value(QStringLiteral("style")).toString());

    if (m_highlightStyles.contains(styleName)) {
      qDebug() << "Duplicate highlight style: " << styleName;
      result = false;
      continue;
    }

    if (!styleObj.contains(QStringLiteral("rules"))) {
      qDebug() << "Style object" << styleName << "missing 'rules' member.";
      result = false;
      continue;
    }
    if (!styleObj.value(QStringLiteral("rules")).isArray()) {
      qDebug() << "Style object" << styleName
               << "contains non-array 'rules' member.";
      result = false;
      continue;
    }
    QJsonArray rulesArray(styleObj.value(QStringLiteral("rules")).toArray());

    auto* highlighter(
      new GenericHighlighter(const_cast<InterfaceScript*>(this)));
    if (!parseRules(rulesArray, *highlighter)) {
      qDebug() << "Error parsing style" << styleName << '\n'
               << QString(QJsonDocument(styleObj).toJson());
      highlighter->deleteLater();
      result = false;
      continue;
    }
    m_highlightStyles.insert(styleName, highlighter);
  }

  return result;
}

bool InterfaceScript::parseRules(const QJsonArray& json,
                                 GenericHighlighter& highlighter) const
{
  bool result(true);
  foreach (QJsonValue ruleVal, json) {
    if (!ruleVal.isObject()) {
      qDebug() << "Rule is not an object.";
      result = false;
      continue;
    }
    QJsonObject ruleObj(ruleVal.toObject());

    if (!ruleObj.contains(QStringLiteral("patterns"))) {
      qDebug() << "Rule missing 'patterns' array:" << '\n'
               << QString(QJsonDocument(ruleObj).toJson());
      result = false;
      continue;
    }
    if (!ruleObj.value(QStringLiteral("patterns")).isArray()) {
      qDebug() << "Rule 'patterns' member is not an array:" << '\n'
               << QString(QJsonDocument(ruleObj).toJson());
      result = false;
      continue;
    }
    QJsonArray patternsArray(
      ruleObj.value(QStringLiteral("patterns")).toArray());

    if (!ruleObj.contains(QStringLiteral("format"))) {
      qDebug() << "Rule missing 'format' object:" << '\n'
               << QString(QJsonDocument(ruleObj).toJson());
      result = false;
      continue;
    }
    if (!ruleObj.value(QStringLiteral("format")).isObject()) {
      qDebug() << "Rule 'format' member is not an object:" << '\n'
               << QString(QJsonDocument(ruleObj).toJson());
      result = false;
      continue;
    }
    QJsonObject formatObj(ruleObj.value(QStringLiteral("format")).toObject());

    GenericHighlighter::Rule& rule = highlighter.addRule();

    foreach (QJsonValue patternVal, patternsArray) {
      QRegularExpression pattern;
      if (!parsePattern(patternVal, pattern)) {
        qDebug() << "Error while parsing pattern:" << '\n'
                 << QString(QJsonDocument(patternVal.toObject()).toJson());
        result = false;
        continue;
      }
      rule.addPattern(pattern);
    }

    QTextCharFormat format;
    if (!parseFormat(formatObj, format)) {
      qDebug() << "Error while parsing format:" << '\n'
               << QString(QJsonDocument(formatObj).toJson());
      result = false;
    }
    rule.setFormat(format);
  }

  return result;
}

bool InterfaceScript::parseFormat(const QJsonObject& json,
                                  QTextCharFormat& format) const
{
  // Check for presets first:
  if (json.contains(QStringLiteral("preset"))) {
    if (!json[QStringLiteral("preset")].isString()) {
      qDebug() << "Preset is not a string.";
      return false;
    }

    QString preset(json[QStringLiteral("preset")].toString());

    enum class HighlightPreset
    {
      Title,
      Keyword,
      Property,
      NumLiteral,
      StrLiteral,
      Comment,
      Method,
      Basis,
      Block,
    };

    std::unordered_map<QString, HighlightPreset> mapStringToPreset{
      { QString("title"), HighlightPreset::Title },
      { QString("keyword"), HighlightPreset::Keyword },
      { QString("property"), HighlightPreset::Property },
      { QString("num_literal"), HighlightPreset::NumLiteral },
      // "literal" is the old name for "num_literal"
      { QString("literal"), HighlightPreset::NumLiteral },
      { QString("str_literal"), HighlightPreset::StrLiteral },
      { QString("comment"), HighlightPreset::Comment },
      { QString("method"), HighlightPreset::Method },
      { QString("basis"), HighlightPreset::Basis },
      { QString("block"), HighlightPreset::Block },
    };

    const ColorTheme theme = colorTheme();

    if (mapStringToPreset.count(preset) == 0) {
      qDebug() << "Invalid style preset: " << preset;
      return false;
    }

    HighlightPreset presetType = mapStringToPreset[preset];

    // "mono" is a fontconfig alias that macOS and Windows do not resolve.
    format.setFontFamily(
      QFontDatabase::systemFont(QFontDatabase::FixedFont).family());

    /// @todo Store presets in a singleton that can be configured in the GUI,
    /// rather than hardcoding them.
    switch (presetType) {
      case HighlightPreset::Title:
        format.setFontWeight(QFont::Bold);
        format.setForeground(highlightColor("green", theme));
        return true;
      case HighlightPreset::Keyword:
        format.setForeground(highlightColor("blue", theme));
        return true;
      case HighlightPreset::Property:
        format.setForeground(highlightColor("cyan", theme));
        return true;
      case HighlightPreset::NumLiteral:
        format.setForeground(highlightColor("orange", theme));
        return true;
      case HighlightPreset::StrLiteral:
        format.setForeground(highlightColor("red", theme));
        return true;
      case HighlightPreset::Comment:
        format.setFontItalic(true);
        format.setForeground(highlightColor("gray", theme));
        return true;
      case HighlightPreset::Method:
        format.setForeground(highlightColor("purple", theme));
        return true;
      case HighlightPreset::Basis:
        format.setForeground(highlightColor("pink", theme));
        return true;
      case HighlightPreset::Block:
        format.setForeground(highlightColor("yellow", theme));
        return true;
    }
  }

  // Extract an RGB tuple from 'array' as a QBrush:
  struct
  {
    QBrush operator()(const QJsonArray& array, bool* ok)
    {
      *ok = false;
      QBrush result;

      if (array.size() != 3)
        return result;

      int rgb[3];
      for (int i = 0; i < 3; ++i) {
        if (!array.at(i).isDouble())
          return result;
        rgb[i] = static_cast<int>(array.at(i).toDouble());
        if (rgb[i] < 0 || rgb[i] > 255) {
          qDebug() << "Warning: Color component value invalid: " << rgb[i]
                   << " (Valid range is 0-255).";
        }
      }

      result.setColor(QColor(rgb[0], rgb[1], rgb[2]));
      result.setStyle(Qt::SolidPattern);
      *ok = true;
      return result;
    }
  } colorParser;

  if (json.contains(QStringLiteral("foreground")) &&
      json.value(QStringLiteral("foreground")).isArray()) {
    QJsonArray foregroundArray(
      json.value(QStringLiteral("foreground")).toArray());
    bool ok;
    format.setForeground(colorParser(foregroundArray, &ok));
    if (!ok)
      return false;
  }

  if (json.contains(QStringLiteral("background")) &&
      json.value(QStringLiteral("background")).isArray()) {
    QJsonArray backgroundArray(
      json.value(QStringLiteral("background")).toArray());
    bool ok;
    format.setBackground(colorParser(backgroundArray, &ok));
    if (!ok)
      return false;
  }

  if (json.contains(QStringLiteral("attributes")) &&
      json.value(QStringLiteral("attributes")).isArray()) {
    QJsonArray attributesArray(
      json.value(QStringLiteral("attributes")).toArray());
    format.setFontWeight(attributesArray.contains(QLatin1String("bold"))
                           ? QFont::Bold
                           : QFont::Normal);
    format.setFontItalic(attributesArray.contains(QLatin1String("italic")));
    format.setFontUnderline(
      attributesArray.contains(QLatin1String("underline")));
  }

  if (json.contains(QStringLiteral("family")) &&
      json.value(QStringLiteral("family")).isString()) {
    format.setFontFamily(json.value(QStringLiteral("family")).toString());
  }

  return true;
}

bool InterfaceScript::parsePattern(const QJsonValue& json,
                                   QRegularExpression& pattern) const
{
  if (!json.isObject())
    return false;

  QJsonObject patternObj(json.toObject());
  QString regexPattern;
  QRegularExpression::PatternOptions patternOptions =
    QRegularExpression::NoPatternOption;

  if (patternObj.contains(QStringLiteral("regexp")) &&
      patternObj.value(QStringLiteral("regexp")).isString()) {
    // Use the provided regular expression as-is
    regexPattern = patternObj.value(QStringLiteral("regexp")).toString();
  } else if (patternObj.contains(QStringLiteral("wildcard")) &&
             patternObj.value(QStringLiteral("wildcard")).isString()) {
    // Convert wildcard pattern (* -> .* and ? -> .)
    QString wildcard = patternObj.value(QStringLiteral("wildcard")).toString();
    regexPattern = QRegularExpression::escape(wildcard)
                     .replace("\\*", ".*")
                     .replace("\\?", ".");
  } else if (patternObj.contains(QStringLiteral("string")) &&
             patternObj.value(QStringLiteral("string")).isString()) {
    // Escape the string so it is treated literally in the regex
    regexPattern = QRegularExpression::escape(
      patternObj.value(QStringLiteral("string")).toString());
  } else {
    return false;
  }

  // Set case sensitivity if specified
  if (patternObj.contains(QStringLiteral("caseSensitive"))) {
    bool caseSensitive =
      patternObj.value(QStringLiteral("caseSensitive")).toBool(true);
    if (!caseSensitive) {
      patternOptions |= QRegularExpression::CaseInsensitiveOption;
    }
  }

  // Set the final pattern with options
  pattern = QRegularExpression(regexPattern, patternOptions);

  return pattern.isValid();
}

} // namespace Avogadro::QtGui
