/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "inputgenerator.h"

#include <avogadro/core/coordinateblockgenerator.h>
#include <avogadro/core/molecule.h>

#include <avogadro/io/fileformat.h>
#include <avogadro/io/fileformatmanager.h>

#include <avogadro/qtgui/generichighlighter.h>
#include <avogadro/qtgui/pythonscript.h>

#include <QtCore/QDebug>
#include <QtCore/QFile>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>

#include <QGuiApplication>
#include <QStyleHints>
#include <QColor>
#include <QFontDatabase>
#include <QPalette>
#include <unordered_map>

namespace Avogadro::MoleQueue {

using QtGui::GenericHighlighter;
using QtGui::PythonScript;

InputGenerator::InputGenerator(const QString& scriptFilePath_, QObject* parent_)
  : QObject(parent_), m_interpreter(new PythonScript(scriptFilePath_, this)),
    m_moleculeExtension("Unknown")
{
}

InputGenerator::InputGenerator(QObject* parent_)
  : QObject(parent_), m_interpreter(new PythonScript(this)),
    m_moleculeExtension("Unknown")
{
}

bool InputGenerator::debug() const
{
  return m_interpreter->debug();
}

QJsonObject InputGenerator::options() const
{
  m_errors.clear();
  if (m_options.isEmpty()) {
    qDeleteAll(m_highlightStyles.values());
    m_highlightStyles.clear();

    // Retrieve/set options
    QByteArray json =
      m_interpreter->execute(QStringList() << "--print-options");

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

    // Check if the generator needs to read a molecule.
    m_moleculeExtension = "None";
    if (m_options.contains("inputMoleculeFormat") &&
        m_options["inputMoleculeFormat"].isString()) {
      m_moleculeExtension = m_options["inputMoleculeFormat"].toString();
    }

    if (m_options.contains("highlightStyles") &&
        m_options.value("highlightStyles").isArray()) {
      if (!parseHighlightStyles(m_options.value("highlightStyles").toArray())) {
        qDebug() << "Failed to parse highlighting styles.";
      }
    }
  }

  return m_options;
}

QString InputGenerator::displayName() const
{
  m_errors.clear();
  if (m_displayName.isEmpty()) {
    if (m_interpreter->isPackageMode()) {
      m_displayName = m_interpreter->packageDisplayName().trimmed();
      if (m_displayName.isEmpty())
        m_displayName = m_interpreter->packageIdentifier().trimmed();
    } else {
      m_displayName =
        QString(m_interpreter->execute(QStringList() << "--display-name"));
      m_errors << m_interpreter->errorList();
      m_displayName = m_displayName.trimmed();
    }
  }

  return m_displayName;
}

QString InputGenerator::scriptFilePath() const
{
  return m_interpreter->scriptFilePath();
}

void InputGenerator::setScriptFilePath(const QString& scriptFile)
{
  reset();
  m_interpreter->setScriptFilePath(scriptFile);
}

void InputGenerator::setOptions(const QJsonObject& options)
{
  m_options = options;

  m_moleculeExtension = "None";
  if (m_options.contains("inputMoleculeFormat") &&
      m_options["inputMoleculeFormat"].isString()) {
    m_moleculeExtension = m_options["inputMoleculeFormat"].toString();
  }

  if (m_options.contains("highlightStyles") &&
      m_options.value("highlightStyles").isArray()) {
    qDeleteAll(m_highlightStyles.values());
    m_highlightStyles.clear();
    if (!parseHighlightStyles(m_options.value("highlightStyles").toArray()))
      qDebug() << "Failed to parse highlighting styles.";
  }
}

void InputGenerator::reset()
{
  m_interpreter->setDefaultPythonInterpreter();
  m_interpreter->setScriptFilePath(QString());
  m_moleculeExtension = "Unknown";
  m_displayName = QString();
  m_options = QJsonObject();
  m_warnings.clear();
  m_errors.clear();
  m_filenames.clear();
  m_mainFileName.clear();
  m_files.clear();
  m_fileHighlighters.clear();
  m_highlightStyles.clear();
}

bool InputGenerator::generateInput(const QJsonObject& options_,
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

  // Add the molecule file to the options
  QJsonObject allOptions(options_);
  if (!insertMolecule(allOptions, mol))
    return false;

  // Pass options on stdin to avoid command-line length limits (e.g. Windows).
  QByteArray jsonDoc = QJsonDocument(allOptions).toJson(QJsonDocument::Compact);
  QByteArray json = m_interpreter->execute(QStringList(), jsonDoc);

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
    if (obj.contains("warnings")) {
      if (obj["warnings"].isArray()) {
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
    if (obj.contains("files")) {
      if (obj["files"].isArray()) {
        foreach (const QJsonValue& file, obj["files"].toArray()) {
          if (file.isObject()) {
            QJsonObject fileObj = file.toObject();
            if (fileObj["filename"].isString()) {
              QString fileName = fileObj["filename"].toString();
              QString contents;
              if (fileObj["contents"].isString()) {
                contents = fileObj["contents"].toString();
              } else if (fileObj["filePath"].isString()) {
                QFile refFile(fileObj["filePath"].toString());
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
              replaceKeywords(contents, mol, scriptOptions);
              m_filenames << fileName;
              m_files.insert(fileObj["filename"].toString(), contents);

              // Concatenate the requested styles for this input file.
              if (fileObj["highlightStyles"].isArray()) {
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
              } else if (m_highlightStyles.contains("default")) {
                auto* highlighter(new GenericHighlighter(this));
                *highlighter += *m_highlightStyles["default"];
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
    if (obj.contains("mainFile")) {
      if (obj["mainFile"].isString()) {
        QString mainFile = obj["mainFile"].toString();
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

  if (!result)
    m_errors << tr("Script output:\n%1").arg(QString(json));

  return result;
}

int InputGenerator::numberOfInputFiles() const
{
  return m_filenames.size();
}

QStringList InputGenerator::fileNames() const
{
  return m_filenames;
}

QString InputGenerator::mainFileName() const
{
  return m_mainFileName;
}

QString InputGenerator::fileContents(const QString& fileName) const
{
  return m_files.value(fileName, QString());
}

GenericHighlighter* InputGenerator::createFileHighlighter(
  const QString& fileName) const
{
  GenericHighlighter* toClone(m_fileHighlighters.value(fileName, nullptr));
  return toClone ? new GenericHighlighter(*toClone) : toClone;
}

void InputGenerator::setDebug(bool d)
{
  m_interpreter->setDebug(d);
}

bool InputGenerator::parseJson(const QByteArray& json, QJsonDocument& doc) const
{
  QJsonParseError error;
  doc = QJsonDocument::fromJson(json, &error);

  if (error.error != QJsonParseError::NoError) {
    m_errors << tr("Parse error at offset %L1: '%2'\nRaw JSON:\n\n%3")
                  .arg(error.offset)
                  .arg(error.errorString())
                  .arg(QString(json));
    return false;
  }
  return true;
}

bool InputGenerator::insertMolecule(QJsonObject& json,
                                    const Core::Molecule& mol) const
{
  // Update the cached options if the format is not set
  if (m_moleculeExtension == "Unknown")
    options();

  if (m_moleculeExtension == "None")
    return true;

  Io::FileFormatManager& formats = Io::FileFormatManager::instance();
  QScopedPointer<Io::FileFormat> format(
    formats.newFormatFromFileExtension(m_moleculeExtension.toStdString()));

  if (format.isNull()) {
    m_errors << tr("Error saving molecule representation to string: "
                   "Unrecognized file format: %1")
                  .arg(m_moleculeExtension);
    return false;
  }

  std::string str;
  if (!format->writeString(str, mol)) {
    m_errors << tr("Error saving molecule representation to string: %1",
                   "%1 = error message")
                  .arg(QString::fromStdString(format->error()));
    return false;
  }

  if (m_moleculeExtension != "cjson") {
    json.insert(m_moleculeExtension, QJsonValue(QString::fromStdString(str)));
  } else {
    // If cjson was requested, embed the actual JSON, rather than the string.
    QJsonParseError error;
    QJsonDocument doc = QJsonDocument::fromJson(str.c_str(), &error);
    if (error.error != QJsonParseError::NoError) {
      m_errors << tr("Error generating cjson object: Parse error at offset %1: "
                     "%2\nRaw JSON:\n\n%3")
                    .arg(error.offset)
                    .arg(error.errorString())
                    .arg(QString::fromStdString(str));
      return false;
    }

    if (!doc.isObject()) {
      m_errors << tr("Error generator cjson object: Parsed JSON is not an "
                     "object:\n%1")
                    .arg(QString::fromStdString(str));
      return false;
    }

    json.insert(m_moleculeExtension, doc.object());
  }

  return true;
}

QString InputGenerator::generateCoordinateBlock(const QString& spec,
                                                const Core::Molecule& mol) const
{
  Core::CoordinateBlockGenerator gen;
  gen.setMolecule(&mol);
  gen.setSpecification(spec.toStdString());
  std::string tmp(gen.generateCoordinateBlock());
  if (!tmp.empty())
    tmp.resize(tmp.size() - 1); // Pop off the trailing newline
  return QString::fromStdString(tmp);
}

QString InputGenerator::generateZMatrixBlock(const QString& spec,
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

void InputGenerator::replaceKeywords(QString& str, const Core::Molecule& mol,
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

bool InputGenerator::parseHighlightStyles(const QJsonArray& json) const
{
  bool result(true);
  foreach (QJsonValue styleVal, json) {
    if (!styleVal.isObject()) {
      qDebug() << "Non-object in highlightStyles array.";
      result = false;
      continue;
    }
    QJsonObject styleObj(styleVal.toObject());

    if (!styleObj.contains("style")) {
      qDebug() << "Style object missing 'style' member.";
      result = false;
      continue;
    }
    if (!styleObj.value("style").isString()) {
      qDebug() << "Style object contains non-string 'style' member.";
      result = false;
      continue;
    }
    QString styleName(styleObj.value("style").toString());

    if (m_highlightStyles.contains(styleName)) {
      qDebug() << "Duplicate highlight style: " << styleName;
      result = false;
      continue;
    }

    if (!styleObj.contains("rules")) {
      qDebug() << "Style object" << styleName << "missing 'rules' member.";
      result = false;
      continue;
    }
    if (!styleObj.value("rules").isArray()) {
      qDebug() << "Style object" << styleName
               << "contains non-array 'rules' member.";
      result = false;
      continue;
    }
    QJsonArray rulesArray(styleObj.value("rules").toArray());

    auto* highlighter(
      new GenericHighlighter(const_cast<InputGenerator*>(this)));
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

bool InputGenerator::parseRules(const QJsonArray& json,
                                GenericHighlighter& highligher) const
{
  bool result(true);
  foreach (QJsonValue ruleVal, json) {
    if (!ruleVal.isObject()) {
      qDebug() << "Rule is not an object.";
      result = false;
      continue;
    }
    QJsonObject ruleObj(ruleVal.toObject());

    if (!ruleObj.contains("patterns")) {
      qDebug() << "Rule missing 'patterns' array:" << '\n'
               << QString(QJsonDocument(ruleObj).toJson());
      result = false;
      continue;
    }
    if (!ruleObj.value("patterns").isArray()) {
      qDebug() << "Rule 'patterns' member is not an array:" << '\n'
               << QString(QJsonDocument(ruleObj).toJson());
      result = false;
      continue;
    }
    QJsonArray patternsArray(ruleObj.value("patterns").toArray());

    if (!ruleObj.contains("format")) {
      qDebug() << "Rule missing 'format' object:" << '\n'
               << QString(QJsonDocument(ruleObj).toJson());
      result = false;
      continue;
    }
    if (!ruleObj.value("format").isObject()) {
      qDebug() << "Rule 'format' member is not an object:" << '\n'
               << QString(QJsonDocument(ruleObj).toJson());
      result = false;
      continue;
    }
    QJsonObject formatObj(ruleObj.value("format").toObject());

    GenericHighlighter::Rule& rule = highligher.addRule();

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

// Dark-mode palette: brighter / higher-value colors for contrast on dark
// backgrounds.
static const std::map<std::string, QColor> darkModeColors = {
  { "red", QColorConstants::Svg::crimson },         // #DC143C
  { "orange", QColorConstants::Svg::coral },        // #FF7F50
  { "yellow", QColorConstants::Svg::goldenrod },    // #DAA520
  { "green", QColorConstants::Svg::springgreen },   // #00FF7F
  { "cyan", QColorConstants::Svg::cyan },           // #00FFFF
  { "blue", QColorConstants::Svg::dodgerblue },     // #1E90FF
  { "purple", QColorConstants::Svg::mediumpurple }, // #9370DB
  { "pink", QColorConstants::Svg::orchid },         // #DA70D6
  { "white", QColorConstants::Svg::whitesmoke },    // #F5F5F5
  { "gray", QColorConstants::Svg::darkgray },       // #A9A9A9
};

// Light-mode palette: deeper / more saturated colors for contrast on light
// backgrounds.
static const std::map<std::string, QColor> lightModeColors = {
  { "red", QColorConstants::Svg::maroon },        // #800000
  { "orange", QColorConstants::Svg::coral },      // #FF7F50
  { "yellow", QColorConstants::Svg::goldenrod },  // #DAA520
  { "green", QColorConstants::Svg::limegreen },   // #32CD32
  { "cyan", QColorConstants::Svg::deepskyblue },  // #00BFFF
  { "blue", QColorConstants::Svg::blue },         // #0000FF
  { "purple", QColorConstants::Svg::blueviolet }, // #8A2BE2
  { "pink", QColorConstants::Svg::fuchsia },      // #FF00FF
  { "white", QColorConstants::Svg::black },       // #000000
  { "gray", QColorConstants::Svg::dimgray },      // #696969
};

inline const QColor highlightColor(const std::string& name, bool isDarkMode)
{
  return isDarkMode ? darkModeColors.at(name) : lightModeColors.at(name);
}

bool InputGenerator::parseFormat(const QJsonObject& json,
                                 QTextCharFormat& format) const
{
  // Check for presets first:
  if (json.contains("preset")) {
    if (!json["preset"].isString()) {
      qDebug() << "Preset is not a string.";
      return false;
    }

    QString preset(json["preset"].toString());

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
      { QString("str_literal"), HighlightPreset::StrLiteral },
      { QString("comment"), HighlightPreset::Comment },
      { QString("method"), HighlightPreset::Method },
      { QString("basis"), HighlightPreset::Basis },
      { QString("block"), HighlightPreset::Block },
    };

    const QPalette defaultPalette;
    bool isDarkMode = (defaultPalette.color(QPalette::WindowText).lightness() >
                       defaultPalette.color(QPalette::Window).lightness());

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
        format.setForeground(highlightColor("green", isDarkMode));
        return true;
      case HighlightPreset::Keyword:
        format.setForeground(highlightColor("blue", isDarkMode));
        return true;
      case HighlightPreset::Property:
        format.setForeground(highlightColor("cyan", isDarkMode));
        return true;
      case HighlightPreset::NumLiteral:
        format.setForeground(highlightColor("orange", isDarkMode));
        return true;
      case HighlightPreset::StrLiteral:
        format.setForeground(highlightColor("red", isDarkMode));
        return true;
      case HighlightPreset::Comment:
        format.setFontItalic(true);
        format.setForeground(highlightColor("gray", isDarkMode));
        return true;
      case HighlightPreset::Method:
        format.setForeground(highlightColor("purple", isDarkMode));
        return true;
      case HighlightPreset::Basis:
        format.setForeground(highlightColor("pink", isDarkMode));
        return true;
      case HighlightPreset::Block:
        format.setForeground(highlightColor("yellow", isDarkMode));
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

  if (json.contains("foreground") && json.value("foreground").isArray()) {
    QJsonArray foregroundArray(json.value("foreground").toArray());
    bool ok;
    format.setForeground(colorParser(foregroundArray, &ok));
    if (!ok)
      return false;
  }

  if (json.contains("background") && json.value("background").isArray()) {
    QJsonArray backgroundArray(json.value("background").toArray());
    bool ok;
    format.setBackground(colorParser(backgroundArray, &ok));
    if (!ok)
      return false;
  }

  if (json.contains("attributes") && json.value("attributes").isArray()) {
    QJsonArray attributesArray(json.value("attributes").toArray());
    format.setFontWeight(attributesArray.contains(QLatin1String("bold"))
                           ? QFont::Bold
                           : QFont::Normal);
    format.setFontItalic(attributesArray.contains(QLatin1String("italic")));
    format.setFontUnderline(
      attributesArray.contains(QLatin1String("underline")));
  }

  if (json.contains("family") && json.value("family").isString()) {
    format.setFontFamily(json.value("family").toString());
  }

  return true;
}

bool InputGenerator::parsePattern(const QJsonValue& json,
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

} // namespace Avogadro::MoleQueue
