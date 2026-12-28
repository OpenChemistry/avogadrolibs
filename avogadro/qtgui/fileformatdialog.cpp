/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "fileformatdialog.h"

#include <avogadro/core/molecule.h>
#include <avogadro/io/compression.h>
#include <avogadro/io/fileformatmanager.h>

#include <QtWidgets/QApplication>
#include <QtWidgets/QInputDialog>
#include <QtWidgets/QMessageBox>

#include <QtCore/QRegularExpression>
#include <QtCore/QSettings>

#include <vector>

using Avogadro::Io::FileFormat;
using Avogadro::Io::FileFormatManager;
using std::vector;

namespace Avogadro::QtGui {

FileFormatDialog::FileFormatDialog(QWidget* parentW) : QFileDialog(parentW) {}

FileFormatDialog::~FileFormatDialog() {}

FileFormatDialog::FormatFilePair FileFormatDialog::fileToRead(
  QWidget* parent, const QString& caption, const QString& dir,
  const QString& filter)
{
  FormatFilePair result(nullptr, QString());
  // Use the default read filter if none specified:
  const QString realFilter = filter.isEmpty() ? readFileFilter() : filter;

  bool done = false;
  do { // jump point for continue statements on retry
    QString fileName =
      QFileDialog::getOpenFileName(parent, caption, dir, realFilter);

    if (fileName.isEmpty()) // user cancel
      return result;

    const Io::FileFormat* format = findFileFormat(
      parent, caption, fileName, FileFormat::File | FileFormat::Read);

    // If none found, give user the option to retry.
    if (!format) {
      QMessageBox::StandardButton reply = QMessageBox::question(
        parent, caption,
        tr("Unable to find a suitable file reader for "
           "the selected file."),
        QMessageBox::Abort | QMessageBox::Retry, QMessageBox::Retry);
      switch (reply) {
        default:
        case QMessageBox::Retry:
          continue;
        case QMessageBox::Abort:
          return result;
      }
    }

    result.first = format;
    result.second = fileName;
    done = true;

  } while (!done);

  return result;
}

FileFormatDialog::FormatFilePair FileFormatDialog::fileToWrite(
  QWidget* parentWidget, const QString& caption, const QString& dir,
  const QString& filter)
{
  FormatFilePair result(nullptr, QString());
  // Use the default read filter if none specified:
  const QString realFilter = filter.isEmpty() ? writeFileFilter() : filter;

  QString fileName;
  do { // jump point for continue statements on retry
    QString selectedFilter;
    fileName = QFileDialog::getSaveFileName(parentWidget, caption, dir,
                                            realFilter, &selectedFilter);

    if (fileName.isEmpty()) // user cancel
      return result;

    // If the user picked a specific format in the filter list (e.g., two
    // formats sharing the "sdf" extension), honor that choice.
    const std::vector<const Io::FileFormat*> matches =
      formatsFromFilter(selectedFilter, fileName,
                        FileFormatManager::instance().fileFormats(
                          FileFormat::File | FileFormat::Write));

    const Io::FileFormat* format = nullptr;
    if (matches.size() == 1) {
      format = matches.front();
    } else if (matches.size() > 1) {
      // Writers sharing a name and extension: apply the usual preferences.
      format = selectFileFormat(
        parentWidget, matches, caption,
        tr("Multiple %1 found that can %2 this format. Which should be used?")
          .arg(tr("writers", "File writers"),
               tr("write", "e.g. file writers that can 'write' this file.")),
        writeSettingsKey(fileName));
      if (!format) // user canceled the chooser
        return result;
    } else {
      format = findFileFormat(parentWidget, caption, fileName,
                              FileFormat::File | FileFormat::Write);
    }

    // If none found, give user the option to retry.
    if (!format) {
      QString extension =
        QFileInfo(QString::fromStdString(
                    Io::stripCompressionSuffix(fileName.toStdString())))
          .suffix()
          .toLower();

      if (extension.isEmpty()) {
        QMessageBox::StandardButton reply = QMessageBox::question(
          parentWidget, caption,
          tr(
            "The file extension is missing, so the format cannot be determined."
            " Do you want to add it?"),
          QMessageBox::Abort | QMessageBox::Retry, QMessageBox::Retry);
        switch (reply) {
          default:
          case QMessageBox::Retry:
            continue;
          case QMessageBox::Abort:
            return result;
        }
      }

      QMessageBox::StandardButton reply = QMessageBox::question(
        parentWidget, caption,
        tr("Unable to find a suitable file writer for "
           "the selected format."),
        QMessageBox::Abort | QMessageBox::Retry, QMessageBox::Retry);
      switch (reply) {
        default:
        case QMessageBox::Retry:
          continue;
        case QMessageBox::Abort:
          return result;
      }
    }

    result.first = format;
    result.second = fileName;

  } while (fileName.isEmpty());

  return result;
}

std::vector<const Io::FileFormat*> FileFormatDialog::formatsFromFilter(
  const QString& selectedFilter, const QString& fileName,
  const std::vector<const Io::FileFormat*>& formats)
{
  std::vector<const Io::FileFormat*> matches;
  if (selectedFilter.isEmpty() || fileName.isEmpty())
    return matches;

  // Filters look like "Name (*.ext1 *.ext2)"; the name itself may contain
  // parentheses, so split on the last " (".
  int split = selectedFilter.lastIndexOf(QStringLiteral(" ("));
  if (split <= 0)
    return matches;
  const std::string name = selectedFilter.left(split).toStdString();

  // The patterns shown in the entry, e.g. "*.mol *.mdl" or "POSCAR".
  QString patterns = selectedFilter.mid(split + 2);
  const int close = patterns.lastIndexOf(QLatin1Char(')'));
  if (close >= 0)
    patterns.truncate(close);
  QStringList displayed;
  static const QRegularExpression whitespace("\\s+");
  const QStringList tokens = patterns.split(whitespace, Qt::SkipEmptyParts);
  for (QString token : tokens) {
    if (token.startsWith(QLatin1String("*.")))
      token.remove(0, 2);
    displayed << token.toLower();
  }

  QFileInfo fileInfo(
    QString::fromStdString(Io::stripCompressionSuffix(fileName.toStdString())));
  QString extension = fileInfo.suffix();
  if (extension.isEmpty())
    extension = fileInfo.fileName();
  extension = extension.toLower();
  if (!displayed.contains(extension))
    return matches;
  const std::string ext = extension.toStdString();

  for (const auto* ff : formats) {
    if (ff == nullptr || ff->name() != name)
      continue;
    for (const auto& e : ff->fileExtensions()) {
      if (QString::fromStdString(e).toLower().toStdString() == ext) {
        matches.push_back(ff);
        break;
      }
    }
  }
  return matches;
}

QString FileFormatDialog::writeSettingsKey(const QString& fileName)
{
  QFileInfo fileInfo(
    QString::fromStdString(Io::stripCompressionSuffix(fileName.toStdString())));
  QString extension = fileInfo.suffix();
  if (extension.isEmpty())
    extension = fileInfo.fileName();
  return QString("FileFormatDialog/fileToWrite/%1/lastUsed").arg(extension);
}

const Io::FileFormat* FileFormatDialog::findFileFormat(
  QWidget* parentWidget, const QString& caption, const QString& fileName,
  const FileFormat::Operations formatFlags, const QString& formatPrefix)
{
  if (fileName.isEmpty())
    return nullptr;

  // Extract extension from filename. A compression suffix is not a format:
  // "1crn.pdb.gz" is a PDB file, so strip ".gz" before asking what reads it.
  // Decompression itself is handled transparently down in Io::FileFormat, and
  // is driven by the file's content rather than its name.
  QFileInfo fileInfo(
    QString::fromStdString(Io::stripCompressionSuffix(fileName.toStdString())));
  QString extension = fileInfo.suffix();
  if (extension.isEmpty())
    extension = fileInfo.fileName();

  // Lookup matching file formats.
  vector<const FileFormat*> matches(
    FileFormatManager::instance().fileFormatsFromFileExtension(
      extension.toStdString(), formatFlags));

  // Prepare the strings for selectFileFormat:
  QString noun;
  QString verb;
  QString key;

  // TODO: This does not work for translation...
  //  particularly since len(matches) is known
  if ((formatFlags & FileFormat::Read && formatFlags & FileFormat::Write) ||
      ((formatFlags & FileFormat::Read) == 0 &&
       (formatFlags & FileFormat::Write) == 0)) {
    // Both or neither read/write
    noun = tr("handlers", "File handlers");
    verb = tr("handle", "e.g. file handlers that can 'handle' this file.");
    key = QLatin1String("fileToWrite"); // Just use the write settings
  } else if (formatFlags & FileFormat::Read) {
    // Read
    noun = tr("readers", "File readers");
    verb = tr("read", "e.g. file readers that can 'read' this file.");
    key = QLatin1String("fileToRead");
  } else if (formatFlags & FileFormat::Write) {
    // Write
    noun = tr("writers", "File writers");
    verb = tr("write", "e.g. file writers that can 'write' this file.");
    key = QLatin1String("fileToWrite");
  }

  return selectFileFormat(parentWidget, matches, caption,
                          tr("Multiple %1 found that can %2 this format. "
                             "Which should be used?")
                            .arg(noun, verb),
                          QString("FileFormatDialog/%1/%2"
                                  "/lastUsed")
                            .arg(key, extension),
                          formatPrefix);
}

QString FileFormatDialog::readFileFilter()
{
  static QString readFilter;
  if (readFilter.isEmpty()) {
    vector<const FileFormat*> formats =
      FileFormatManager::instance().fileFormats(FileFormat::Read |
                                                FileFormat::File);

    readFilter =
      generateFilterString(formats, AllFiles | AllFormats | CompressedFiles);
  }

  return readFilter;
}

QString FileFormatDialog::writeFileFilter()
{
  static QString writeFilter;
  if (writeFilter.isEmpty()) {
    vector<const FileFormat*> formats =
      FileFormatManager::instance().fileFormats(FileFormat::Write |
                                                FileFormat::File);

    writeFilter = generateFilterString(formats, WriteFormats | AllFiles);
  }

  return writeFilter;
}

QString FileFormatDialog::generateFilterString(
  const std::vector<const Io::FileFormat*>& ffs,
  FileFormatDialog::FilterStringOptions options)
{
  QString filterString;
  // Create a map that groups the file extensions by name:
  QMultiMap<QString, QString> formatMap;
  for (const auto* ff : ffs) {
    QString name(QString::fromStdString(ff->name()));
    std::vector<std::string> exts = ff->fileExtensions();
    for (auto& eit : exts) {
      QString ext(QString::fromStdString(eit));
      if (!formatMap.values(name).contains(ext)) {
        formatMap.insertMulti(name, ext);
      }
    }
  }

  // This is a list of "extensions" returned by OB that are not actually
  // file extensions, but rather the full filename of the file. These
  // will be used as-is in the filter string, while others will be prepended
  // with "*.".
  QStringList nonExtensions;
  nonExtensions << QStringLiteral("POSCAR")  // VASP input geometry
                << QStringLiteral("CONTCAR") // VASP output geometry
                << QStringLiteral("HISTORY") // DL-POLY history file
                << QStringLiteral("CONFIG")  // DL-POLY config file
    ;

  // This holds all known extensions:
  QStringList allExtensions;

  foreach (const QString& desc, formatMap.uniqueKeys()) {
    QStringList extensions;
    QStringList formatExtensions = formatMap.values(desc);

    // When writing formats, only list one common extension
    // .. to ensure the OS appends the extension to the filename
    if (options & WriteFormats) {
      if (formatExtensions.contains(QStringLiteral("cml")))
        formatExtensions = QStringList("cml");
      else if (formatExtensions.contains(QStringLiteral("mol2")))
        formatExtensions = QStringList("mol2");
      else if (formatExtensions.contains(QStringLiteral("pdb")))
        formatExtensions = QStringList("pdb");
      else if (formatExtensions.contains(QStringLiteral("sdf")))
        formatExtensions = QStringList("sdf");
      else if (formatExtensions.contains(QStringLiteral("xyz")))
        formatExtensions = QStringList("xyz");
    }

    foreach (QString extension, formatExtensions) {
      if (!nonExtensions.contains(extension))
        extension.prepend("*.");
      extensions << extension;
    }
    if (options & AllFormats)
      allExtensions << extensions;
    filterString += QStringLiteral("%1 (%2);;")
                      .arg(desc, extensions.join(QStringLiteral(" ")));
  }

  if (options & AllFiles)
    filterString.prepend(tr("All files") + " (*);;");

  if (options & CompressedFiles) {
    // One entry for every codec rather than a compressed variant of each of
    // the forty-odd chemical formats: the cross product would be an unusable
    // filter string, and the reader does not need the name to be exact.
    QStringList compressedExtensions;
    for (const std::string& ext : Io::compressionExtensions())
      compressedExtensions << ("*." + QString::fromStdString(ext));
    filterString += QStringLiteral("%1 (%2);;")
                      .arg(tr("Compressed files"),
                           compressedExtensions.join(QStringLiteral(" ")));
    if (options & AllFormats)
      allExtensions << compressedExtensions;
  }

  if (options & AllFormats) {
    filterString.prepend((tr("All supported formats") + " (%1);;")
                           .arg(allExtensions.join(QStringLiteral(" "))));
  }

  return filterString;
}

const Io::FileFormat* FileFormatDialog::selectFileFormat(
  QWidget* parentWidget, const std::vector<const Io::FileFormat*>& ffs,
  const QString& caption, const QString& prompt, const QString& settingsKey,
  const QString& formatPrefix)
{
  if (ffs.empty())
    return nullptr;
  else if (ffs.size() == 1)
    return ffs[0];

  // If more than one format found, prompt user to select one.
  QStringList idents;
  for (const auto* ff : ffs) {
    idents << QString::fromStdString(ff->identifier());
  }

  // If there is a format prefix, see if that can reduce the results down.
  QStringList preferred;
  foreach (const QString& id, idents)
    if (id.startsWith(formatPrefix))
      preferred << id;
  if (preferred.size() == 1)
    return ffs[idents.indexOf(preferred.first())];

  // We will only show the dialog if the user is pressing
  //  the shift, control or meta keys.
  if (!(QApplication::keyboardModifiers() &
        (Qt::ShiftModifier | Qt::ControlModifier | Qt::MetaModifier))) {
    // The built-in Generic Output format claims only .out, .output and .log.
    // Those extensions are shared by many programs, so it sniffs the file
    // content (built-in banners plus the "patterns" declared by plugins) and
    // delegates to the right reader. Prefer it over whichever format happened
    // to register first, which could hand a log to the wrong plugin or Open
    // Babel format. Holding a modifier key still shows the full chooser.
    // qtgui cannot link QuantumIO, so match on name and identifier prefix. The
    // prefix keeps Open Babel's "Generic Output file format" and script
    // formats from matching, and unlike the full identifier it survives a read
    // changing the identifier of an instance.
    for (int i = 0; i < static_cast<int>(ffs.size()); ++i) {
      if (ffs[i]->name() == "Generic Output" &&
          idents[i].startsWith("Avogadro:"))
        return ffs[i];
    }

    // use a script format if set (i.e., these override internal)
    // otherwise use internal over Open Babel
    for (int i = 0; i < static_cast<int>(ffs.size()); ++i) {
      if (idents[i].startsWith("User")) {
        return ffs[i];
      } else if (idents[i].startsWith("Avogadro")) {
        return ffs[i];
      } else if (idents[i].startsWith("OpenBabel")) {
        return ffs[i];
      }
    }
    // if we get here, we should show the user the dialog
    //  .. but it should never happen
  }

  // See if they used one before:
  QString lastIdent = settingsKey.isNull()
                        ? QString()
                        : QSettings().value(settingsKey).toString();

  int lastIdentIndex = idents.indexOf(lastIdent);

  // we're going to show the dialog - if there wasn't a choice
  // the default should be the first one
  if (lastIdentIndex < 0)
    lastIdentIndex = 0;

  bool ok;
  QString item = QInputDialog::getItem(parentWidget, caption, prompt, idents,
                                       lastIdentIndex, false, &ok);
  int index = idents.indexOf(item);

  // user cancel
  if (!ok || index < 0 || index + 1 > static_cast<int>(ffs.size()))
    return nullptr;

  // Store chosen reader for next time
  if (!settingsKey.isNull())
    QSettings().setValue(settingsKey, item);

  return ffs[index];
}

} // namespace Avogadro::QtGui
