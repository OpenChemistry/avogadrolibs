/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "packagemodel.h"

#include <avogadro/core/version.h>
#include <avogadro/qtgui/colortheme.h>
#include <avogadro/qtgui/packagemanager.h>
#include <avogadro/qtgui/tomlparse.h>

#include <QtCore/QDateTime>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QHash>
#include <QtCore/QLocale>
#include <QtCore/QRegularExpression>
#include <QtCore/QStringList>
#include <QtGui/QColor>
#include <QtGui/QFont>
#include <QtWidgets/QApplication>
#include <QtWidgets/QStyle>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <string_view>

using json = nlohmann::json;

namespace Avogadro::QtPlugins {

PackageModel::PackageModel(QObject* parent) : QAbstractTableModel(parent) {}

// ---------------------------------------------------------------------------
// QAbstractTableModel interface
// ---------------------------------------------------------------------------

int PackageModel::rowCount(const QModelIndex& parent) const
{
  return parent.isValid() ? 0 : static_cast<int>(m_entries.size());
}

int PackageModel::columnCount(const QModelIndex& parent) const
{
  return parent.isValid() ? 0 : ColumnCount;
}

QVariant PackageModel::data(const QModelIndex& index, int role) const
{
  if (!index.isValid() || index.row() >= m_entries.size())
    return {};

  const PackageEntry& e = m_entries[index.row()];

  if (role == Qt::TextAlignmentRole && index.column() == StatusColumn)
    return static_cast<int>(Qt::AlignCenter);

  if (role == Qt::DisplayRole && index.column() == StatusColumn)
    return statusIcon(e.status);

  if (role == Qt::ToolTipRole && index.column() == StatusColumn) {
    switch (e.status) {
      case PackageStatus::NotInstalled:
        return tr("Not installed");
      case PackageStatus::Installed:
        return tr("Installed (up to date)");
      case PackageStatus::UpdateAvailable:
        return tr("Update available");
      case PackageStatus::LocalOnly:
        return tr("Installed locally (not in online catalog)");
    }
  }

  if (role == Qt::ToolTipRole && index.column() == NameColumn) {
    if (!versionCompatible(e))
      return tr("Requires Avogadro %1 or later (running %2)")
        .arg(e.minimumAvogadroVersion,
             QString::fromLatin1(Avogadro::version()));
    return {};
  }

  if (role == Qt::ToolTipRole && index.column() == FeaturesColumn) {
    if (e.featureTypes.isEmpty())
      return {};
    // Build one line per feature to clearly map displayed glyphs to labels.
    QStringList labels;
    for (const QString& ft : e.featureTypes) {
      const QString label = featureTypeLabel(ft);
      const QString glyph = featureGlyph(ft);
      if (!glyph.isEmpty())
        labels.append(QStringLiteral("%1\t%2").arg(glyph, label));
      else
        labels.append(label);
    }
    return labels.join(QLatin1Char('\n'));
  }

  // Theme aware red foreground for version-incompatible packages
  if (role == Qt::ForegroundRole && !versionCompatible(e)) {
    if (Avogadro::QtGui::colorTheme() == Avogadro::QtGui::ColorTheme::Dark)
      return QColor("#F99FB0");
    else
      return QColor("#9C0723");
  }

  // Bold font for version-incompatible packages
  if (role == Qt::FontRole && !versionCompatible(e)) {
    QFont f;
    f.setBold(true);
    return f;
  }

  // Warning icon next to the name for version-incompatible packages
  if (role == Qt::DecorationRole && index.column() == NameColumn &&
      !versionCompatible(e)) {
    return QApplication::style()->standardIcon(QStyle::SP_MessageBoxWarning);
  }

  if (role == Qt::DisplayRole) {
    switch (index.column()) {
      case StatusColumn:
        return {};
      case NameColumn:
        return displayName(e.name);
      case AvailableColumn:
        if (e.status == PackageStatus::LocalOnly)
          return e.installedVersion;
        return e.hasRelease ? e.onlineVersion : e.updatedAt;
      case FeaturesColumn: {
        if (e.featureTypes.isEmpty())
          return {};
        QStringList glyphs;
        for (const QString& ft : e.featureTypes) {
          const QString g = featureGlyph(ft);
          if (!g.isEmpty())
            glyphs.append(g);
        }
        return glyphs.join(QLatin1Char(' '));
      }
      case DescriptionColumn:
        return e.description;
      case KeywordsColumn:
        // Hidden, but searched: keep authors here too so that typing a name
        // finds their plugins.
        return (e.keywords + e.authors).join(QStringLiteral(", "));
      default:
        return {};
    }
  }

  return {};
}

bool PackageModel::setData(const QModelIndex& index, const QVariant& /*value*/,
                           int /*role*/)
{
  if (!index.isValid() || index.row() >= m_entries.size())
    return false;

  return false;
}

QVariant PackageModel::headerData(int section, Qt::Orientation orientation,
                                  int role) const
{
  if (orientation != Qt::Horizontal)
    return {};

  if (role == Qt::ToolTipRole && section == FeaturesColumn) {
    const QStringList featureTypes = { QStringLiteral("electrostatic-models"),
                                       QStringLiteral("energy-models"),
                                       QStringLiteral("file-formats"),
                                       QStringLiteral("input-generators"),
                                       QStringLiteral("menu-commands") };
    QStringList lines;
    for (const QString& featureType : featureTypes) {
      const QString label = featureTypeLabel(featureType);
      const QString glyph = featureGlyph(featureType);
      if (!glyph.isEmpty())
        lines.append(QStringLiteral("%1\t%2").arg(glyph, label));
      else
        lines.append(label);
    }
    return tr("Feature icons:\n%1").arg(lines.join(QLatin1Char('\n')));
  }

  if (role != Qt::DisplayRole)
    return {};

  switch (section) {
    case StatusColumn:
      return tr("Status");
    case NameColumn:
      return tr("Name");
    case AvailableColumn:
      return tr("Version");
    case FeaturesColumn:
      return tr("Features");
    case DescriptionColumn:
      return tr("Description");
    case KeywordsColumn:
      return tr("Keywords");
    default:
      return {};
  }
}

Qt::ItemFlags PackageModel::flags(const QModelIndex& index) const
{
  if (!index.isValid())
    return Qt::NoItemFlags;

  return Qt::ItemIsEnabled | Qt::ItemIsSelectable;
}

// ---------------------------------------------------------------------------
// Data loading
// ---------------------------------------------------------------------------

void PackageModel::loadOnlineCatalog(const QByteArray& jsonBytes)
{
  beginResetModel();
  m_entries.clear();

  json root =
    json::parse(jsonBytes.data(), nullptr, /*allow_exceptions=*/false);
  if (root.is_discarded() || !root.is_array()) {
    endResetModel();
    return;
  }

  for (const auto& item : root) {
    if (!item.is_object())
      continue;

    PackageEntry e;
    auto get = [&](const char* key, QString& out) {
      auto it = item.find(key);
      if (it != item.end() && it->is_string())
        out = QString::fromStdString(it->get<std::string>());
    };

    get("name", e.name);
    get("description", e.description);
    get("version", e.onlineVersion);
    get("minimum-avogadro-version", e.minimumAvogadroVersion);

    // git.repo is a clone URL; strip .git suffix for a web base URL
    auto gitIt = item.find("git");
    if (gitIt != item.end() && gitIt->is_object()) {
      auto repoIt = gitIt->find("repo");
      if (repoIt != gitIt->end() && repoIt->is_string()) {
        e.baseUrl = QString::fromStdString(repoIt->get<std::string>());
        if (e.baseUrl.endsWith(QStringLiteral(".git")))
          e.baseUrl.chop(4);
      }
    }

    // src may be either:
    // - object: {url, sha256}
    // - array:  [{url, sha256}, ...] (legacy)
    // Use the first available url.
    auto srcIt = item.find("src");
    const auto setSrcUrl = [&](const json& srcObj) {
      auto urlIt = srcObj.find("url");
      if (urlIt != srcObj.end() && urlIt->is_string()) {
        e.zipballUrl = QString::fromStdString(urlIt->get<std::string>());
        e.hasRelease = true;
      }
    };
    if (srcIt != item.end()) {
      if (srcIt->is_object()) {
        setSrcUrl(*srcIt);
      } else if (srcIt->is_array() && !srcIt->empty() &&
                 srcIt->front().is_object()) {
        setSrcUrl(srcIt->front());
      }
    }

    // readme-url is a GitHub blob page URL; convert to raw for fetching
    get("readme-url", e.readmeUrl);
    if (!e.readmeUrl.isEmpty()) {
      e.readmeUrl.replace(QStringLiteral("github.com"),
                          QStringLiteral("raw.githubusercontent.com"));
      e.readmeUrl.replace(QStringLiteral("/blob/"), QStringLiteral("/"));
    }

    const auto getStringArray = [&](const char* key, QStringList& out) {
      auto it = item.find(key);
      if (it == item.end() || !it->is_array())
        return;
      for (const auto& v : *it) {
        if (v.is_string())
          out.append(QString::fromStdString(v.get<std::string>()));
      }
    };

    getStringArray("feature-types", e.featureTypes);
    getStringArray("keywords", e.keywords);
    getStringArray("authors", e.authors);

    // The index resolves the bug tracker for us, but older copies of it (and
    // any hand-written entry) may carry only [project.urls], so fall back to
    // the same lookup here.
    get("bug-tracker", e.bugTrackerUrl);
    if (e.bugTrackerUrl.isEmpty()) {
      auto urlsIt = item.find("urls");
      if (urlsIt != item.end() && urlsIt->is_object()) {
        QVariantMap urls;
        for (const auto& [label, url] : urlsIt->items()) {
          if (url.is_string())
            urls.insert(QString::fromStdString(label),
                        QString::fromStdString(url.get<std::string>()));
        }
        e.bugTrackerUrl = issueTrackerUrl(urls, e.baseUrl);
      } else {
        e.bugTrackerUrl = issueTrackerUrl({}, e.baseUrl);
      }
    }

    auto dateIt = item.find("last-update");
    if (dateIt != item.end() && dateIt->is_string()) {
      QString raw = QString::fromStdString(dateIt->get<std::string>());
      e.onlineUpdatedAt = QDateTime::fromString(raw, Qt::ISODate);
      e.updatedAt =
        QLocale().toString(e.onlineUpdatedAt.date(), QLocale::ShortFormat);
    }

    e.status = PackageStatus::NotInstalled;
    if (!e.name.isEmpty())
      m_entries.append(e);
  }

  std::sort(m_entries.begin(), m_entries.end(),
            [](const PackageEntry& a, const PackageEntry& b) {
              return a.name.compare(b.name, Qt::CaseInsensitive) < 0;
            });

  endResetModel();
}

void PackageModel::mergeInstalledPackages()
{
  // Use a full model reset because we may be adding or removing LocalOnly rows.
  beginResetModel();

  // First, clear any previously set installed state from catalog entries
  for (PackageEntry& e : m_entries) {
    if (e.status != PackageStatus::LocalOnly) {
      e.installedVersion.clear();
      e.packageKey.clear();
      e.installedDir.clear();
      e.isSymlink = false;
      e.status = PackageStatus::NotInstalled;
    }
  }
  // Remove any previously added LocalOnly entries
  m_entries.removeIf(
    [](const PackageEntry& e) { return e.status == PackageStatus::LocalOnly; });

  QtGui::PackageManager* pm = QtGui::PackageManager::instance();
  const QStringList installed = pm->registeredPackages();

  // Build a single lookup map keyed on the normalized package name.
  // Each catalog entry is indexed by its name and its repo-slug (last segment
  // of baseUrl), both normalized, so "avogenerators" == "generators", etc.
  QHash<QString, int> byNormName;
  for (int i = 0; i < m_entries.size(); ++i) {
    const PackageEntry& e = m_entries[i];
    if (!e.name.isEmpty())
      byNormName.insert(normalizePackageName(e.name), i);
    if (!e.baseUrl.isEmpty()) {
      const QString slug = e.baseUrl.split('/').last();
      if (!slug.isEmpty())
        byNormName.insert(normalizePackageName(slug), i);
    }
  }

  for (const QString& pkgName : installed) {
    QtGui::PackageManager::PackageInfo info = pm->packageInfo(pkgName);

    // Determine if the installed directory is a symlink
    bool symlink = QFileInfo(info.directory).isSymLink();

    // Try to find a matching entry in the online catalog using normalized
    // names.
    int idx = byNormName.value(normalizePackageName(pkgName), -1);

    // Also try the directory base name (handles cases where pkgName != repo
    // name)
    if (idx == -1) {
      const QString dirBase = QFileInfo(info.directory).fileName();
      idx = byNormName.value(normalizePackageName(dirBase), -1);
    }

    if (idx != -1) {
      PackageEntry& e = m_entries[idx];
      e.installedVersion = info.version;
      e.packageKey = pkgName;
      e.installedDir = info.directory;
      e.isSymlink = symlink;
      e.status = computeStatus(e);
      // A catalog entry generated before these fields existed still has the
      // installed copy on disk to fall back to.
      readLocalProjectMetadata(e);
    } else {
      // LocalOnly — installed but not in the online catalog
      PackageEntry e;
      e.name = pkgName;
      e.description = info.description;
      e.installedVersion = info.version;
      e.packageKey = pkgName;
      e.installedDir = info.directory;
      e.isSymlink = symlink;
      e.featureTypes = pm->packageFeatureTypes(pkgName);
      e.status = PackageStatus::LocalOnly;
      readLocalProjectMetadata(e);
      m_entries.append(e);
    }
  }

  std::sort(m_entries.begin(), m_entries.end(),
            [](const PackageEntry& a, const PackageEntry& b) {
              return a.name.compare(b.name, Qt::CaseInsensitive) < 0;
            });

  endResetModel();
}

void PackageModel::loadDownloadStats(const QByteArray& jsonBytes)
{
  json root =
    json::parse(jsonBytes.data(), nullptr, /*allow_exceptions=*/false);
  if (root.is_discarded() || !root.is_object())
    return;

  // A count is only meaningful alongside the window it covers, so both are
  // parsed into locals and committed together below. A partial response must
  // leave the model alone rather than label one response's counts with
  // another response's window.
  auto windowIt = root.find("window_days");
  if (windowIt == root.end() || !windowIt->is_number_integer())
    return;
  const int windowDays = windowIt->get<int>();
  if (windowDays <= 0)
    return;

  auto pluginsIt = root.find("plugins");
  if (pluginsIt == root.end() || !pluginsIt->is_object())
    return;

  // The counter keys on the short plugin name ("ani-energy"), which
  // normalizes to the same key as the catalog name ("avogadro-ani-energy").
  QHash<QString, int> counts;
  for (const auto& [name, stats] : pluginsIt->items()) {
    if (!stats.is_object())
      continue;
    auto recentIt = stats.find("recent");
    if (recentIt != stats.end() && recentIt->is_number_integer())
      counts.insert(normalizePackageName(QString::fromStdString(name)),
                    recentIt->get<int>());
  }

  m_downloadWindowDays = windowDays;
  for (int row = 0; row < m_entries.size(); ++row) {
    PackageEntry& e = m_entries[row];
    // -1 (unknown) rather than 0 for a plugin the counter has never seen:
    // "no data" and "nobody installed it" are different claims.
    e.recentDownloads = counts.value(normalizePackageName(e.name), -1);
  }

  if (!m_entries.isEmpty()) {
    emit dataChanged(index(0, 0), index(m_entries.size() - 1, ColumnCount - 1));
  }
}

// ---------------------------------------------------------------------------
// Accessors
// ---------------------------------------------------------------------------

QString PackageModel::readmeUrl(int row) const
{
  if (row < 0 || row >= m_entries.size())
    return {};
  return m_entries[row].readmeUrl;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

PackageModel::PackageStatus PackageModel::computeStatus(const PackageEntry& e)
{
  if (e.installedDir.isEmpty())
    return PackageStatus::NotInstalled;
  if (e.status == PackageStatus::LocalOnly)
    return PackageStatus::LocalOnly;

  // Prefer semantic version ordering when both versions parse cleanly.
  if (!e.installedVersion.isEmpty() && !e.onlineVersion.isEmpty()) {
    bool semverComparable = false;
    const int cmp =
      compareSemVer(e.installedVersion, e.onlineVersion, semverComparable);
    if (semverComparable)
      return cmp < 0 ? PackageStatus::UpdateAvailable
                     : PackageStatus::Installed;
  }

  // Fallback: if the online catalog update timestamp is newer than the local
  // package metadata file, treat it as an available update.
  if (isOnlineNewerByDate(e))
    return PackageStatus::UpdateAvailable;

  return PackageStatus::Installed;
}

bool PackageModel::isOnlineNewerByDate(const PackageEntry& e)
{
  if (!e.onlineUpdatedAt.isValid() || e.installedDir.isEmpty())
    return false;

  QDateTime localModified;
  const QFileInfo pyproject(e.installedDir + QStringLiteral("/pyproject.toml"));
  if (pyproject.exists())
    localModified = pyproject.lastModified();
  if (!localModified.isValid())
    localModified = QFileInfo(e.installedDir).lastModified();
  if (!localModified.isValid())
    return false;

  return e.onlineUpdatedAt > localModified;
}

bool PackageModel::parseSemVer(const QString& version, int& major, int& minor,
                               int& patch)
{
  static const QRegularExpression re(
    QStringLiteral("^v?(\\d+)\\.(\\d+)(?:\\.(\\d+))?(?:[-+].*)?$"));
  const QRegularExpressionMatch match = re.match(version.trimmed());
  if (!match.hasMatch())
    return false;

  bool okMajor = false;
  bool okMinor = false;
  bool okPatch = true;
  major = match.captured(1).toInt(&okMajor);
  minor = match.captured(2).toInt(&okMinor);
  patch = match.captured(3).isEmpty() ? 0 : match.captured(3).toInt(&okPatch);
  return okMajor && okMinor && okPatch;
}

int PackageModel::compareSemVer(const QString& lhs, const QString& rhs,
                                bool& ok)
{
  int lhsMajor = 0;
  int lhsMinor = 0;
  int lhsPatch = 0;
  int rhsMajor = 0;
  int rhsMinor = 0;
  int rhsPatch = 0;

  const bool lhsValid = parseSemVer(lhs, lhsMajor, lhsMinor, lhsPatch);
  const bool rhsValid = parseSemVer(rhs, rhsMajor, rhsMinor, rhsPatch);
  ok = lhsValid && rhsValid;
  if (!ok)
    return 0;

  if (lhsMajor != rhsMajor)
    return lhsMajor < rhsMajor ? -1 : 1;
  if (lhsMinor != rhsMinor)
    return lhsMinor < rhsMinor ? -1 : 1;
  if (lhsPatch != rhsPatch)
    return lhsPatch < rhsPatch ? -1 : 1;
  return 0;
}

QString PackageModel::statusIcon(PackageStatus status)
{
  switch (status) {
    case PackageStatus::NotInstalled:
      return QStringLiteral("\u2795"); // ➕ heavy plus sign
    case PackageStatus::Installed:
      return QStringLiteral("\u2705"); // ✅ white check mark
    case PackageStatus::UpdateAvailable:
      return QStringLiteral("\u2757"); // ❗ red exclamation mark
    case PackageStatus::LocalOnly:
      return QStringLiteral("\U0001F4C1"); // 📁 file folder
  }
  return {};
}

// Common Avogadro prefixes, longest first to avoid partial matches.
static const char* s_avoPrefixes[] = { "avogadro-", "avogadro_", "avogadro",
                                       "avo-",      "avo_",      "avo" };

/// Return the length of the first matching prefix, or 0 if none match.
static int avoPrefixLength(const QString& name, Qt::CaseSensitivity cs)
{
  for (const char* prefix : s_avoPrefixes) {
    const QLatin1String p(prefix);
    if (name.startsWith(p, cs))
      return p.size();
  }
  return 0;
}

QString PackageModel::normalizePackageName(const QString& name)
{
  QString n = name.toLower();
  int len = avoPrefixLength(n, Qt::CaseSensitive);
  if (len > 0)
    n = n.mid(len);
  // Fold hyphens and underscores so "my-plugin" == "my_plugin".
  n.replace('-', '_');
  return n;
}

QString PackageModel::displayName(const QString& name)
{
  int len = avoPrefixLength(name, Qt::CaseInsensitive);
  if (len > 0)
    return name.mid(len);
  return name;
}

QString PackageModel::featureTypeLabel(const QString& featureType)
{
  if (featureType == QLatin1String("electrostatic-models"))
    return tr("Electrostatics");
  if (featureType == QLatin1String("energy-models"))
    return tr("Energy Models");
  if (featureType == QLatin1String("file-formats"))
    return tr("File Formats");
  if (featureType == QLatin1String("input-generators"))
    return tr("Input Generators");
  if (featureType == QLatin1String("menu-commands"))
    return tr("Commands");
  // Unknown feature type — return as-is (capitalized for readability)
  if (featureType.isEmpty())
    return {};
  QString label = featureType;
  label[0] = label[0].toUpper();
  return label.replace('-', ' ');
}

QString PackageModel::featureGlyph(const QString& featureType)
{
  if (featureType == QLatin1String("electrostatic-models"))
    return QStringLiteral("\u26A1"); // ⚡ LIGHTNING BOLT
  if (featureType == QLatin1String("energy-models"))
    return QStringLiteral("E");
  if (featureType == QLatin1String("file-formats"))
    return QStringLiteral("\U0001F4C4"); // 📄 PAGE FACING UP
  if (featureType == QLatin1String("input-generators"))
    return QStringLiteral("\u269B"); // ⚛ ATOM SYMBOL
  if (featureType == QLatin1String("menu-commands"))
    return QStringLiteral("\u2630"); // ☰ TRIGRAM / HAMBURGER MENU
  return {};
}

// [project.urls] labels that name an issue tracker, in order of preference.
// PyPI matches these case- and punctuation-insensitively, and plugins use
// every spelling of them, so compare on a normalized form.
static const char* s_issueUrlKeys[] = { "issues",     "issuetracker",
                                        "bugtracker", "bugreports",
                                        "bugs",       "tracker" };

QString PackageModel::issueTrackerUrl(const QVariantMap& urls,
                                      const QString& repoUrl)
{
  QHash<QString, QString> normalized;
  for (auto it = urls.constBegin(); it != urls.constEnd(); ++it) {
    QString label = it.key().toLower();
    static const QRegularExpression separators(QStringLiteral("[-_. ]+"));
    label.remove(separators);
    const QString url = it.value().toString();
    if (!url.isEmpty())
      normalized.insert(label, url);
  }

  for (const char* key : s_issueUrlKeys) {
    const QString url = normalized.value(QLatin1String(key));
    if (!url.isEmpty())
      return url;
  }

  // Almost no plugin declares a tracker of its own yet, so the GitHub issue
  // form is the common path rather than the exception.
  if (repoUrl.startsWith(QLatin1String("https://github.com/")))
    return repoUrl + QStringLiteral("/issues/new");

  return {};
}

void PackageModel::readLocalProjectMetadata(PackageEntry& entry)
{
  if (entry.installedDir.isEmpty())
    return;
  if (!entry.authors.isEmpty() && !entry.keywords.isEmpty() &&
      !entry.bugTrackerUrl.isEmpty())
    return;

  QFile tomlFile(entry.installedDir + QStringLiteral("/pyproject.toml"));
  if (!tomlFile.open(QIODevice::ReadOnly))
    return;
  const QByteArray content = tomlFile.readAll();

  bool ok = false;
  const QVariantMap project =
    QtGui::parseTomlString(
      std::string_view(content.constData(), content.size()), &ok)
      .value(QStringLiteral("project"))
      .toMap();
  if (!ok || project.isEmpty())
    return;

  if (entry.authors.isEmpty()) {
    // [[project.authors]] entries are tables; only the names are shown.
    const QVariantList authors =
      project.value(QStringLiteral("authors")).toList();
    for (const QVariant& author : authors) {
      const QString name =
        author.toMap().value(QStringLiteral("name")).toString();
      if (!name.isEmpty())
        entry.authors.append(name);
    }
  }

  if (entry.keywords.isEmpty()) {
    const QVariantList keywords =
      project.value(QStringLiteral("keywords")).toList();
    for (const QVariant& keyword : keywords) {
      const QString text = keyword.toString();
      if (!text.isEmpty())
        entry.keywords.append(text);
    }
  }

  if (entry.bugTrackerUrl.isEmpty()) {
    entry.bugTrackerUrl = issueTrackerUrl(
      project.value(QStringLiteral("urls")).toMap(), entry.baseUrl);
  }
}

bool PackageModel::versionCompatible(const PackageEntry& e)
{
  if (e.minimumAvogadroVersion.isEmpty())
    return true;
  bool ok = false;
  const int cmp = compareSemVer(QString::fromLatin1(Avogadro::version()),
                                e.minimumAvogadroVersion, ok);
  // If either string didn't parse as semver, assume compatible.
  return !ok || cmp >= 0;
}

} // namespace Avogadro::QtPlugins
