/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "fetchpdb.h"

#include <gtest/gtest.h>

#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QTimer>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>

#include <algorithm>
#include <cstring>

using Avogadro::QtPlugins::FetchPDB;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;
using Avogadro::QtPluginsTests::MoleculeSnapshot;

namespace {

const QByteArray kValidPdb = "ATOM      1  O   HOH A   1       0.000   0.000   "
                             "0.000  1.00  0.00           "
                             "O\n"
                             "ATOM      2  H1  HOH A   1       0.957   0.000   "
                             "0.000  1.00  0.00           "
                             "H\n"
                             "END\n";

class FakeNetworkReply : public QNetworkReply
{
public:
  FakeNetworkReply(QNetworkAccessManager::Operation op,
                   const QNetworkRequest& req, QByteArray payload,
                   bool readable, QObject* parent = nullptr)
    : QNetworkReply(parent), m_data(std::move(payload))
  {
    setOperation(op);
    setRequest(req);
    setUrl(req.url());
    if (readable)
      open(QIODevice::ReadOnly | QIODevice::Unbuffered);
  }

  void abort() override {}

  qint64 bytesAvailable() const override
  {
    return (m_data.size() - m_pos) + QIODevice::bytesAvailable();
  }

protected:
  qint64 readData(char* data, qint64 maxSize) override
  {
    const qint64 remaining = m_data.size() - m_pos;
    if (remaining <= 0)
      return 0;
    const qint64 count = std::min(remaining, maxSize);
    std::memcpy(data, m_data.constData() + m_pos, static_cast<size_t>(count));
    m_pos += count;
    return count;
  }

private:
  QByteArray m_data;
  qint64 m_pos = 0;
};

class FakeNetworkAccessManager : public QNetworkAccessManager
{
public:
  QByteArray nextPayload;
  bool nextReadable = true;
  int requestCount = 0;
  QUrl lastUrl;

protected:
  QNetworkReply* createRequest(Operation op, const QNetworkRequest& req,
                               QIODevice* outgoingData = nullptr) override
  {
    Q_UNUSED(outgoingData);
    ++requestCount;
    lastUrl = req.url();
    auto* reply =
      new FakeNetworkReply(op, req, nextPayload, nextReadable, this);
    QTimer::singleShot(0, this, [this, reply]() { emit finished(reply); });
    return reply;
  }
};

class FetchPDBCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_fetchPdb.setNetworkAccessManager(&m_network);
    m_harness.buildEmpty();
    m_harness.attach(&m_fetchPdb);
    m_harness.registerCommands();
  }

  void wireMoleculeReady(const QString& tempPattern = QString(),
                         QString* capturedTempFile = nullptr)
  {
    QObject::connect(
      &m_fetchPdb, &FetchPDB::moleculeReady, &m_fetchPdb,
      [this, tempPattern, capturedTempFile]() {
        if (capturedTempFile != nullptr && !tempPattern.isEmpty()) {
          const QStringList entries =
            QDir(QDir::tempPath()).entryList({ tempPattern }, QDir::Files);
          if (!entries.isEmpty()) {
            *capturedTempFile =
              QDir::tempPath() + QDir::separator() + entries.first();
          }
        }
        if (m_fetchPdb.readMolecule(*m_harness.molecule()))
          m_fetchPdb.setMolecule(m_harness.molecule());
      });
  }

  FakeNetworkAccessManager m_network;
  FetchPDB m_fetchPdb;
  CommandTestHarness m_harness;
};

} // namespace

TEST_F(FetchPDBCommandTest, registersDocumentedCommands)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(), QStringList({ "fetchPDB" }));
  EXPECT_EQ(registered.value("fetchPDB"),
            QStringLiteral("Download a structure from the Protein Data Bank."));
}

TEST_F(FetchPDBCommandTest, unknownCommandIsNotClaimed)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const char* name : { "notACommand", "FETCHPDB" }) {
    const CommandOutcome out = m_harness.run(name, { { "code", "1CRN" } });
    EXPECT_FALSE(out.claimed) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_EQ(m_network.requestCount, 0);
  EXPECT_EQ(m_harness.snapshot(), before);
}

TEST_F(FetchPDBCommandTest, rejectsBadOptions)
{
  // Missing required parameter.
  CommandOutcome out = m_harness.run("fetchPDB");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  // Wrong types for 'code'.
  for (const QVariant& bad : { QVariant(1234), QVariant(true) }) {
    out = m_harness.run("fetchPDB", { { "code", bad } });
    EXPECT_TRUE(out.claimed);
    EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
    EXPECT_TRUE(out.clean()) << describe(out);
  }

  // Unknown option.
  out = m_harness.run("fetchPDB", { { "code", "1CRN" }, { "extra", 1 } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("unknown option")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  // Invalid PDB identifiers rejected before any network call.
  for (const char* code :
       { "", "   ", "123", "12345", "0abc", "abcd", "1a-b" }) {
    out = m_harness.run("fetchPDB", { { "code", code } });
    EXPECT_TRUE(out.claimed) << code;
    EXPECT_EQ(out.status, CommandStatus::Failed)
      << code << ": " << describe(out);
    EXPECT_TRUE(out.clean()) << code << ": " << describe(out);
  }

  EXPECT_EQ(m_network.requestCount, 0);
}

TEST_F(FetchPDBCommandTest, worksWithoutActiveMoleculeAndCleansUpTempFile)
{
  m_harness.setPluginMolecule(nullptr);
  m_network.nextPayload = kValidPdb;

  QString capturedTempFile;
  wireMoleculeReady(QStringLiteral("1CRN_*"), &capturedTempFile);

  const CommandOutcome out = m_harness.run("fetchPDB", { { "code", "1CRN" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_TRUE(out.async);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  EXPECT_EQ(m_network.requestCount, 1);
  EXPECT_TRUE(m_network.lastUrl.toString().contains("1CRN"));
  EXPECT_EQ(out.result.value("name").toString(), QStringLiteral("1CRN"));
  EXPECT_EQ(out.result.value("source").toString(), QStringLiteral("rcsb"));
  EXPECT_EQ(out.result.value("atomCount").toInt(), 2);
  EXPECT_EQ(m_harness.molecule()->atomCount(), 2u);

  EXPECT_FALSE(capturedTempFile.isEmpty());
  EXPECT_FALSE(QFile::exists(capturedTempFile))
    << "Temporary file leaked: " << capturedTempFile.toStdString();
}

TEST_F(FetchPDBCommandTest, cleansUpTempFileOnUnreadablePayload)
{
  m_network.nextPayload = "NOT A VALID PDB FILE\n";

  QString capturedTempFile;
  wireMoleculeReady(QStringLiteral("2XYZ_*"), &capturedTempFile);

  const CommandOutcome out = m_harness.run("fetchPDB", { { "code", "2XYZ" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_TRUE(out.async);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("Could not read")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  EXPECT_FALSE(capturedTempFile.isEmpty());
  EXPECT_FALSE(QFile::exists(capturedTempFile))
    << "Temporary file leaked: " << capturedTempFile.toStdString();
}

TEST_F(FetchPDBCommandTest, notFoundPayloadFailsCleanly)
{
  m_network.nextPayload = "Page not found (404)";

  const CommandOutcome out = m_harness.run("fetchPDB", { { "code", "9ZZZ" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_TRUE(out.async);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("could not be found")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
}

TEST_F(FetchPDBCommandTest, unreadableReplyFailsCleanly)
{
  m_network.nextReadable = false;

  const CommandOutcome out = m_harness.run("fetchPDB", { { "code", "1CRN" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_TRUE(out.async);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("Network timeout")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
}
