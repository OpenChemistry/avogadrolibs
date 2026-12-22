/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "networkdatabases.h"

#include <gtest/gtest.h>

#include <QtCore/QTimer>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>

#include <algorithm>
#include <cstring>
#include <deque>

using Avogadro::QtPlugins::NetworkDatabases;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;
using Avogadro::QtPluginsTests::MoleculeSnapshot;

namespace {

const QByteArray kValid3dSdf =
  "water\n"
  "  Avogadro\n"
  "\n"
  "  3  2  0  0  0  0  0  0  0  0999 V2000\n"
  "    0.0000    0.0000    0.1173 O   0  0  0  0  0  0  0  0  0  0  0  0\n"
  "    0.0000    0.7572   -0.4692 H   0  0  0  0  0  0  0  0  0  0  0  0\n"
  "    0.0000   -0.7572   -0.4692 H   0  0  0  0  0  0  0  0  0  0  0  0\n"
  "  1  2  1  0  0  0  0\n"
  "  1  3  1  0  0  0  0\n"
  "M  END\n"
  "$$$$\n";

const QByteArray kFlat2dSdf =
  "water\n"
  "  Avogadro\n"
  "\n"
  "  3  2  0  0  0  0  0  0  0  0999 V2000\n"
  "    0.0000    0.0000    0.0000 O   0  0  0  0  0  0  0  0  0  0  0  0\n"
  "    0.0000    0.7572    0.0000 H   0  0  0  0  0  0  0  0  0  0  0  0\n"
  "    0.0000   -0.7572    0.0000 H   0  0  0  0  0  0  0  0  0  0  0  0\n"
  "  1  2  1  0  0  0  0\n"
  "  1  3  1  0  0  0  0\n"
  "M  END\n"
  "$$$$\n";

struct QueuedResponse
{
  QByteArray payload;
  bool readable = true;
};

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
  void enqueue(QByteArray payload, bool readable = true)
  {
    m_queue.push_back({ std::move(payload), readable });
  }

  QList<QUrl> requestedUrls;

protected:
  QNetworkReply* createRequest(Operation op, const QNetworkRequest& req,
                               QIODevice* outgoingData = nullptr) override
  {
    Q_UNUSED(outgoingData);
    requestedUrls.append(req.url());
    QueuedResponse next;
    if (!m_queue.empty()) {
      next = std::move(m_queue.front());
      m_queue.pop_front();
    }
    auto* reply =
      new FakeNetworkReply(op, req, next.payload, next.readable, this);
    QTimer::singleShot(0, this, [this, reply]() { emit finished(reply); });
    return reply;
  }

private:
  std::deque<QueuedResponse> m_queue;
};

class NetworkDatabasesCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_networkDatabases.setNetworkAccessManager(&m_network);
    m_harness.buildEmpty();
    m_harness.attach(&m_networkDatabases);
    m_harness.registerCommands();
  }

  void wireMoleculeReady()
  {
    QObject::connect(
      &m_networkDatabases, &NetworkDatabases::moleculeReady,
      &m_networkDatabases, [this]() {
        if (m_networkDatabases.readMolecule(*m_harness.molecule())) {
          m_networkDatabases.setMolecule(m_harness.molecule());
        }
      });
  }

  FakeNetworkAccessManager m_network;
  NetworkDatabases m_networkDatabases;
  CommandTestHarness m_harness;
};

} // namespace

TEST_F(NetworkDatabasesCommandTest, registersDocumentedCommands)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(), QStringList({ "fetchByName" }));
  EXPECT_EQ(
    registered.value("fetchByName"),
    QStringLiteral("Download a structure by name from an online database."));
}

TEST_F(NetworkDatabasesCommandTest, unknownCommandIsNotClaimed)
{
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const char* name : { "notACommand", "FETCHBYNAME" }) {
    const CommandOutcome out = m_harness.run(name, { { "name", "caffeine" } });
    EXPECT_FALSE(out.claimed) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_TRUE(m_network.requestedUrls.isEmpty());
  EXPECT_EQ(m_harness.snapshot(), before);
}

TEST_F(NetworkDatabasesCommandTest, rejectsBadOptions)
{
  // Missing required parameter.
  CommandOutcome out = m_harness.run("fetchByName");
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  // Wrong types for 'name'.
  for (const QVariant& bad : { QVariant(42), QVariant(true) }) {
    out = m_harness.run("fetchByName", { { "name", bad } });
    EXPECT_TRUE(out.claimed);
    EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
    EXPECT_TRUE(out.clean()) << describe(out);
  }

  // Unknown option.
  out =
    m_harness.run("fetchByName", { { "name", "caffeine" }, { "extra", 1 } });
  EXPECT_TRUE(out.claimed);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("unknown option")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  // Empty or whitespace-only name rejected before any network call.
  for (const char* name : { "", "   " }) {
    out = m_harness.run("fetchByName", { { "name", name } });
    EXPECT_TRUE(out.claimed) << name;
    EXPECT_EQ(out.status, CommandStatus::Failed)
      << name << ": " << describe(out);
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }

  EXPECT_TRUE(m_network.requestedUrls.isEmpty());
}

TEST_F(NetworkDatabasesCommandTest, worksWithoutActiveMoleculeFromCactus)
{
  m_harness.setPluginMolecule(nullptr);
  m_network.enqueue(kValid3dSdf);
  wireMoleculeReady();

  const CommandOutcome out =
    m_harness.run("fetchByName", { { "name", "water" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_TRUE(out.async);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  ASSERT_EQ(m_network.requestedUrls.size(), 1);
  EXPECT_TRUE(
    m_network.requestedUrls.first().toString().contains("cactus.nci.nih.gov"));
  EXPECT_EQ(out.result.value("name").toString(), QStringLiteral("water"));
  EXPECT_EQ(out.result.value("source").toString(), QStringLiteral("cactus"));
  EXPECT_EQ(out.result.value("atomCount").toInt(), 3);
  EXPECT_EQ(m_harness.molecule()->atomCount(), 3u);
}

TEST_F(NetworkDatabasesCommandTest, fallsBackToPubChemWhenCactusReturns2D)
{
  m_network.enqueue(kFlat2dSdf);
  m_network.enqueue(kValid3dSdf);
  wireMoleculeReady();

  const CommandOutcome out =
    m_harness.run("fetchByName", { { "name", "water" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_TRUE(out.async);
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  ASSERT_EQ(m_network.requestedUrls.size(), 2);
  EXPECT_TRUE(
    m_network.requestedUrls[0].toString().contains("cactus.nci.nih.gov"));
  EXPECT_TRUE(
    m_network.requestedUrls[1].toString().contains("pubchem.ncbi.nlm.nih.gov"));
  EXPECT_EQ(out.result.value("name").toString(), QStringLiteral("water"));
  EXPECT_EQ(out.result.value("source").toString(), QStringLiteral("pubchem"));
  EXPECT_EQ(out.result.value("atomCount").toInt(), 3);
  EXPECT_EQ(m_harness.molecule()->atomCount(), 3u);
}

TEST_F(NetworkDatabasesCommandTest, bothSourcesNotFoundFailsCleanly)
{
  m_network.enqueue("Page not found (404)");
  m_network.enqueue("PUGREST.NotFound");

  const CommandOutcome out =
    m_harness.run("fetchByName", { { "name", "notarealcompound" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_TRUE(out.async);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("could not be found")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(m_network.requestedUrls.size(), 2);
}

TEST_F(NetworkDatabasesCommandTest, unreadableReplyFailsCleanly)
{
  m_network.enqueue(QByteArray(), /* readable = */ false);

  const CommandOutcome out =
    m_harness.run("fetchByName", { { "name", "caffeine" } });
  EXPECT_TRUE(out.claimed);
  EXPECT_TRUE(out.async);
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_TRUE(out.message.contains("Network timeout")) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
}
