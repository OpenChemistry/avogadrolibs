/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "commandtestharness.h"

#include "bonding.h"
#include "crystal.h"

#include <avogadro/core/unitcell.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <utility>
#include <vector>

using Avogadro::Index;
using Avogadro::Matrix3;
using Avogadro::Vector3;
using Avogadro::Core::UnitCell;
using Avogadro::QtPlugins::Bonding;
using Avogadro::QtPlugins::Crystal;
using Avogadro::QtPluginsTests::CommandOutcome;
using Avogadro::QtPluginsTests::CommandStatus;
using Avogadro::QtPluginsTests::CommandTestHarness;
using Avogadro::QtPluginsTests::describe;
using Avogadro::QtPluginsTests::expectNear;
using Avogadro::QtPluginsTests::MoleculeSnapshot;
using Avogadro::QtPluginsTests::NoMoleculeMessage;
using Avogadro::QtPluginsTests::recordKnownDeviation;
using Avogadro::QtPluginsTests::recordUndecided;

namespace {

// Every coordinate and cell entry below is a small multiple of a power of
// two, so the fractional conversions are exact in binary; the tolerance only
// allows for the matrix inverse.
constexpr double Tol = 1e-12;

class CrystalCommandTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_harness.buildEmpty();
    m_harness.attach(&m_crystal);
    m_harness.registerCommands();
  }

  // Cubic cell, a = b = c = 4 A, three argon atoms. Ar-Ar pairs are at least
  // 2.83 A apart after wrapping, beyond the Ar-Ar bonding cutoff (Pyykko
  // r_cov 0.96 A each, + 0.45 A tolerance = 2.37 A), so wrapping perceives
  // no bonds.
  //   Ar0 ( 5, -1, 2): fractional (1.25, -0.25, 0.5) -> (0.25, 0.75, 0.5)
  //                    -> (1, 3, 2)
  //   Ar1 ( 3,  1, 2): already inside, unchanged
  //   Ar2 ( 4,  0, 0): fractional (1, 0, 0), on the far face -> (0, 0, 0)
  void buildCubicArgon()
  {
    m_harness.buildEmpty();
    auto* mol = m_harness.molecule();
    mol->setUnitCell(new UnitCell(
      Vector3(4.0, 0.0, 0.0), Vector3(0.0, 4.0, 0.0), Vector3(0.0, 0.0, 4.0)));
    mol->addAtom(18, Vector3(5.0, -1.0, 2.0));
    mol->addAtom(18, Vector3(3.0, 1.0, 2.0));
    mol->addAtom(18, Vector3(4.0, 0.0, 0.0));
  }

  Vector3 position(Index i) const
  {
    return m_harness.molecule()->atomPosition3d(i);
  }

  Crystal m_crystal;
  // Outlive the harness, whose destructor detaches the plugins
  Bonding m_bonding;
  CommandTestHarness m_harness;
};

} // namespace

TEST_F(CrystalCommandTest, registersDocumentedCommands)
{
  const auto registered = m_harness.registerCommands();
  EXPECT_TRUE(m_harness.registrationViolations().isEmpty())
    << m_harness.registrationViolations().join("; ").toStdString();
  EXPECT_EQ(registered.keys(),
            QStringList({ "buildSupercell", "standardCrystalOrientation",
                          "wrapUnitCell" }));
}

TEST_F(CrystalCommandTest, wrapUnitCellUndoRedo)
{
  buildCubicArgon();
  const MoleculeSnapshot before = m_harness.snapshot();

  const CommandOutcome out = m_harness.run("wrapUnitCell");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  expectNear(position(0), Vector3(1.0, 3.0, 2.0), Tol, "Ar0");
  expectNear(position(1), Vector3(3.0, 1.0, 2.0), Tol, "Ar1");
  expectNear(position(2), Vector3(0.0, 0.0, 0.0), Tol, "Ar2");

  const MoleculeSnapshot wrapped = m_harness.snapshot();
  EXPECT_EQ(before.differences(wrapped, false), QStringList({ "coordinates" }));
  EXPECT_EQ(wrapped.undoCount, before.undoCount + 1);

  EXPECT_TRUE(m_harness.undo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(before, false), QStringList());
  EXPECT_TRUE(m_harness.redo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(wrapped), QStringList());
}

// Cell a = (0, 3, 0), b = (-4, 0, 0), c = (0, 0, 5): right-handed
// (a x b = (0, 0, 12), c . (a x b) = 60 > 0), but a is not along x.
// Standard orientation puts a on +x and b in the xy plane: a' = (3, 0, 0),
// b' = (0, 4, 0), c' = (0, 0, det / (|a| b'_y) = 60 / 12 = 5). Atoms keep
// their fractional coordinates: (0, 1.5, 2.5) = 0.5 a + 0.5 c
// -> 0.5 a' + 0.5 c' = (1.5, 0, 2.5).
TEST_F(CrystalCommandTest, standardCrystalOrientationUndoRedo)
{
  auto* mol = m_harness.molecule();
  mol->setUnitCell(new UnitCell(Vector3(0.0, 3.0, 0.0), Vector3(-4.0, 0.0, 0.0),
                                Vector3(0.0, 0.0, 5.0)));
  mol->addAtom(18, Vector3(0.0, 1.5, 2.5));
  const MoleculeSnapshot before = m_harness.snapshot();

  const CommandOutcome out = m_harness.run("standardCrystalOrientation");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);

  Matrix3 expected = Matrix3::Zero();
  expected.diagonal() << 3.0, 4.0, 5.0;
  const Matrix3 cell = m_harness.molecule()->unitCell()->cellMatrix();
  EXPECT_TRUE((cell - expected).cwiseAbs().maxCoeff() <= Tol) << cell;
  expectNear(position(0), Vector3(1.5, 0.0, 2.5), Tol, "Ar0");

  const MoleculeSnapshot oriented = m_harness.snapshot();
  EXPECT_EQ(before.differences(oriented, false),
            QStringList({ "coordinates", "unit cell" }));
  EXPECT_EQ(oriented.undoCount, before.undoCount + 1);

  EXPECT_TRUE(m_harness.undo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(before, false), QStringList());
  EXPECT_TRUE(m_harness.redo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(oriented), QStringList());
}

TEST_F(CrystalCommandTest, unknownCommandIsNotClaimed)
{
  buildCubicArgon();
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const char* name : { "notACommand", "WrapUnitCell" }) {
    const CommandOutcome out = m_harness.run(name);
    EXPECT_FALSE(out.claimed) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

// Decision 2: a second wrapUnitCell moves nothing, so it pushes no undo entry.
TEST_F(CrystalCommandTest, wrapUnitCellTwiceIsANoOp)
{
  buildCubicArgon();
  ASSERT_EQ(m_harness.run("wrapUnitCell").status, CommandStatus::Finished);

  const MoleculeSnapshot before = m_harness.snapshot();
  const CommandOutcome out = m_harness.run("wrapUnitCell");
  EXPECT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  EXPECT_EQ(m_harness.snapshot(), before);
}

// Release plan section 4.2: orienting a cell that is already standard moves
// nothing, but RWMolecule::rotateCellToStandardOrientation() pushes its
// command unconditionally (decision 2: it must not).
TEST_F(CrystalCommandTest, knownDeviationNoOpCrystalEditPushesUndoEntry)
{
  recordKnownDeviation("standardCrystalOrientation on a standard cell "
                       "pushes an undo entry");

  buildCubicArgon();
  const MoleculeSnapshot before = m_harness.snapshot();
  const CommandOutcome out = m_harness.run("standardCrystalOrientation");
  EXPECT_EQ(out.status, CommandStatus::Finished);
  const MoleculeSnapshot after = m_harness.snapshot();
  EXPECT_EQ(before.differences(after, false), QStringList());
  // When this fails, expect out.clean() and after == before.
  EXPECT_EQ(after.undoCount, before.undoCount + 1);
  EXPECT_FALSE(out.clean());
}

// Wrapping clears and re-perceives the bonds, so undo has to bring them back
// along with the positions.
TEST_F(CrystalCommandTest, wrapUnitCellUndoRestoresBonds)
{
  buildCubicArgon();
  // A bond perception would never make (Ar0-Ar1 is 2.83 A before the wrap,
  // beyond the 0.96 + 0.96 + 0.45 = 2.37 A cutoff), so it only survives if
  // undo restores it.
  m_harness.molecule()->addBond(0, 1, 1);
  const MoleculeSnapshot before = m_harness.snapshot();

  const CommandOutcome out = m_harness.run("wrapUnitCell");
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  const MoleculeSnapshot wrapped = m_harness.snapshot();
  EXPECT_TRUE(wrapped.bondPairs.empty());
  EXPECT_EQ(wrapped.undoCount, before.undoCount + 1);

  EXPECT_TRUE(m_harness.undo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(before, false), QStringList());
  EXPECT_TRUE(m_harness.redo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(wrapped), QStringList());
}

// Contract (decision 1): no molecule -> true + commandFailed("No molecule").
TEST_F(CrystalCommandTest, noMoleculeFails)
{
  m_harness.setPluginMolecule(nullptr);
  for (const char* name : { "wrapUnitCell", "standardCrystalOrientation" }) {
    const CommandOutcome out = m_harness.run(name);
    EXPECT_TRUE(out.claimed) << name;
    EXPECT_EQ(out.status, CommandStatus::Failed) << name;
    EXPECT_EQ(out.message, QString(NoMoleculeMessage)) << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
}

TEST_F(CrystalCommandTest, rejectsUnknownOption)
{
  buildCubicArgon();
  QVariantMap badOptions;
  badOptions.insert(QStringLiteral("extra"), 42);
  const auto outcome = m_harness.run("wrapUnitCell", badOptions);
  EXPECT_EQ(outcome.status, CommandStatus::Failed) << describe(outcome);
}

// Without a unit cell both commands fail with an error message instead of
// silently doing nothing.
TEST_F(CrystalCommandTest, noUnitCellReturnsError)
{
  m_harness.molecule()->addAtom(18, Vector3(5.0, -1.0, 2.0));
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const char* name : { "wrapUnitCell", "standardCrystalOrientation" }) {
    const CommandOutcome out = m_harness.run(name);
    EXPECT_TRUE(out.claimed) << name;
    EXPECT_EQ(out.status, CommandStatus::Failed) << name;
    EXPECT_EQ(out.message, QStringLiteral("The molecule has no unit cell."))
      << name;
    EXPECT_TRUE(out.clean()) << name << ": " << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);
}

// The fuzzer's sequence: removeBonds, wrapUnitCell, undo, undo, redo. Deleting
// bonds leaves holes in the unique id table, and wrapUnitCell's replacement
// molecule used to be stored for undo with those ids renumbered, so the
// second undo restored the wrong bonds. Crystal is attached by the fixture and
// Bonding is attached alongside it.
TEST_F(CrystalCommandTest, removeBondsThenWrapUndoUndoRedo)
{
  m_harness.buildMethanol();
  auto* mol = m_harness.molecule();
  // A 6 A cubic cell with H5 (the hydroxyl hydrogen) outside it
  mol->setUnitCell(new UnitCell(Vector3(6.0, 0.0, 0.0), Vector3(0.0, 6.0, 0.0),
                                Vector3(0.0, 0.0, 6.0)));
  mol->setAtomPosition3d(5, Vector3(7.0, 1.0, 1.0));
  mol->setAtomSelected(1, true);
  mol->setAtomSelected(3, true);

  using BondList = std::vector<std::pair<Index, Index>>;
  auto bonds = [mol]() {
    BondList result;
    for (Index i = 0; i < mol->bondCount(); ++i) {
      auto p = mol->bondPair(i);
      result.emplace_back(std::min(p.first, p.second),
                          std::max(p.first, p.second));
    }
    std::sort(result.begin(), result.end());
    return result;
  };
  const BondList original = {
    { 0, 1 }, { 0, 2 }, { 0, 3 }, { 0, 4 }, { 1, 5 }
  };
  ASSERT_EQ(bonds(), original);

  m_harness.attach(&m_bonding);
  CommandOutcome out = m_harness.run("removeBonds");
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  // Every bond to a selected atom (1 or 3) is gone
  const BondList removed = { { 0, 2 }, { 0, 4 } };
  ASSERT_EQ(bonds(), removed);

  out = m_harness.run("wrapUnitCell");
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_TRUE(out.clean()) << describe(out);
  const BondList wrapped = bonds();
  const Vector3 wrappedH = position(5);
  EXPECT_NE(wrappedH, Vector3(7.0, 1.0, 1.0));

  EXPECT_TRUE(m_harness.undo().isEmpty());
  EXPECT_EQ(bonds(), removed);
  EXPECT_EQ(position(5), Vector3(7.0, 1.0, 1.0));

  EXPECT_TRUE(m_harness.undo().isEmpty());
  EXPECT_EQ(bonds(), original);

  EXPECT_TRUE(m_harness.redo().isEmpty());
  EXPECT_EQ(bonds(), removed);

  EXPECT_TRUE(m_harness.redo().isEmpty());
  EXPECT_EQ(bonds(), wrapped);
  EXPECT_EQ(position(5), wrappedH);
}

namespace {

QVariantList triple(double value)
{
  return QVariantList{ value, value, value };
}

// A C=O molecule in a P 21/c cell (hall number 81): four once filled.
void buildAsymmetricUnit(Avogadro::QtGui::Molecule& mol)
{
  mol.setUnitCell(new UnitCell(Vector3(9.0, 0.0, 0.0), Vector3(0.0, 10.0, 0.0),
                               Vector3(0.0, 0.0, 11.0)));
  mol.addAtom(6, Vector3(1.0, 1.5, 2.0));
  mol.addAtom(8, Vector3(2.1, 1.5, 2.0));
  mol.addBond(0, 1, 2);
  mol.setHallNumber(81);
}

} // namespace

TEST_F(CrystalCommandTest, buildSupercellCounts)
{
  buildAsymmetricUnit(*m_harness.molecule());
  const MoleculeSnapshot before = m_harness.snapshot();

  const CommandOutcome out = m_harness.run("buildSupercell", { { "a", 2 } });
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(out.result.value("atomCount").toInt(), 16);
  EXPECT_TRUE(out.result.value("filledFromSymmetry").toBool());
  EXPECT_FALSE(out.result.value("fellBackToAtoms").toBool());
  EXPECT_FALSE(out.result.contains("warning"));
  EXPECT_EQ(m_harness.snapshot().undoCount, before.undoCount + 1);

  EXPECT_TRUE(m_harness.undo().isEmpty());
  EXPECT_EQ(m_harness.snapshot().differences(before, false), QStringList());
}

TEST_F(CrystalCommandTest, buildSupercellRangeAndModes)
{
  for (const char* mode : { "atoms", "centroid", "anyAtom", "allAtoms" }) {
    m_harness.buildEmpty();
    buildAsymmetricUnit(*m_harness.molecule());
    const CommandOutcome out =
      m_harness.run("buildSupercell", { { "rangeMin", triple(-0.5) },
                                        { "rangeMax", triple(1.5) },
                                        { "packingMode", mode } });
    EXPECT_EQ(out.status, CommandStatus::Finished) << mode << describe(out);
    EXPECT_EQ(out.result.value("atomCount").toULongLong(),
              m_harness.molecule()->atomCount());
    EXPECT_GT(m_harness.molecule()->atomCount(), 8u) << mode;
  }
}

TEST_F(CrystalCommandTest, buildSupercellWithoutSpaceGroup)
{
  buildAsymmetricUnit(*m_harness.molecule());
  m_harness.molecule()->setHallNumber(0);

  const MoleculeSnapshot before = m_harness.snapshot();
  CommandOutcome out = m_harness.run(
    "buildSupercell", { { "a", 2 }, { "fillFromSymmetry", true } });
  EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
  EXPECT_EQ(m_harness.snapshot(), before);

  out = m_harness.run("buildSupercell", { { "a", 2 } });
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(out.result.value("atomCount").toInt(), 4);
  EXPECT_FALSE(out.result.value("filledFromSymmetry").toBool());
  EXPECT_TRUE(out.result.contains("warning"));

  out = m_harness.run("buildSupercell",
                      { { "a", 1 }, { "fillFromSymmetry", false } });
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_FALSE(out.result.contains("warning"));
}

// P 1 has nothing to fill, which is not an error.
TEST_F(CrystalCommandTest, buildSupercellP1)
{
  buildAsymmetricUnit(*m_harness.molecule());
  m_harness.molecule()->setHallNumber(1);
  const CommandOutcome out = m_harness.run(
    "buildSupercell", { { "b", 2 }, { "fillFromSymmetry", true } });
  ASSERT_EQ(out.status, CommandStatus::Finished) << describe(out);
  EXPECT_EQ(out.result.value("atomCount").toInt(), 4);
  EXPECT_FALSE(out.result.value("filledFromSymmetry").toBool());
  EXPECT_FALSE(out.result.contains("warning"));
}

TEST_F(CrystalCommandTest, buildSupercellFailures)
{
  const QVariantMap range = { { "rangeMin", triple(0.4) },
                              { "rangeMax", triple(0.5) },
                              { "packingMode", "allAtoms" } };
  const std::vector<std::pair<QVariantMap, QString>> cases = {
    { {}, "Give a, b or c" },
    { { { "rangeMin", triple(0) } }, "Give a, b or c" },
    { { { "a", 2 }, { "rangeMax", triple(1) } }, "not both" },
    { { { "rangeMin", triple(1) }, { "rangeMax", triple(1) } }, "empty" },
    { { { "a", 0 } }, "" },
    { { { "a", 101 } }, "" },
    { range, "Nothing fits" },
    { { { "a", 100 }, { "b", 100 }, { "c", 100 } }, "more than" },
  };
  buildAsymmetricUnit(*m_harness.molecule());
  const MoleculeSnapshot before = m_harness.snapshot();
  for (const auto& [options, message] : cases) {
    const CommandOutcome out = m_harness.run("buildSupercell", options);
    EXPECT_EQ(out.status, CommandStatus::Failed) << describe(out);
    EXPECT_TRUE(out.message.contains(message)) << describe(out);
  }
  EXPECT_EQ(m_harness.snapshot(), before);

  m_harness.buildEmpty();
  m_harness.molecule()->addAtom(18, Vector3(1.0, 1.0, 1.0));
  const CommandOutcome out = m_harness.run("buildSupercell", { { "a", 2 } });
  EXPECT_EQ(out.message, QStringLiteral("The molecule has no unit cell."));
}
