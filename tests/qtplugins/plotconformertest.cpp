/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "fluctuationdialog.h"
#include "plotconformer.h"

#include <avogadro/core/array.h>
#include <avogadro/core/conformerquantity.h>
#include <avogadro/core/residue.h>
#include <avogadro/io/pdbformat.h>
#include <avogadro/qtgui/chartwidget.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <gtest/gtest.h>

#include <QtGui/QAction>
#include <QtGui/QUndoStack>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QLabel>

#include <cmath>
#include <limits>
#include <memory>
#include <string>

using Avogadro::Index;
using Avogadro::Vector3;
using Avogadro::Core::Array;
using Avogadro::QtGui::ChartWidget;
using Avogadro::QtGui::Molecule;
using Avogadro::QtPlugins::FluctuationDialog;
using Avogadro::QtPlugins::FluctuationMode;
using Avogadro::QtPlugins::fluctuationRanges;
using Avogadro::QtPlugins::FluctuationSeries;
using Avogadro::QtPlugins::fluctuationSeries;
using Avogadro::QtPlugins::nearestFluctuationPoint;
using Avogadro::QtPlugins::PlotConformer;

namespace {

const double NotMeasured = std::numeric_limits<double>::quiet_NaN();

// Add a residue of a nitrogen and an atom named CA of element @p alpha.
void addResidue(Molecule& mol, Index number, char chain,
                unsigned char alpha = 6)
{
  std::string name = "ALA";
  auto& residue = mol.addResidue(name, number, chain);
  residue.addResidueAtom("N", mol.addAtom(7));
  residue.addResidueAtom("CA", mol.addAtom(alpha));
}

// Two chains numbered alike, in three coordinate sets where atoms move by
// different amounts.
std::unique_ptr<Molecule> twoChains()
{
  auto mol = std::make_unique<Molecule>();
  addResidue(*mol, 1, 'A');
  addResidue(*mol, 2, 'A');
  addResidue(*mol, 1, 'B');
  addResidue(*mol, 2, 'B');

  for (int frame = 0; frame < 3; ++frame) {
    Array<Vector3> positions;
    for (Index i = 0; i < mol->atomCount(); ++i) {
      const double x = static_cast<double>(i);
      positions.push_back(
        Vector3(x * 2.0, std::sin(x) * 3.0 + 0.1 * frame * x, std::cos(x)));
    }
    mol->setCoordinate3d(positions, frame);
    if (frame == 0)
      mol->setAtomPositions3d(positions);
  }
  return mol;
}

void click(FluctuationDialog& dialog, float x, float y)
{
  auto* chart = dialog.findChild<ChartWidget*>();
  ASSERT_NE(chart, nullptr);
  emit chart->clicked(x, y, Qt::NoModifier);
}

std::vector<Index> selection(const Molecule& mol)
{
  std::vector<Index> result;
  for (Index i = 0; i < mol.atomCount(); ++i) {
    if (mol.atomSelected(i))
      result.push_back(i);
  }
  return result;
}

QString pointText(const FluctuationDialog& dialog)
{
  return dialog.findChild<QLabel*>("pointLabel")->text();
}

// Stretch the last coordinate set, so every fluctuation changes.
void stretch(Molecule& mol)
{
  Array<Vector3> positions = mol.coordinate3d(2);
  for (Index i = 0; i < positions.size(); ++i)
    positions[i][2] += static_cast<double>(i);
  mol.setCoordinate3d(positions, 2);
}

} // namespace

TEST(PlotConformerSeriesTest, oneSeriesPerChain)
{
  auto mol = twoChains();
  const std::vector<double> values{ 0, 1, 0, 2, 0, 3, 0, 4 };
  const auto series = fluctuationSeries(*mol, values, FluctuationMode::Residue);

  ASSERT_EQ(series.size(), 2u);
  EXPECT_EQ(series[0].chain, 'A');
  EXPECT_EQ(series[1].chain, 'B');
  EXPECT_EQ(series[0].x, (std::vector<float>{ 1, 2 }));
  EXPECT_EQ(series[1].x, (std::vector<float>{ 1, 2 }));
  EXPECT_EQ(series[1].y, (std::vector<float>{ 3, 4 }));
  EXPECT_EQ(series[1].items, (std::vector<Index>{ 2, 3 }));
}

TEST(PlotConformerSeriesTest, onlyAlphaCarbons)
{
  Molecule mol;
  addResidue(mol, 1, 'A');
  addResidue(mol, 2, 'A', 20); // a calcium, also named CA
  std::string water = "HOH";
  Index number = 3;
  char chain = 'A';
  mol.addResidue(water, number, chain).addResidueAtom("O", mol.addAtom(8));

  const auto series = fluctuationSeries(mol, std::vector<double>(5, 1.0),
                                        FluctuationMode::Residue);
  ASSERT_EQ(series.size(), 1u);
  EXPECT_EQ(series[0].items, (std::vector<Index>{ 0 }));
}

TEST(PlotConformerSeriesTest, unmeasuredAtomsAreSkipped)
{
  Molecule mol;
  mol.addAtom(6);
  mol.addAtom(6);
  mol.addAtom(6);
  const auto series =
    fluctuationSeries(mol, { 1.0, NotMeasured, 3.0 }, FluctuationMode::Atom);
  ASSERT_EQ(series.size(), 1u);
  EXPECT_EQ(series[0].x, (std::vector<float>{ 1, 3 }));
  EXPECT_EQ(series[0].y, (std::vector<float>{ 1, 3 }));
  EXPECT_TRUE(fluctuationSeries(mol, {}, FluctuationMode::Atom).empty());
}

TEST(PlotConformerSeriesTest, degenerateRanges)
{
  FluctuationSeries point;
  point.x = { 5 };
  point.y = { 0 };
  point.items = { 0 };

  for (const auto& series : { std::vector<FluctuationSeries>{}, { point } }) {
    const auto ranges = fluctuationRanges(series);
    EXPECT_TRUE(std::isfinite(ranges.xMin) && std::isfinite(ranges.xMax));
    EXPECT_LT(ranges.xMin, ranges.xMax);
    EXPECT_GT(ranges.yMax, 0.0f);
    EXPECT_EQ(nearestFluctuationPoint(series, ranges, 0, 0).has_value(),
              !series.empty());
  }
}

TEST(PlotConformerSeriesTest, nearestPointUsesBothAxes)
{
  auto mol = twoChains();
  const auto series = fluctuationSeries(*mol, { 0, 1, 0, 2, 0, 3, 0, 4 },
                                        FluctuationMode::Residue);
  const auto ranges = fluctuationRanges(series);

  auto nearest = nearestFluctuationPoint(series, ranges, 1.0f, 3.1f);
  ASSERT_TRUE(nearest);
  EXPECT_EQ(nearest->series, 1u);
  EXPECT_EQ(nearest->point, 0u);

  nearest = nearestFluctuationPoint(series, ranges, 1.0f, 0.9f);
  ASSERT_TRUE(nearest);
  EXPECT_EQ(nearest->series, 0u);
  EXPECT_EQ(nearest->point, 0u);
}

TEST(PlotConformerDialogTest, residuesByDefaultAtomsWithoutThem)
{
  FluctuationDialog dialog;
  auto mol = twoChains();
  dialog.setMolecule(mol.get());
  dialog.show();
  auto* combo = dialog.findChild<QComboBox*>("modeCombo");
  EXPECT_EQ(combo->count(), 2);
  EXPECT_EQ(dialog.series().size(), 2u);

  Molecule plain;
  plain.addAtom(6);
  plain.addAtom(8);
  plain.setCoordinate3d(Array<Vector3>(2, Vector3::Zero()), 0);
  plain.setCoordinate3d(Array<Vector3>(2, Vector3::Zero()), 1);
  dialog.setMolecule(&plain);
  EXPECT_EQ(combo->count(), 1);
  ASSERT_EQ(dialog.series().size(), 1u);
  EXPECT_EQ(dialog.series()[0].x.size(), 2u);

  // Residues are still what was asked for.
  dialog.setMolecule(mol.get());
  EXPECT_EQ(dialog.series().size(), 2u);
}

TEST(PlotConformerDialogTest, clickSelectsOnlyWithTheSettingOff)
{
  FluctuationDialog dialog;
  auto mol = twoChains();
  dialog.setMolecule(mol.get());
  dialog.show();

  const FluctuationSeries b = dialog.series()[1];
  click(dialog, b.x[1], b.y[1]);
  EXPECT_EQ(selection(*mol), (std::vector<Index>{ 6, 7 }));
  EXPECT_TRUE(pointText(dialog).startsWith("ALA 2, chain B: "));

  // Clicking it again changes nothing, so there is nothing more to undo.
  QUndoStack& undoStack = mol->undoMolecule()->undoStack();
  EXPECT_EQ(undoStack.count(), 1);
  click(dialog, b.x[1], b.y[1]);
  EXPECT_EQ(undoStack.count(), 1);

  // Clicking another point replaces the selection, and is undone by itself.
  click(dialog, b.x[0], b.y[0]);
  EXPECT_EQ(selection(*mol), (std::vector<Index>{ 4, 5 }));
  EXPECT_EQ(undoStack.count(), 2);
  undoStack.undo();
  EXPECT_EQ(selection(*mol), (std::vector<Index>{ 6, 7 }));
  undoStack.undo();
  EXPECT_TRUE(selection(*mol).empty());

  // With the setting on, the selection is what is measured.
  for (Index i = 0; i < mol->atomCount(); ++i)
    mol->setAtomSelected(i, i < 4);
  dialog.findChild<QCheckBox*>("selectedOnlyCheck")->setEnabled(true);
  dialog.findChild<QCheckBox*>("selectedOnlyCheck")->setChecked(true);
  ASSERT_EQ(dialog.series().size(), 1u);
  const FluctuationSeries a = dialog.series()[0];
  click(dialog, a.x[0], a.y[0]);
  EXPECT_EQ(selection(*mol), (std::vector<Index>{ 0, 1, 2, 3 }));
  EXPECT_TRUE(pointText(dialog).startsWith("ALA 1, chain A: "));
  EXPECT_EQ(dialog.series()[0].y, a.y);

  // And a change of selection is measured again.
  mol->setAtomSelected(0, false);
  mol->setAtomSelected(1, false);
  mol->emitChanged(Molecule::Selection);
  ASSERT_EQ(dialog.series().size(), 1u);
  EXPECT_EQ(dialog.series()[0].items, (std::vector<Index>{ 1 }));
}

TEST(PlotConformerDialogTest, playbackDoesNotMeasureAgain)
{
  FluctuationDialog dialog;
  auto mol = twoChains();
  dialog.setMolecule(mol.get());
  dialog.show();
  const std::vector<float> before = dialog.series()[0].y;

  // Edit behind its back, then only show another frame.
  stretch(*mol);
  mol->setCoordinate3d(1);
  mol->emitChanged(Molecule::Atoms | Molecule::Moved | Molecule::Conformer);
  mol->emitChanged(Molecule::Atoms | Molecule::Bonds | Molecule::Added |
                   Molecule::Removed | Molecule::Moved | Molecule::Conformer);
  EXPECT_EQ(dialog.series()[0].y, before);

  mol->emitChanged(Molecule::Atoms | Molecule::Moved);
  EXPECT_NE(dialog.series()[0].y, before);
}

TEST(PlotConformerDialogTest, refreshesWhenShown)
{
  FluctuationDialog dialog;
  auto mol = twoChains();
  dialog.setMolecule(mol.get());
  dialog.show();
  const std::vector<float> before = dialog.series()[0].y;
  dialog.hide();

  stretch(*mol);
  mol->emitChanged(Molecule::Atoms | Molecule::Moved);
  EXPECT_EQ(dialog.series()[0].y, before);
  dialog.show();
  EXPECT_NE(dialog.series()[0].y, before);
}

TEST(PlotConformerDialogTest, moleculeGoesAway)
{
  FluctuationDialog dialog;
  auto mol = twoChains();
  dialog.setMolecule(mol.get());
  dialog.show();
  mol.reset();
  EXPECT_FALSE(dialog.isVisible());
  EXPECT_TRUE(dialog.series().empty());
  click(dialog, 1, 1);

  // Replaced by one with a single frame, or losing all but one.
  mol = twoChains();
  dialog.setMolecule(mol.get());
  dialog.show();
  Molecule single;
  single.addAtom(6);
  dialog.setMolecule(&single);
  EXPECT_FALSE(dialog.isVisible());

  dialog.setMolecule(mol.get());
  dialog.show();
  mol->clearCoordinate3d();
  mol->emitChanged(Molecule::Atoms | Molecule::Modified);
  EXPECT_FALSE(dialog.isVisible());
  EXPECT_TRUE(dialog.series().empty());
}

TEST(PlotConformerDialogTest, actionNeedsSeveralFrames)
{
  PlotConformer plugin;
  ASSERT_EQ(plugin.actions().size(), 2);
  Molecule single;
  single.addAtom(6);
  plugin.setMolecule(&single);
  for (QAction* action : plugin.actions())
    EXPECT_FALSE(action->isEnabled());
  auto mol = twoChains();
  plugin.setMolecule(mol.get());
  for (QAction* action : plugin.actions())
    EXPECT_TRUE(action->isEnabled());
  plugin.setMolecule(nullptr);
}

TEST(PlotConformerDialogTest, villinAlphaCarbons)
{
  Molecule mol;
  Avogadro::Io::PdbFormat pdb;
  ASSERT_TRUE(pdb.readFile(
    std::string(AVOGADRO_DATA_ROOT) + "/data/pdb/villin_N68H.pdb", mol));

  FluctuationDialog dialog;
  dialog.setMolecule(&mol);
  dialog.show();

  ASSERT_EQ(dialog.series().size(), 1u);
  const auto& y = dialog.series()[0].y;
  ASSERT_EQ(y.size(), 35u);
  EXPECT_NEAR(y[0], 0.5245, 0.001);
  EXPECT_NEAR(y[1], 0.4773, 0.001);
  EXPECT_NEAR(y[2], 0.3156, 0.001);
  EXPECT_NEAR(y[34], 0.3607, 0.001);
}
