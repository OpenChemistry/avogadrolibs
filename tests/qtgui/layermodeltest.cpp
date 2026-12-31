/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/avogadrocore.h>
#include <avogadro/core/layermanager.h>
#include <avogadro/core/moleculeinfo.h>
#include <avogadro/qtgui/layermodel.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <QtCore/QCoreApplication>
#include <QtGui/QGuiApplication>

#include <limits>
#include <utility>
#include <vector>

using Avogadro::MaxIndex;
using Avogadro::Core::LayerManager;
using Avogadro::QtGui::LayerModel;
using Avogadro::QtGui::Molecule;
using Avogadro::QtGui::RWMolecule;

namespace {

class LayerModelTest : public ::testing::Test, protected LayerManager
{
protected:
  void SetUp() override { m_activeInfo.reset(); }
};

// 3 layers (ids 0,1,2); "Plugin" is enabled only on layer 0. So
// activeMoleculeNames() -- and therefore the model's rows -- are:
//   row 0: (layer 0, "Layer")
//   row 1: (layer 0, "Plugin")
//   row 2: (layer 1, "Layer")
//   row 3: (layer 2, "Layer")
//   row 4: synthetic "+" row (no backing layer; see data()'s
//          idx.row() == names.size() special case)
// Row index and layer id therefore diverge from row 2 onward: this is what
// lets the tests below actually prove that flipVisible()/flipLocked()/
// setActiveLayer()/removeItem() translate a row through
// activeMoleculeNames()[row].first rather than using the row number as a
// layer id directly.
void buildThreeLayerMoleculeWithPluginRow(LayerModel& model, Molecule& molecule)
{
  molecule.addAtom(1);
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol);
  model.addLayer(rwmol);

  auto info = LayerManager::getMoleculeInfo(&molecule);
  info->enable["Plugin"] = { true, false, false };
  // Nothing signals Molecule::changed for a direct MoleculeInfo edit like
  // this one (real plugin code goes through PluginLayerManager::setEnabled(),
  // which is just as quiet), so m_item would otherwise stay stale; refresh it
  // explicitly the way updateRows()'s own doc comment expects a caller to.
  model.updateRows();
}

} // namespace

// See the row <-> layer mapping documented on
// buildThreeLayerMoleculeWithPluginRow above. Without any plugin rows,
// activeMoleculeNames() has one "Layer" entry per layer, so for L layers:
// items()/rowCount() == L + 1 (the extra row is the "+" add-layer row from
// updateRows()) and layerCount() == L.
TEST_F(LayerModelTest, RowCountTracksAddAndRemove)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();

  EXPECT_EQ(model.layerCount(), 1u);
  EXPECT_EQ(model.items(), 2u);
  EXPECT_EQ(model.rowCount(QModelIndex()), 2);

  model.addLayer(rwmol);
  EXPECT_EQ(model.layerCount(), 2u);
  EXPECT_EQ(model.items(), 3u);
  EXPECT_EQ(model.rowCount(QModelIndex()), 3);

  model.removeItem(0, rwmol); // row 0 is layer 0's header row
  EXPECT_EQ(model.layerCount(), 1u);
  EXPECT_EQ(model.items(), 2u);
  EXPECT_EQ(model.rowCount(QModelIndex()), 2);
}

TEST_F(LayerModelTest, SetActiveLayerUsesLayerIdNotRowIndex)
{
  Molecule molecule;
  LayerModel model;
  buildThreeLayerMoleculeWithPluginRow(model, molecule);
  auto* rwmol = molecule.undoMolecule();
  ASSERT_EQ(model.items(), 5u);

  // Row 3 is layer 2's header row (see the mapping comment above). A bug
  // that used the row index as the layer id would instead point the active
  // layer at the not-yet-existing layer 3.
  model.setActiveLayer(3, rwmol);
  EXPECT_EQ(LayerManager::getMoleculeLayer(&molecule).activeLayer(), 2u);
}

// Row 4 is the synthetic "+" row, which has no layer behind it.
TEST_F(LayerModelTest, SetActiveLayerRowOutOfRangeIsIgnored)
{
  Molecule molecule;
  LayerModel model;
  buildThreeLayerMoleculeWithPluginRow(model, molecule);
  auto* rwmol = molecule.undoMolecule();
  const size_t before = LayerManager::getMoleculeLayer(&molecule).activeLayer();

  for (int row : { -1, 4, 5, 1000 }) {
    model.setActiveLayer(row, rwmol);
    EXPECT_EQ(LayerManager::getMoleculeLayer(&molecule).activeLayer(), before)
      << "row " << row;
  }
}

namespace {
struct ReceiverCountingMolecule : public Molecule
{
  using QObject::receivers;
};
} // namespace

// The GUI calls addMolecule() every time the user switches back to a
// molecule; each call must not add another updateRows() connection.
TEST_F(LayerModelTest, AddMoleculeAgainDoesNotDuplicateConnection)
{
  ReceiverCountingMolecule molecule;
  molecule.addAtom(6);
  LayerModel model;
  const char* changed = SIGNAL(changed(unsigned int));

  model.addMolecule(&molecule);
  const int once = molecule.receivers(changed);
  model.addMolecule(&molecule);
  model.addMolecule(&molecule);
  EXPECT_EQ(molecule.receivers(changed), once);
}

TEST_F(LayerModelTest, RemoveItemUsesLayerIdNotRowIndex)
{
  Molecule molecule;
  LayerModel model;
  buildThreeLayerMoleculeWithPluginRow(model, molecule);
  auto* rwmol = molecule.undoMolecule();
  ASSERT_EQ(model.items(), 5u);

  model.removeItem(3, rwmol); // layer 2's header row -> removes layer id 2
  EXPECT_EQ(model.layerCount(), 2u);
  EXPECT_EQ(model.items(), 4u);
}

// removeItem()'s row bound must reject both the "+" row (row == names.size(),
// i.e. row == m_item - 1) and anything past it: only 0..names.size()-1 index
// real layers.
TEST_F(LayerModelTest, RemoveItemRowAtOrPastItemsIsIgnored)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol); // 2 layers; m_item == 3 (2 header rows + "+")
  ASSERT_EQ(model.items(), 3u);

  model.removeItem(static_cast<int>(model.items()), rwmol); // one past "+"
  EXPECT_EQ(model.layerCount(), 2u);
  EXPECT_EQ(model.items(), 3u);

  model.removeItem(static_cast<int>(model.items()) - 1, rwmol); // the "+" row
  EXPECT_EQ(model.layerCount(), 2u);
  EXPECT_EQ(model.items(), 3u);
}

TEST_F(LayerModelTest, FlipVisibleTogglesCorrectLayer)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol); // layer 1; no plugin rows, so row N == layer N

  ASSERT_TRUE(model.visible(0));
  ASSERT_TRUE(model.visible(1));

  model.flipVisible(1);
  EXPECT_TRUE(model.visible(0));
  EXPECT_FALSE(model.visible(1));
}

// Rows past the last layer (row 4 is the synthetic "+" row) must be ignored,
// not read past the end of the layer names.
TEST_F(LayerModelTest, FlipRowOutOfRangeIsIgnored)
{
  Molecule molecule;
  LayerModel model;
  buildThreeLayerMoleculeWithPluginRow(model, molecule);
  auto info = LayerManager::getMoleculeInfo(&molecule);
  const auto visible = info->visible;
  const auto locked = info->locked;

  for (size_t row : { size_t(4), size_t(5), size_t(1000) }) {
    model.flipVisible(row);
    model.flipLocked(row);
  }
  EXPECT_EQ(info->visible, visible);
  EXPECT_EQ(info->locked, locked);
}

TEST_F(LayerModelTest, FlipLockedTogglesCorrectLayer)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol); // layer 1; no plugin rows, so row N == layer N

  model.flipLocked(0);

  // locked() is protected on RWLayerManager (and so on LayerModel), so read
  // the bookkeeping directly.
  auto info = LayerManager::getMoleculeInfo(&molecule);
  ASSERT_EQ(info->locked.size(), 2u);
  EXPECT_TRUE(info->locked[0]);
  EXPECT_FALSE(info->locked[1]);
}

TEST_F(LayerModelTest, SwitchingMoleculesShowsRightLayers)
{
  Molecule molA;
  molA.addAtom(1);
  Molecule molB;
  molB.addAtom(1);

  LayerModel model;
  model.addMolecule(&molA);
  auto* rwA = molA.undoMolecule();
  model.addLayer(rwA); // molA: 2 layers

  model.addMolecule(&molB); // switch to molB
  auto* rwB = molB.undoMolecule();
  EXPECT_EQ(model.layerCount(), 1u); // molB starts with a single layer
  EXPECT_EQ(model.items(), 2u);

  model.addLayer(rwB);
  model.addLayer(rwB); // molB: 3 layers
  EXPECT_EQ(model.layerCount(), 3u);

  model.addMolecule(&molA);          // switch back
  EXPECT_EQ(model.layerCount(), 2u); // molA's own state, not molB's
  EXPECT_EQ(model.items(), 3u);
}

TEST_F(LayerModelTest, DataDisplayRoleForLayerNameColumn)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol); // 2 layers: rows 0,1 are headers, row 2 is "+"

  QModelIndex idx0 = model.index(0, LayerModel::Name);
  EXPECT_EQ(model.data(idx0, Qt::DisplayRole).toString().toStdString(),
            "Layer 1"); // 1-based display, 0-based internally
  QModelIndex idx1 = model.index(1, LayerModel::Name);
  EXPECT_EQ(model.data(idx1, Qt::DisplayRole).toString().toStdString(),
            "Layer 2");
}

// Every column except Name only ever returns something for
// Qt::DecorationRole (an icon), which these tests deliberately never request
// (see the qtgui test rules). Any other role must come back empty.
TEST_F(LayerModelTest, DataNonNameColumnsHaveNoDisplayOrEditContent)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);

  for (int col : { LayerModel::Menu, LayerModel::Visible, LayerModel::Lock,
                   LayerModel::Remove }) {
    QModelIndex idx = model.index(0, col);
    SCOPED_TRACE(col);
    EXPECT_FALSE(model.data(idx, Qt::DisplayRole).isValid());
    EXPECT_FALSE(model.data(idx, Qt::EditRole).isValid());
  }
}

TEST_F(LayerModelTest, DataInvalidIndexReturnsInvalidVariant)
{
  LayerModel model;
  EXPECT_FALSE(model.data(QModelIndex(), Qt::DisplayRole).isValid());
}

// index()'s valid rows are 0..m_item-1 (one "Layer" row per layer, plus the
// trailing "+" row at row == m_item - 1); row == m_item and beyond must come
// back invalid rather than a usable index into rows that do not exist.
TEST_F(LayerModelTest, IndexAtItemsAndBeyondReturnsInvalid)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol); // 2 layers; m_item == 3 (2 header rows + "+")
  ASSERT_EQ(model.items(), 3u);

  const int plusRow = static_cast<int>(model.items()) - 1;
  EXPECT_TRUE(model.index(plusRow, LayerModel::Name).isValid());
  EXPECT_FALSE(
    model.index(static_cast<int>(model.items()), LayerModel::Name).isValid());
  EXPECT_FALSE(
    model.index(static_cast<int>(model.items()) + 1, LayerModel::Name)
      .isValid());
}

// data()'s row bound must independently reject the same out-of-range rows
// index() does, since a hand-built QModelIndex does not have to come from
// index(). Only row == names.size() (the "+" row) is special-cased; anything
// beyond it must not index the local `names` array out of bounds.
namespace {
// index() refuses rows past the end, so forging one is the only way to reach
// data()'s own row check.
struct IndexForgingLayerModel : public LayerModel
{
  using LayerModel::createIndex;
};
} // namespace

TEST_F(LayerModelTest, DataAtItemsAndBeyondReturnsInvalidVariant)
{
  Molecule molecule;
  molecule.addAtom(1);
  IndexForgingLayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol); // 2 layers; m_item == 3 (2 header rows + "+")
  ASSERT_EQ(model.items(), 3u);

  const int plusRow = static_cast<int>(model.items()) - 1;
  QModelIndex plusIdx = model.index(plusRow, LayerModel::Name);
  // The "+" row only ever has a decoration icon on column 0.
  EXPECT_FALSE(model.data(plusIdx, Qt::DisplayRole).isValid());

  EXPECT_FALSE(model.index(plusRow + 1, LayerModel::Name).isValid());

  QModelIndex pastEnd = model.createIndex(plusRow + 1, LayerModel::Name);
  ASSERT_TRUE(pastEnd.isValid());
  EXPECT_FALSE(model.data(pastEnd, Qt::DisplayRole).isValid());
}

TEST_F(LayerModelTest, FlagsAreAlwaysItemIsEnabled)
{
  LayerModel model;
  for (int col = 0; col < 6; ++col) {
    SCOPED_TRACE(col);
    EXPECT_EQ(model.flags(model.index(0, col)), Qt::ItemIsEnabled);
  }
  EXPECT_EQ(model.flags(QModelIndex()), Qt::ItemIsEnabled);
}

// See the row <-> layer mapping documented on
// buildThreeLayerMoleculeWithPluginRow above: this is the divergence case
// layerForRow() exists to handle, now exercised directly rather than only
// through setActiveLayer()/removeItem().
TEST_F(LayerModelTest, LayerForRowTranslatesPerPluginSubRows)
{
  Molecule molecule;
  LayerModel model;
  buildThreeLayerMoleculeWithPluginRow(model, molecule);
  ASSERT_EQ(model.items(), 5u);

  EXPECT_EQ(model.layerForRow(0), 0u);       // layer 0's header row
  EXPECT_EQ(model.layerForRow(1), 0u);       // layer 0's "Plugin" sub-row
  EXPECT_EQ(model.layerForRow(2), 1u);       // layer 1's header row
  EXPECT_EQ(model.layerForRow(3), 2u);       // layer 2's header row
  EXPECT_EQ(model.layerForRow(4), MaxIndex); // the synthetic "+" row
  EXPECT_EQ(model.layerForRow(5), MaxIndex); // past the "+" row
  EXPECT_EQ(model.layerForRow(-1), MaxIndex);
}

TEST_F(LayerModelTest, SetLayerVisibleRoundTripsAndNoOpsOnSameValue)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol); // layer 1

  ASSERT_TRUE(model.layerVisible(0));
  ASSERT_TRUE(model.layerVisible(1));

  model.setLayerVisible(1, false);
  EXPECT_TRUE(model.layerVisible(0)); // layer 0 untouched
  EXPECT_FALSE(model.layerVisible(1));

  // Setting to the same value again must not flip it back.
  model.setLayerVisible(1, false);
  EXPECT_FALSE(model.layerVisible(1));

  model.setLayerVisible(1, true);
  EXPECT_TRUE(model.layerVisible(1));
}

TEST_F(LayerModelTest, SetLayerLockedRoundTripsAndNoOpsOnSameValue)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol); // layer 1

  ASSERT_FALSE(model.layerLocked(0));
  ASSERT_FALSE(model.layerLocked(1));

  model.setLayerLocked(1, true);
  EXPECT_FALSE(model.layerLocked(0)); // layer 0 untouched
  EXPECT_TRUE(model.layerLocked(1));

  // Setting to the same value again must not flip it back.
  model.setLayerLocked(1, true);
  EXPECT_TRUE(model.layerLocked(1));

  model.setLayerLocked(1, false);
  EXPECT_FALSE(model.layerLocked(1));
}

// layerForRow() returns MaxIndex for a row that names no layer, and every
// layer id based accessor must treat that -- or any other out-of-range id --
// as harmless rather than reading or writing out of bounds.
TEST_F(LayerModelTest, OutOfRangeLayerIdIsHarmless)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();

  auto info = LayerManager::getMoleculeInfo(&molecule);
  const auto visible = info->visible;
  const auto locked = info->locked;
  const size_t layerCountBefore = model.layerCount();

  EXPECT_TRUE(model.layerVisible(MaxIndex)); // same default as a fresh layer
  EXPECT_FALSE(model.layerLocked(MaxIndex)); // same default as a fresh layer

  model.setLayerVisible(MaxIndex, false);
  model.setLayerLocked(MaxIndex, true);
  model.setActiveLayerId(MaxIndex, rwmol);
  model.removeLayerId(MaxIndex, rwmol);

  EXPECT_EQ(info->visible, visible);
  EXPECT_EQ(info->locked, locked);
  EXPECT_EQ(model.layerCount(), layerCountBefore);
}

// Views only repaint a layer's visibility/lock icon when told to, and the
// icon sits on the layer's header row, not at row == layer id.
TEST_F(LayerModelTest, SetLayerVisibleAndLockedNotifyHeaderRowOnce)
{
  Molecule molecule;
  LayerModel model;
  buildThreeLayerMoleculeWithPluginRow(model, molecule);

  std::vector<std::pair<int, int>> changed;
  QObject::connect(
    &model, &LayerModel::dataChanged,
    [&changed](const QModelIndex& topLeft, const QModelIndex& bottomRight) {
      EXPECT_EQ(topLeft, bottomRight);
      changed.emplace_back(topLeft.row(), topLeft.column());
    });

  model.setLayerVisible(1, false);
  ASSERT_EQ(changed.size(), 1u);
  EXPECT_EQ(changed[0].first, 2); // layer 1's header row, after "Plugin"
  EXPECT_EQ(changed[0].second, static_cast<int>(LayerModel::Visible));

  model.setLayerLocked(2, true);
  ASSERT_EQ(changed.size(), 2u);
  EXPECT_EQ(changed[1].first, 3);
  EXPECT_EQ(changed[1].second, static_cast<int>(LayerModel::Lock));

  // Unchanged values and out-of-range layers notify nobody.
  model.setLayerVisible(1, false);
  model.setLayerLocked(2, true);
  model.setLayerVisible(MaxIndex, false);
  EXPECT_EQ(changed.size(), 2u);
}

// A size_t row past INT_MAX must not wrap around to a real row.
TEST_F(LayerModelTest, FlipRowPastIntMaxIsIgnored)
{
  Molecule molecule;
  LayerModel model;
  buildThreeLayerMoleculeWithPluginRow(model, molecule);

  const size_t wrapsToRow2 =
    (static_cast<size_t>(std::numeric_limits<unsigned int>::max()) + 1) + 2;
  if (wrapsToRow2 <= 2)
    GTEST_SKIP() << "size_t is 32 bits";

  model.flipVisible(wrapsToRow2);
  model.flipLocked(wrapsToRow2);
  EXPECT_TRUE(model.layerVisible(1));
  EXPECT_FALSE(model.layerLocked(1));
}

// An id at or past layerCount() must return before the manager, which
// would otherwise leave an empty entry on the undo stack.
TEST_F(LayerModelTest, OutOfRangeLayerIdPushesNoUndo)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol);

  const int undoCount = rwmol->undoStack().count();
  const size_t activeBefore =
    LayerManager::getMoleculeLayer(&molecule).activeLayer();

  model.setActiveLayerId(model.layerCount(), rwmol);
  model.removeLayerId(model.layerCount(), rwmol);

  EXPECT_EQ(rwmol->undoStack().count(), undoCount);
  EXPECT_EQ(model.layerCount(), 2u);
  EXPECT_EQ(LayerManager::getMoleculeLayer(&molecule).activeLayer(),
            activeBefore);
}

// A layer with a name shows it; one without keeps the numbered default.
TEST_F(LayerModelTest, DataDisplayRoleShowsTheLayerNameWhenThereIsOne)
{
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  model.addLayer(molecule.undoMolecule());
  auto info = LayerManager::getMoleculeInfo(&molecule);
  info->names.assign({ "", "Disorder group 2" });

  const auto first = model.index(0, LayerModel::Name);
  const auto second = model.index(1, LayerModel::Name);
  EXPECT_EQ(model.data(first, Qt::DisplayRole).toString(), QString("Layer 1"));
  EXPECT_EQ(model.data(second, Qt::DisplayRole).toString(),
            QString("Disorder group 2"));
}

// The English names a CIF reader gives disorder layers are recognized and
// shown through tr(); other names are shown as they are. The test builds the
// names with the function the reader uses.
TEST_F(LayerModelTest, DisorderGroupNamesAreRecognized)
{
  using Avogadro::Core::disorderLayerName;
  Molecule molecule;
  molecule.addAtom(1);
  LayerModel model;
  model.addMolecule(&molecule);
  auto* rwmol = molecule.undoMolecule();
  model.addLayer(rwmol);
  model.addLayer(rwmol);
  model.addLayer(rwmol);
  auto info = LayerManager::getMoleculeInfo(&molecule);
  info->names.assign({ "", disorderLayerName("2", false),
                       disorderLayerName("-1", true), "Disorder group " });

  auto text = [&](int row) {
    return model.data(model.index(row, LayerModel::Name), Qt::DisplayRole)
      .toString();
  };
  // no translation is loaded, so tr() returns the English source text
  EXPECT_EQ(text(1), QString("Disorder group 2"));
  EXPECT_EQ(text(2), QString("Disorder group -1, minor sites"));
  // not a valid form: shown as is
  EXPECT_EQ(text(3), QString("Disorder group "));

  std::string label;
  bool minor = false;
  EXPECT_TRUE(Avogadro::Core::parseDisorderLayerName(
    disorderLayerName("A b", true), label, minor));
  EXPECT_EQ(label, "A b");
  EXPECT_TRUE(minor);
  EXPECT_TRUE(Avogadro::Core::parseDisorderLayerName(
    disorderLayerName("1", false), label, minor));
  EXPECT_EQ(label, "1");
  EXPECT_FALSE(minor);
  EXPECT_FALSE(
    Avogadro::Core::parseDisorderLayerName("Disorder group", label, minor));
  EXPECT_FALSE(Avogadro::Core::parseDisorderLayerName(
    "Disorder group , minor sites", label, minor));
}
