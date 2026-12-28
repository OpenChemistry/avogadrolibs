/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/molequeue/inputgeneratorwidget.h>
#include <avogadro/qtgui/molecule.h>

#include <QtCore/QFile>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonObject>
#include <QtCore/QTemporaryDir>
#include <QtCore/QTimer>
#include <QtTest/QTest>
#include <QtWidgets/QApplication>
#include <QtWidgets/QFileDialog>
#include <QtWidgets/QMessageBox>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QTabWidget>
#include <QtWidgets/QTableWidget>
#include <QtWidgets/QTextBrowser>
#include <QtWidgets/QTextEdit>

using Avogadro::MoleQueue::InputGeneratorWidget;
using Avogadro::QtGui::Molecule;

// A failing generator used to open a modal dialog. Its event loop delivered the
// next molecule change, which failed and opened another one inside it, until
// the stack overflowed.
TEST(InputGeneratorErrorTest, FailureDuringMoleculeChangesOpensNoDialog)
{
  QTemporaryDir directory;
  ASSERT_TRUE(directory.isValid());
  QFile script(directory.filePath("broken.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source("import json, sys\n"
                          "if '--print-options' in sys.argv:\n"
                          "  print(json.dumps({'userOptions': {}}))\n"
                          "elif '--display-name' in sys.argv:\n"
                          "  print('Broken')\n"
                          "else:\n"
                          "  sys.stdin.read()\n"
                          "  print('<not json>')\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  Molecule molecule;
  molecule.addAtom(6).setPosition3d(Avogadro::Vector3(0, 0, 0));

  InputGeneratorWidget widget;
  widget.setInputGeneratorScript(script.fileName());
  widget.setMolecule(&molecule);

  // Stand in for auto-optimization, and close any dialog so that a regression
  // fails instead of hanging.
  int dialogs = 0;
  QTimer changes;
  QObject::connect(&changes, &QTimer::timeout, &widget, [&]() {
    if (QWidget* dialog = QApplication::activeModalWidget()) {
      ++dialogs;
      dialog->close();
    }
    molecule.emitChanged(Molecule::Atoms | Molecule::Moved);
  });
  changes.start(50);
  widget.show();

  auto* message = widget.findChild<QTextBrowser*>("warningText");
  ASSERT_NE(message, nullptr);
  EXPECT_TRUE(QTest::qWaitFor(
    [&]() { return message->toPlainText().contains("<not json>"); }, 10000));
  QTest::qWait(1000);
  changes.stop();

  EXPECT_EQ(dialogs, 0);
  EXPECT_TRUE(message->isVisible());
}

namespace {

enum class Dialog
{
  Save,
  Overwrite,
  Error
};

// Click @p button, and dismiss the dialogs that opens: @p overwrite answers the
// overwrite prompt, and the rest are canceled. Returns them in order.
QList<Dialog> dialogsFromClick(
  QPushButton* button, QMessageBox::StandardButton overwrite = QMessageBox::No)
{
  QList<Dialog> dialogs;
  QTimer closer;
  QObject::connect(&closer, &QTimer::timeout, button, [&]() {
    QWidget* dialog = QApplication::activeModalWidget();
    if (dialog == nullptr)
      return;
    if (auto* box = qobject_cast<QMessageBox*>(dialog)) {
      dialogs << Dialog::Overwrite;
      box->button(overwrite)->click();
    } else {
      dialogs << (qobject_cast<QFileDialog*>(dialog) ? Dialog::Save
                                                     : Dialog::Error);
      dialog->close();
    }
  });
  closer.start(20);
  button->click();
  return dialogs;
}

} // namespace

// A failed update leaves the last good files in the preview. They must not be
// saved as if they matched the molecule, and edits to them must survive.
TEST(InputGeneratorErrorTest, StaleFilesAreNotSaved)
{
  // Native dialogs are not visible to activeModalWidget().
  const bool nativeOff =
    QCoreApplication::testAttribute(Qt::AA_DontUseNativeDialogs);
  QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs, true);

  QTemporaryDir directory;
  ASSERT_TRUE(directory.isValid());
  QFile script(directory.filePath("sometimes.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  // Fails while a file named "fail" sits next to the script.
  const QByteArray source(
    "import json, os, sys\n"
    "if '--print-options' in sys.argv:\n"
    "  print(json.dumps({'userOptions': {}}))\n"
    "elif '--display-name' in sys.argv:\n"
    "  print('Sometimes')\n"
    "else:\n"
    "  sys.stdin.read()\n"
    "  if os.path.exists(os.path.join(os.path.dirname(__file__), 'fail')):\n"
    "    print('<not json>')\n"
    "  else:\n"
    "    print(json.dumps({'files': [{'filename': 'job.inp',"
    " 'contents': 'good'}]}))\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();
  QFile failFlag(directory.filePath("fail"));

  Molecule molecule;
  molecule.addAtom(6).setPosition3d(Avogadro::Vector3(0, 0, 0));
  const auto changes = Molecule::Atoms | Molecule::Moved;

  InputGeneratorWidget widget;
  widget.setInputGeneratorScript(script.fileName());
  widget.setMolecule(&molecule);
  widget.show();
  auto* save = widget.findChild<QPushButton*>("generateButton");
  auto* tabs = widget.findChild<QTabWidget*>("tabWidget");
  ASSERT_NE(save, nullptr);
  ASSERT_NE(tabs, nullptr);
  ASSERT_TRUE(QTest::qWaitFor([&]() { return tabs->count() == 1; }, 10000));
  EXPECT_EQ(dialogsFromClick(save), QList<Dialog>{ Dialog::Save });

  // The update is still pending when the button is clicked.
  ASSERT_TRUE(failFlag.open(QIODevice::WriteOnly));
  failFlag.close();
  molecule.emitChanged(changes);
  EXPECT_EQ(dialogsFromClick(save), QList<Dialog>{ Dialog::Error });
  // Nothing is pending now, but the files are still out of date.
  EXPECT_EQ(dialogsFromClick(save), QList<Dialog>{ Dialog::Error });

  // The user can still keep and save their own version.
  auto* edit = qobject_cast<QTextEdit*>(tabs->widget(0));
  ASSERT_NE(edit, nullptr);
  edit->insertPlainText("edited ");
  molecule.emitChanged(changes);
  EXPECT_EQ(dialogsFromClick(save),
            (QList<Dialog>{ Dialog::Overwrite, Dialog::Save }));
  EXPECT_TRUE(edit->toPlainText().contains("edited"));
  // The timer from the last change must not prompt a second time.
  QTest::qWait(400);
  EXPECT_EQ(QApplication::activeModalWidget(), nullptr);

  // A later success makes the files current again.
  ASSERT_TRUE(failFlag.remove());
  molecule.emitChanged(changes);
  EXPECT_EQ(dialogsFromClick(save, QMessageBox::Yes),
            (QList<Dialog>{ Dialog::Overwrite, Dialog::Save }));
  EXPECT_EQ(edit->toPlainText().toStdString(), "good");

  QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs, nativeOff);
}

// The form shares the window with the preview, so a wide table must scroll
// rather than set the width of the form.
TEST(InputGeneratorWidgetTest, TablesLeaveRoomForThePreview)
{
  QJsonArray row;
  row.append("a fairly long cell");
  row.append("another fairly long cell");
  QJsonArray rows;
  rows.append(row);
  QJsonObject table;
  table.insert("type", "table");
  table.insert("rows", rows);
  QJsonObject userOptions;
  userOptions.insert("Table", table);
  QJsonObject options;
  options.insert("userOptions", userOptions);

  InputGeneratorWidget widget;
  widget.inputGenerator().setOptionsJson(options);
  widget.reloadOptions();

  const auto* view = widget.findChild<QTableWidget*>();
  ASSERT_NE(view, nullptr);
  ASSERT_EQ(view->columnCount(), 2);
  EXPECT_EQ(view->minimumWidth(), 0);
}
