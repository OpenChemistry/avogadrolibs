/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/molequeue/inputgeneratorwidget.h>
#include <avogadro/qtgui/molecule.h>

#include <QtCore/QFile>
#include <QtCore/QTemporaryDir>
#include <QtCore/QTimer>
#include <QtTest/QTest>
#include <QtWidgets/QApplication>
#include <QtWidgets/QTextBrowser>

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
