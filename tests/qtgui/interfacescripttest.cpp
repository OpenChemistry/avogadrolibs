/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "avogadropython.h"

#include <gtest/gtest.h>

#include <avogadro/core/cube.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/unitcell.h>
#include <avogadro/qtgui/generichighlighter.h>
#include <avogadro/qtgui/interfacescript.h>
#include <avogadro/qtgui/molecule.h>
#include <avogadro/qtgui/pythonscript.h>
#include <avogadro/qtgui/rwmolecule.h>

#include <QtCore/QCoreApplication>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QTemporaryDir>
#include <QtTest/QSignalSpy>

using Avogadro::QtGui::InterfaceScript;

namespace {

} // namespace

TEST(InterfaceScriptTest, RerunDeliversSignalsOnce)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());

  // A minimal command script: one progress envelope, then a result.
  QFile script(temporaryDirectory.filePath("command.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source(
    "import json, sys\n"
    "sys.stdin.read()\n"
    "print(json.dumps({'avogadro': {'message': 'Working', 'value': 1,"
    " 'maximum': 1}}), flush=True)\n"
    "print(json.dumps({'moleculeFormat': 'cjson'}))\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  InterfaceScript interface(script.fileName());
  // Skip the --print-options round trip; "None" means the molecule is not
  // serialized into the options at all.
  QJsonObject opts;
  opts.insert(QStringLiteral("inputMoleculeFormat"), QStringLiteral("None"));
  interface.setOptionsJson(opts);

  Avogadro::Core::Molecule molecule;

  QSignalSpy finishedSpy(&interface, &InterfaceScript::finished);
  QSignalSpy progressSpy(&interface, &InterfaceScript::progress);

  // First run.
  ASSERT_TRUE(interface.runCommand(QJsonObject(), &molecule));
  ASSERT_TRUE(finishedSpy.wait(30000));
  EXPECT_EQ(finishedSpy.count(), 1);
  EXPECT_EQ(progressSpy.count(), 1);

  // Second run on the same instance. Re-connecting the interpreter's signals
  // must not stack duplicate connections, or each signal would be delivered
  // once per previous run.
  finishedSpy.clear();
  progressSpy.clear();
  ASSERT_TRUE(interface.runCommand(QJsonObject(), &molecule));
  ASSERT_TRUE(finishedSpy.wait(30000));
  EXPECT_EQ(finishedSpy.count(), 1);
  EXPECT_EQ(progressSpy.count(), 1);
}

// A script that returns a molecule Avogadro cannot parse must leave the user's
// molecule alone. The xyz below declares five atoms and supplies one, so the
// reader fails partway through with atoms already added: taking that result
// would swap a water molecule for a lone carbon.
TEST(InterfaceScriptTest, UnreadableMoleculeLeavesMoleculeUntouched)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());

  QFile script(temporaryDirectory.filePath("command.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source("import json, sys\n"
                          "sys.stdin.read()\n"
                          "print(json.dumps({'moleculeFormat': 'xyz',"
                          " 'xyz': '5\\ntruncated\\nC 0.0 0.0 0.0\\n'}))\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  InterfaceScript interface(script.fileName());
  QJsonObject opts;
  opts.insert(QStringLiteral("inputMoleculeFormat"), QStringLiteral("None"));
  interface.setOptionsJson(opts);

  Avogadro::QtGui::Molecule molecule;
  molecule.addAtom(8).setPosition3d(Avogadro::Vector3(0.0, 0.0, 0.0));
  molecule.addAtom(1).setPosition3d(Avogadro::Vector3(0.76, 0.59, 0.0));
  molecule.addAtom(1).setPosition3d(Avogadro::Vector3(-0.76, 0.59, 0.0));
  molecule.addBond(molecule.atom(0), molecule.atom(1), 1);
  molecule.addBond(molecule.atom(0), molecule.atom(2), 1);

  QSignalSpy finishedSpy(&interface, &InterfaceScript::finished);
  ASSERT_TRUE(interface.runCommand(QJsonObject(), &molecule));
  ASSERT_TRUE(finishedSpy.wait(30000));

  EXPECT_FALSE(interface.processCommand(&molecule));
  EXPECT_TRUE(interface.hasErrors());

  ASSERT_EQ(molecule.atomCount(), 3u);
  EXPECT_EQ(molecule.bondCount(), 2u);
  EXPECT_EQ(molecule.atom(0).atomicNumber(), 8);
  EXPECT_EQ(molecule.atom(1).atomicNumber(), 1);
  EXPECT_EQ(molecule.atom(2).atomicNumber(), 1);
}

namespace {

// A script whose generated file carries @p contents verbatim, so that only
// the keyword replacement is under test.
QString writeGeneratorScript(const QTemporaryDir& directory,
                             const QByteArray& contents)
{
  QFile script(directory.filePath("generator.py"));
  if (!script.open(QIODevice::WriteOnly | QIODevice::Text))
    return QString();
  const QByteArray source(
    "import json, sys\n"
    "sys.stdin.read()\n"
    "print(json.dumps({'files': [{'filename': 'job.inp', 'contents': " +
    contents + "}]}))\n");
  if (script.write(source) != source.size())
    return QString();
  script.close();
  return script.fileName();
}

// Water, bent, with both O-H bonds, so that the z-matrix has a real angle.
Avogadro::Core::Molecule waterMolecule()
{
  Avogadro::Core::Molecule molecule;
  molecule.addAtom(8).setPosition3d(Avogadro::Vector3(0.0, 0.0, 0.0));
  molecule.addAtom(1).setPosition3d(Avogadro::Vector3(0.957, 0.0, 0.0));
  molecule.addAtom(1).setPosition3d(Avogadro::Vector3(-0.2399, 0.9270, 0.0));
  molecule.addBond(0, 1, 1);
  molecule.addBond(0, 2, 1);
  return molecule;
}

// Run @p script over water with the given "Coordinates" value, and hand back
// the generated file. An empty @p coordinates leaves the option out.
QString generatedFile(const QString& scriptFile, const QString& coordinates,
                      QStringList* warnings = nullptr)
{
  InterfaceScript interface(scriptFile);
  QJsonObject settings;
  settings.insert(QStringLiteral("inputMoleculeFormat"),
                  QStringLiteral("None"));
  interface.setOptionsJson(settings);

  QJsonObject userOptions;
  if (!coordinates.isEmpty())
    userOptions.insert(QStringLiteral("Coordinates"), coordinates);
  QJsonObject options;
  options.insert(QStringLiteral("options"), userOptions);

  const Avogadro::Core::Molecule molecule(waterMolecule());
  if (!interface.generateInput(options, molecule))
    return QString();
  if (warnings)
    *warnings = interface.warningList();
  return interface.fileContents(QStringLiteral("job.inp"));
}

// Both geometry keywords, each on its own line, between two markers that show
// whether the unused one took its whole line with it.
const QByteArray bothKeywords(
  "'begin\\n$$coords:Sxyz$$\\n$$zmat:_S_I_R_J_A_K_T$$\\nend\\n'");

} // namespace

// The Cartesian block is written, and the z-matrix keyword goes away along
// with the line it sat on -- a blank line left behind would end the molecule
// specification early in Gaussian.
TEST(InterfaceScriptTest, CartesianOptionSelectsTheCartesianBlock)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(writeGeneratorScript(temporaryDirectory, bothKeywords));
  ASSERT_FALSE(script.isEmpty());

  const QString contents(generatedFile(script, QStringLiteral("Cartesian")));
  EXPECT_EQ(QStringLiteral("begin\n"
                           "O      0.000000    0.000000    0.000000\n"
                           "H      0.957000    0.000000    0.000000\n"
                           "H     -0.239900    0.927000    0.000000\n"
                           "end\n"),
            contents);
}

TEST(InterfaceScriptTest, ZMatrixOptionSelectsTheZMatrixBlock)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(writeGeneratorScript(temporaryDirectory, bothKeywords));
  ASSERT_FALSE(script.isEmpty());

  QStringList warnings;
  const QString contents(
    generatedFile(script, QStringLiteral("Z-Matrix / Internal"), &warnings));
  EXPECT_EQ(QStringLiteral("begin\n"
                           " O  \n"
                           " H    1     0.957000\n"
                           " H    1     0.957539  2   104.509356\n"
                           "end\n"),
            contents);
  // Water needs no reordering and has no linear rows.
  EXPECT_TRUE(warnings.isEmpty())
    << warnings.join(QLatin1Char('\n')).toStdString();
}

// A script that never declared the option keeps the behavior it always had.
TEST(InterfaceScriptTest, NoCoordinatesOptionMeansCartesian)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(writeGeneratorScript(temporaryDirectory, bothKeywords));
  ASSERT_FALSE(script.isEmpty());

  const QString contents(generatedFile(script, QString()));
  EXPECT_TRUE(contents.contains(QStringLiteral("0.957000    0.000000")));
  EXPECT_FALSE(contents.contains(QStringLiteral("$$")));
}

// Where the surrounding syntax differs too much to write both forms, a script
// emits just the one -- and that one is used whatever the option says, rather
// than being deleted and leaving a file with no molecule in it.
TEST(InterfaceScriptTest, LoneKeywordIsUsedWhateverTheOptionSays)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(writeGeneratorScript(
    temporaryDirectory, "'begin\\n$$zmat:_S_I_R_J_A_K_T$$\\nend\\n'"));
  ASSERT_FALSE(script.isEmpty());

  const QString contents(generatedFile(script, QStringLiteral("Cartesian")));
  EXPECT_TRUE(contents.contains(QStringLiteral("104.509356")))
    << contents.toStdString();

  QTemporaryDir cartesianDirectory;
  ASSERT_TRUE(cartesianDirectory.isValid());
  const QString cartesianScript(writeGeneratorScript(
    cartesianDirectory, "'begin\\n$$coords:Sxyz$$\\nend\\n'"));
  ASSERT_FALSE(cartesianScript.isEmpty());

  const QString cartesian(
    generatedFile(cartesianScript, QStringLiteral("Z-Matrix / Internal")));
  EXPECT_TRUE(cartesian.contains(QStringLiteral("0.957000    0.000000")))
    << cartesian.toStdString();
}

// A z-matrix that had to reorder the atoms says so, since the numbering in
// the file is then not the numbering on screen.
TEST(InterfaceScriptTest, ReorderedZMatrixWarns)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(
    writeGeneratorScript(temporaryDirectory, "'$$zmat:_S_I_R_J_A_K_T$$\\n'"));
  ASSERT_FALSE(script.isEmpty());

  // Hydrogen peroxide with the hydrogens numbered first: atom 1 is bonded
  // only to atom 3, so it cannot be written second.
  Avogadro::Core::Molecule molecule;
  molecule.addAtom(1).setPosition3d(Avogadro::Vector3(0.0, 0.0, 0.0));
  molecule.addAtom(1).setPosition3d(Avogadro::Vector3(3.0, 0.9, 0.0));
  molecule.addAtom(8).setPosition3d(Avogadro::Vector3(1.0, 0.0, 0.0));
  molecule.addAtom(8).setPosition3d(Avogadro::Vector3(2.4, 0.4, 0.0));
  molecule.addBond(0, 2, 1);
  molecule.addBond(2, 3, 1);
  molecule.addBond(3, 1, 1);

  InterfaceScript interface(script);
  QJsonObject settings;
  settings.insert(QStringLiteral("inputMoleculeFormat"),
                  QStringLiteral("None"));
  interface.setOptionsJson(settings);

  QJsonObject userOptions;
  userOptions.insert(QStringLiteral("Coordinates"),
                     QStringLiteral("Z-Matrix / Internal"));
  QJsonObject options;
  options.insert(QStringLiteral("options"), userOptions);

  ASSERT_TRUE(interface.generateInput(options, molecule));
  ASSERT_EQ(1, interface.warningList().size());
  EXPECT_TRUE(interface.warningList().first().contains(
    QStringLiteral("different order")));
}

namespace {

// A generator that returns one file per entry in @p files (a Python
// expression for the list of file dictionaries).
QString writeFilesScript(const QTemporaryDir& directory,
                         const QByteArray& files)
{
  QFile script(directory.filePath("files.py"));
  if (!script.open(QIODevice::WriteOnly | QIODevice::Text))
    return QString();
  const QByteArray source("import json, sys\n"
                          "sys.stdin.read()\n"
                          "print(json.dumps({'files': " +
                          files + "}))\n");
  if (script.write(source) != source.size())
    return QString();
  script.close();
  return script.fileName();
}

// A highlightStyles array with one style whose single rule uses @p preset.
QJsonArray styleArray(const QString& styleName, const QString& preset)
{
  QJsonObject format;
  format.insert(QStringLiteral("preset"), preset);
  QJsonObject pattern;
  pattern.insert(QStringLiteral("string"), QStringLiteral("foo"));
  QJsonObject rule;
  rule.insert(QStringLiteral("patterns"), QJsonArray{ pattern });
  rule.insert(QStringLiteral("format"), format);
  QJsonObject style;
  style.insert(QStringLiteral("style"), styleName);
  style.insert(QStringLiteral("rules"), QJsonArray{ rule });
  return QJsonArray{ style };
}

// Options that skip --print-options and carry the given highlight styles.
QJsonObject optionsWithStyles(const QJsonArray& styles)
{
  QJsonObject settings;
  settings.insert(QStringLiteral("inputMoleculeFormat"),
                  QStringLiteral("None"));
  settings.insert(QStringLiteral("highlightStyles"), styles);
  return settings;
}

} // namespace

// Package generators reject unknown arguments, so no --generate-input flag may
// be passed; the JSON still arrives on stdin.
TEST(InterfaceScriptTest, PackageModeDoesNotPassGenerateInput)
{
#ifdef Q_OS_WIN
  GTEST_SKIP() << "The fake package command is a POSIX script.";
#endif
  QTemporaryDir packageDirectory;
  ASSERT_TRUE(packageDirectory.isValid());
  ASSERT_TRUE(QDir().mkpath(packageDirectory.filePath(".venv/bin")));

  // PackageManager finds this as the installed command (no pixi needed) and
  // echoes its arguments, and whether stdin held JSON, as the file contents.
  // The command is a sh wrapper around the CMake-selected interpreter.
  QFile script(packageDirectory.filePath("fakegen.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source(
    "import json, sys\n"
    "stdin = json.loads(sys.stdin.read())\n"
    "text = ' '.join(sys.argv[1:]) + ' json=' + str(isinstance(stdin, dict))\n"
    "print(json.dumps({'files': [{'filename': 'job.inp',"
    " 'contents': text}]}))\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  QFile command(packageDirectory.filePath(".venv/bin/fakegen"));
  ASSERT_TRUE(command.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray wrapper(
    "#!/bin/sh\nexec \"" + QByteArray(Avogadro::pythonInterpreterPath) +
    "\" \"" + QFile::encodeName(script.fileName()) + "\" \"$@\"\n");
  ASSERT_EQ(command.write(wrapper), wrapper.size());
  command.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner |
                         QFileDevice::ExeOwner);
  command.close();

  InterfaceScript interface;
  interface.interpreter().setPackageInfo(
    packageDirectory.path(), QStringLiteral("fakegen"), QStringLiteral("fake"));
  interface.setOptionsJson(optionsWithStyles(QJsonArray()));

  const Avogadro::Core::Molecule molecule(waterMolecule());
  ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule))
    << interface.errorList().join(QLatin1Char('\n')).toStdString();
  const QString contents(interface.fileContents(QStringLiteral("job.inp")));
  EXPECT_TRUE(contents.startsWith(QStringLiteral("fake ")))
    << contents.toStdString();
  EXPECT_FALSE(contents.contains(QStringLiteral("--generate-input")))
    << contents.toStdString();
  EXPECT_TRUE(contents.endsWith(QStringLiteral("json=True")))
    << contents.toStdString();
}

// Libraries can print to stdout before the script's JSON. The AMD HIP runtime
// does, which made every input generator fail on the affected machines.
TEST(InterfaceScriptTest, GeneratorIgnoresOutputBeforeJson)
{
  QTemporaryDir directory;
  ASSERT_TRUE(directory.isValid());
  QFile script(directory.filePath("noisy.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source(
    "import json, sys\n"
    "print('\\nHIP Library Path: C:\\\\WINDOWS\\\\amdhip64_7.dll')\n"
    "if '--print-options' in sys.argv:\n"
    "  print(json.dumps({'userOptions': {'Title': {'type': 'string'}}}))\n"
    "else:\n"
    "  sys.stdin.read()\n"
    "  print(json.dumps({'files': [{'filename': 'job.inp',"
    " 'contents': 'ok'}]}))\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  InterfaceScript interface(script.fileName());
  EXPECT_TRUE(interface.options().contains(QStringLiteral("userOptions")))
    << interface.errorList().join(QLatin1Char('\n')).toStdString();

  const Avogadro::Core::Molecule molecule(waterMolecule());
  ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule))
    << interface.errorList().join(QLatin1Char('\n')).toStdString();
  EXPECT_EQ("ok",
            interface.fileContents(QStringLiteral("job.inp")).toStdString());
}

// If the output cannot be parsed, the error shows all of it: the text before
// the first bracket may be the explanation.
TEST(InterfaceScriptTest, ParseErrorKeepsLeadingOutput)
{
  QTemporaryDir directory;
  ASSERT_TRUE(directory.isValid());
  QFile script(directory.filePath("failing.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source("import sys\n"
                          "if '--print-options' in sys.argv:\n"
                          "  print('{}')\n"
                          "else:\n"
                          "  sys.stdin.read()\n"
                          "  print('ERROR loading {basis}')\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  InterfaceScript interface(script.fileName());
  const Avogadro::Core::Molecule molecule(waterMolecule());
  EXPECT_FALSE(interface.generateInput(QJsonObject(), molecule));
  const QString errors(interface.errorList().join(QLatin1Char('\n')));
  EXPECT_TRUE(errors.contains(QStringLiteral("ERROR loading {basis}")))
    << errors.toStdString();
}

// The current presets, and "literal" as the old name of "num_literal", all
// build a rule; an unknown preset leaves the style out.
TEST(InterfaceScriptTest, HighlightPresetsAndLiteralAlias)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(writeFilesScript(
    temporaryDirectory, "[{'filename': 'job.inp', 'contents': 'foo',"
                        " 'highlightStyles': ['s']}]"));
  ASSERT_FALSE(script.isEmpty());
  const Avogadro::Core::Molecule molecule(waterMolecule());

  for (const char* preset : { "num_literal", "str_literal", "method", "basis",
                              "block", "literal" }) {
    InterfaceScript interface(script);
    interface.setOptionsJson(optionsWithStyles(
      styleArray(QStringLiteral("s"), QString::fromLatin1(preset))));
    ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule)) << preset;
    QScopedPointer<Avogadro::QtGui::GenericHighlighter> highlighter(
      interface.createFileHighlighter(QStringLiteral("job.inp")));
    ASSERT_FALSE(highlighter.isNull()) << preset;
    EXPECT_GT(highlighter->ruleCount(), 0) << preset;
  }

  InterfaceScript bad(script);
  bad.setOptionsJson(
    optionsWithStyles(styleArray(QStringLiteral("s"), QStringLiteral("nope"))));
  ASSERT_TRUE(bad.generateInput(QJsonObject(), molecule));
  QScopedPointer<Avogadro::QtGui::GenericHighlighter> none(
    bad.createFileHighlighter(QStringLiteral("job.inp")));
  EXPECT_TRUE(none.isNull() || none->ruleCount() == 0);
}

// A file with no styles of its own gets the "default" style, but only when
// nothing more specific was requested.
TEST(InterfaceScriptTest, DefaultHighlightStyleIsTheFallback)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(writeFilesScript(
    temporaryDirectory, "[{'filename': 'plain.inp', 'contents': 'foo'},"
                        " {'filename': 'other.inp', 'contents': 'foo',"
                        " 'highlightStyles': ['missing']}]"));
  ASSERT_FALSE(script.isEmpty());

  InterfaceScript interface(script);
  interface.setOptionsJson(optionsWithStyles(
    styleArray(QStringLiteral("default"), QStringLiteral("keyword"))));
  ASSERT_TRUE(
    interface.generateInput(QJsonObject(), Avogadro::Core::Molecule()));

  QScopedPointer<Avogadro::QtGui::GenericHighlighter> plain(
    interface.createFileHighlighter(QStringLiteral("plain.inp")));
  ASSERT_FALSE(plain.isNull());
  EXPECT_GT(plain->ruleCount(), 0);
  EXPECT_EQ(nullptr,
            interface.createFileHighlighter(QStringLiteral("other.inp")));
}

// Styles supplied through setOptionsJson() are used, and a later call
// replaces them.
TEST(InterfaceScriptTest, SetOptionsJsonParsesHighlightStyles)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(writeFilesScript(
    temporaryDirectory, "[{'filename': 'job.inp', 'contents': 'foo',"
                        " 'highlightStyles': ['mine']}]"));
  ASSERT_FALSE(script.isEmpty());
  const Avogadro::Core::Molecule molecule(waterMolecule());

  InterfaceScript interface(script);
  interface.setOptionsJson(optionsWithStyles(
    styleArray(QStringLiteral("mine"), QStringLiteral("title"))));
  ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule));
  QScopedPointer<Avogadro::QtGui::GenericHighlighter> highlighter(
    interface.createFileHighlighter(QStringLiteral("job.inp")));
  ASSERT_FALSE(highlighter.isNull());
  EXPECT_GT(highlighter->ruleCount(), 0);

  interface.setOptionsJson(optionsWithStyles(QJsonArray()));
  ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule));
  EXPECT_EQ(nullptr,
            interface.createFileHighlighter(QStringLiteral("job.inp")));
}

// An empty object from setOptionsJson() is a cached answer, so options() must
// not fall back to --print-options (which this script would answer).
TEST(InterfaceScriptTest, EmptyOptionsJsonIsCached)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  const QString script(writeFilesScript(temporaryDirectory, "[]"));
  ASSERT_FALSE(script.isEmpty());

  InterfaceScript interface(script);
  interface.setOptionsJson(QJsonObject());
  EXPECT_TRUE(interface.options().isEmpty());
}

// As with MoleQueue::InputGenerator, a generator that names no
// inputMoleculeFormat gets no molecule, and one that asks for CJSON gets no
// cube data.
TEST(InterfaceScriptTest, GeneratorMoleculeOnlyWhenRequested)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  QFile script(temporaryDirectory.filePath("echo.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source("import json, sys\n"
                          "opts = json.load(sys.stdin)\n"
                          "text = 'cjson=%s cube=%s' % ('cjson' in opts,"
                          " 'cube' in opts.get('cjson', {}))\n"
                          "print(json.dumps({'files': [{'filename': 'job.inp',"
                          " 'contents': text}]}))\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  Avogadro::Core::Molecule molecule(waterMolecule());
  Avogadro::Core::Cube* cube = molecule.addCube();
  ASSERT_TRUE(cube->setLimits(Avogadro::Vector3(-1.0, -1.0, -1.0),
                              Avogadro::Vector3i(2, 2, 2), 1.0f));

  InterfaceScript omitted(script.fileName());
  omitted.setOptionsJson(QJsonObject());
  ASSERT_TRUE(omitted.generateInput(QJsonObject(), molecule))
    << omitted.errorList().join(QLatin1Char('\n')).toStdString();
  EXPECT_EQ(omitted.fileContents(QStringLiteral("job.inp")),
            QStringLiteral("cjson=False cube=False"));

  InterfaceScript requested(script.fileName());
  QJsonObject settings;
  settings.insert(QStringLiteral("inputMoleculeFormat"),
                  QStringLiteral("cjson"));
  requested.setOptionsJson(settings);
  ASSERT_TRUE(requested.generateInput(QJsonObject(), molecule))
    << requested.errorList().join(QLatin1Char('\n')).toStdString();
  EXPECT_EQ(requested.fileContents(QStringLiteral("job.inp")),
            QStringLiteral("cjson=True cube=False"));
}

namespace {

// Atoms 0..4 (C, N, O, S, F) in a chain along x, atom i at (i, 0, 0).
// Atoms 1 and 3 are put on a hidden layer, so a script sees C, O and F.
void makeChainWithHiddenAtoms(Avogadro::Core::Molecule& molecule)
{
  const unsigned char numbers[] = { 6, 7, 8, 16, 9 };
  for (int i = 0; i < 5; ++i)
    molecule.addAtom(numbers[i]).setPosition3d(Avogadro::Vector3(i, 0, 0));
  for (Avogadro::Index i = 0; i + 1 < 5; ++i)
    molecule.addBond(i, i + 1, 1);
  molecule.setLayer(1, 1);
  molecule.setLayer(3, 1);
  molecule.layerInfo()->visible = { true, false };
}

// A command script that writes what it was sent to @p dumpPath and answers
// with @p reply, a JSON object.
QString writeEchoScript(const QTemporaryDir& directory, const QString& dumpPath,
                        const QByteArray& reply)
{
  QFile script(directory.filePath("echo.py"));
  if (!script.open(QIODevice::WriteOnly | QIODevice::Text))
    return QString();
  const QByteArray source("import ast, json, sys\n"
                          "data = sys.stdin.read()\n"
                          "with open(r'" +
                          dumpPath.toUtf8() +
                          "', 'w') as f:\n"
                          "    f.write(data)\n"
                          "print(json.dumps(ast.literal_eval('''" +
                          reply + "''')))\n");
  if (script.write(source) != source.size())
    return QString();
  script.close();
  return script.fileName();
}

QJsonObject readDump(const QString& dumpPath)
{
  QFile dump(dumpPath);
  if (!dump.open(QIODevice::ReadOnly))
    return QJsonObject();
  return QJsonDocument::fromJson(dump.readAll()).object();
}

QJsonObject hiddenTestOptions(const char* hiddenAtoms = nullptr)
{
  QJsonObject settings;
  settings.insert(QStringLiteral("inputMoleculeFormat"),
                  QStringLiteral("cjson"));
  if (hiddenAtoms != nullptr)
    settings.insert(QStringLiteral("hiddenAtoms"),
                    QString::fromLatin1(hiddenAtoms));
  return settings;
}

// Run the echo script over @p molecule and process its reply. Returns the
// result of processCommand(); the script's input is left in @p sent.
bool runEchoCommand(const QByteArray& reply,
                    Avogadro::QtGui::Molecule& molecule, QJsonObject& sent,
                    QStringList* errors = nullptr,
                    const char* hiddenAtoms = nullptr)
{
  QTemporaryDir directory;
  if (!directory.isValid())
    return false;
  const QString dumpPath = directory.filePath("sent.json");
  InterfaceScript interface(writeEchoScript(directory, dumpPath, reply));
  interface.setOptionsJson(hiddenTestOptions(hiddenAtoms));

  QSignalSpy finishedSpy(&interface, &InterfaceScript::finished);
  if (!interface.runCommand(QJsonObject(), &molecule))
    return false;
  if (!finishedSpy.wait(30000))
    return false;
  const bool ok = interface.processCommand(&molecule);
  sent = readDump(dumpPath);
  if (errors != nullptr)
    *errors = interface.errorList();
  return ok;
}

QJsonArray atomicNumbers(const QJsonObject& cjson)
{
  return cjson.value(QStringLiteral("atoms"))
    .toObject()
    .value(QStringLiteral("elements"))
    .toObject()
    .value(QStringLiteral("number"))
    .toArray();
}

const QByteArray threeAtomsXyz("'xyz': '3\\\\n\\\\nC 10.0 0.0 0.0\\\\nO 12.0 "
                               "0.0 0.0\\\\nF 14.0 0.0 0.0\\\\n'");

} // namespace

// The script sees C, O and F only, and the selection is renumbered to match.
TEST(InterfaceScriptTest, CommandIsSentOnlyVisibleAtoms)
{
  Avogadro::QtGui::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);
  molecule.setAtomSelected(2, true);
  molecule.setAtomSelected(4, true);

  QJsonObject sent;
  ASSERT_TRUE(runEchoCommand("{}", molecule, sent));

  const QJsonArray numbers = atomicNumbers(sent.value("cjson").toObject());
  ASSERT_EQ(numbers.size(), 3);
  EXPECT_EQ(numbers[0].toInt(), 6);
  EXPECT_EQ(numbers[1].toInt(), 8);
  EXPECT_EQ(numbers[2].toInt(), 9);
  const QJsonArray selected = sent.value("selectedAtoms").toArray();
  ASSERT_EQ(selected.size(), 2);
  EXPECT_EQ(selected[0].toInt(), 1);
  EXPECT_EQ(selected[1].toInt(), 2);
  EXPECT_EQ(molecule.atomCount(), 5u);
}

TEST(InterfaceScriptTest, CommandCanOptInToHiddenAtoms)
{
  Avogadro::QtGui::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);
  molecule.setAtomSelected(4, true);

  QJsonObject sent;
  ASSERT_TRUE(runEchoCommand("{}", molecule, sent, nullptr, "include"));
  EXPECT_EQ(atomicNumbers(sent.value("cjson").toObject()).size(), 5);
  const QJsonArray selected = sent.value("selectedAtoms").toArray();
  ASSERT_EQ(selected.size(), 1);
  EXPECT_EQ(selected[0].toInt(), 4);

  // Any other value is not an opt-in
  Avogadro::QtGui::Molecule other;
  makeChainWithHiddenAtoms(other);
  ASSERT_TRUE(runEchoCommand("{}", other, sent, nullptr, "yes"));
  EXPECT_EQ(atomicNumbers(sent.value("cjson").toObject()).size(), 3);
}

TEST(InterfaceScriptTest, CommandWithNothingVisibleIsNotRun)
{
  Avogadro::QtGui::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);
  molecule.layerInfo()->visible = { true, false };
  for (Avogadro::Index i = 0; i < molecule.atomCount(); ++i)
    molecule.setLayer(i, 1);

  QTemporaryDir directory;
  ASSERT_TRUE(directory.isValid());
  const QString dumpPath = directory.filePath("sent.json");
  InterfaceScript interface(writeEchoScript(directory, dumpPath, "{}"));
  interface.setOptionsJson(hiddenTestOptions());
  EXPECT_FALSE(interface.runCommand(QJsonObject(), &molecule));
  EXPECT_TRUE(interface.hasErrors());
  EXPECT_FALSE(QFile::exists(dumpPath));
}

// A script that moves the visible atoms gets the new positions on the right
// atoms, and the hidden atoms stay where they were.
TEST(InterfaceScriptTest, ReplaceKeepsHiddenAtoms)
{
  Avogadro::QtGui::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);

  QJsonObject sent;
  QStringList errors;
  ASSERT_TRUE(runEchoCommand("{'moleculeFormat': 'xyz', " + threeAtomsXyz + "}",
                             molecule, sent, &errors))
    << errors.join(QLatin1Char('\n')).toStdString();

  ASSERT_EQ(molecule.atomCount(), 5u);
  EXPECT_DOUBLE_EQ(molecule.atomPosition3d(0).x(), 10.0);
  EXPECT_DOUBLE_EQ(molecule.atomPosition3d(1).x(), 1.0);
  EXPECT_DOUBLE_EQ(molecule.atomPosition3d(2).x(), 12.0);
  EXPECT_DOUBLE_EQ(molecule.atomPosition3d(3).x(), 3.0);
  EXPECT_DOUBLE_EQ(molecule.atomPosition3d(4).x(), 14.0);
  EXPECT_EQ(molecule.atom(1).atomicNumber(), 7);
  EXPECT_EQ(molecule.atom(3).atomicNumber(), 16);
  EXPECT_EQ(molecule.bondCount(), 4u);
}

TEST(InterfaceScriptTest, ReplaceWithChangedAtomCountIsRefused)
{
  Avogadro::QtGui::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);

  QJsonObject sent;
  QStringList errors;
  EXPECT_FALSE(
    runEchoCommand("{'moleculeFormat': 'xyz', 'xyz': "
                   "'2\\\\n\\\\nC 10.0 0.0 0.0\\\\nO 12.0 0.0 0.0\\\\n'}",
                   molecule, sent, &errors));
  EXPECT_FALSE(errors.isEmpty());

  ASSERT_EQ(molecule.atomCount(), 5u);
  for (Avogadro::Index i = 0; i < 5; ++i)
    EXPECT_DOUBLE_EQ(molecule.atomPosition3d(i).x(), static_cast<double>(i));

  // Same count, different elements: also refused
  EXPECT_FALSE(runEchoCommand(
    "{'moleculeFormat': 'xyz', 'xyz': "
    "'3\\\\n\\\\nC 10.0 0.0 0.0\\\\nF 12.0 0.0 0.0\\\\nO 14.0 0.0 0.0\\\\n'}",
    molecule, sent, &errors));
  EXPECT_DOUBLE_EQ(molecule.atomPosition3d(2).x(), 2.0);
}

TEST(InterfaceScriptTest, ReadPropertiesIsRefusedWhenAtomsWereHidden)
{
  Avogadro::QtGui::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);

  QJsonObject sent;
  QStringList errors;
  EXPECT_FALSE(runEchoCommand("{'moleculeFormat': 'xyz', " + threeAtomsXyz +
                                ", 'readProperties': True}",
                              molecule, sent, &errors));
  EXPECT_FALSE(errors.isEmpty());
  EXPECT_DOUBLE_EQ(molecule.atomPosition3d(0).x(), 0.0);
}

// With no hidden atoms the reply is handled as it always was: a different
// number of atoms replaces the molecule.
TEST(InterfaceScriptTest, ReplaceWithoutHiddenAtomsIsUnchanged)
{
  Avogadro::QtGui::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);
  molecule.layerInfo()->visible = { true, true };

  QJsonObject sent;
  ASSERT_TRUE(runEchoCommand("{'moleculeFormat': 'xyz', " + threeAtomsXyz + "}",
                             molecule, sent));
  EXPECT_EQ(molecule.atomCount(), 3u);
}

TEST(InterfaceScriptTest, ReplySelectionIsMappedToTheFullMolecule)
{
  Avogadro::QtGui::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);

  QJsonObject sent;
  ASSERT_TRUE(
    runEchoCommand("{'selectedAtoms': [0, 2, 3, -1, 99]}", molecule, sent));
  // Visible 0 and 2 are atoms 0 and 4; 3, -1 and 99 name no visible atom
  EXPECT_TRUE(molecule.atomSelected(0));
  EXPECT_FALSE(molecule.atomSelected(1));
  EXPECT_FALSE(molecule.atomSelected(2));
  EXPECT_FALSE(molecule.atomSelected(3));
  EXPECT_TRUE(molecule.atomSelected(4));
}

// The coordinate keywords describe the visible atoms only.
TEST(InterfaceScriptTest, GeneratorKeywordsLeaveOutHiddenAtoms)
{
  QTemporaryDir directory;
  ASSERT_TRUE(directory.isValid());
  const QString scriptFile =
    writeGeneratorScript(directory, "'$$atomCount$$\\n$$coords:Sxyz$$\\n'");
  ASSERT_FALSE(scriptFile.isEmpty());

  Avogadro::Core::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);

  InterfaceScript interface(scriptFile);
  QJsonObject settings;
  settings.insert(QStringLiteral("inputMoleculeFormat"),
                  QStringLiteral("None"));
  interface.setOptionsJson(settings);
  ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule))
    << interface.errorList().join(QLatin1Char('\n')).toStdString();
  const QStringList lines = interface.fileContents(QStringLiteral("job.inp"))
                              .split(QLatin1Char('\n'), Qt::SkipEmptyParts);
  ASSERT_EQ(lines.size(), 4);
  EXPECT_EQ(lines[0], QStringLiteral("3"));
  EXPECT_TRUE(lines[1].startsWith(QLatin1String("C")));
  EXPECT_TRUE(lines[2].startsWith(QLatin1String("O")));
  EXPECT_TRUE(lines[3].startsWith(QLatin1String("F")));

  InterfaceScript opted(scriptFile);
  settings.insert(QStringLiteral("hiddenAtoms"), QStringLiteral("include"));
  opted.setOptionsJson(settings);
  ASSERT_TRUE(opted.generateInput(QJsonObject(), molecule));
  EXPECT_EQ(opted.fileContents(QStringLiteral("job.inp"))
              .split(QLatin1Char('\n'), Qt::SkipEmptyParts)
              .size(),
            6);
}

// The CJSON a generator asks for omits the hidden atoms too.
TEST(InterfaceScriptTest, GeneratorMoleculeLeavesOutHiddenAtoms)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  QFile script(temporaryDirectory.filePath("count.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source(
    "import json, sys\n"
    "opts = json.load(sys.stdin)\n"
    "n = len(opts['cjson']['atoms']['elements']['number'])\n"
    "print(json.dumps({'files': [{'filename': 'job.inp',"
    " 'contents': '%d %s' % (n, opts['selectedAtoms'])}]}))\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  Avogadro::Core::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);
  molecule.setAtomSelected(4, true);

  InterfaceScript interface(script.fileName());
  interface.setOptionsJson(hiddenTestOptions());
  ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule))
    << interface.errorList().join(QLatin1Char('\n')).toStdString();
  EXPECT_EQ(interface.fileContents(QStringLiteral("job.inp")),
            QStringLiteral("3 [2]"));
}

namespace {

// A cubic 10 A cell with Na at the origin and three images of it, plus Cl in
// the middle: two atoms are unique, five are displayed.
void makePeriodicWithImages(Avogadro::Core::Molecule& molecule)
{
  using Avogadro::Vector3;
  molecule.setUnitCell(new Avogadro::Core::UnitCell(
    Vector3(10, 0, 0), Vector3(0, 10, 0), Vector3(0, 0, 10)));
  molecule.addAtom(11).setPosition3d(Vector3(0, 0, 0));
  molecule.addAtom(11).setPosition3d(Vector3(10, 0, 0));
  molecule.addAtom(11).setPosition3d(Vector3(0, 10, 0));
  molecule.addAtom(17).setPosition3d(Vector3(5, 5, 5));
  molecule.addAtom(11).setPosition3d(Vector3(10, 10, 10));
}

// Run a generator that reports the number of CJSON atoms and the selection.
QString countAtomsAndSelection(const Avogadro::Core::Molecule& molecule,
                               const char* periodicImages,
                               const char* hiddenAtoms = nullptr)
{
  QTemporaryDir temporaryDirectory;
  if (!temporaryDirectory.isValid())
    return QString();
  QFile script(temporaryDirectory.filePath("count.py"));
  if (!script.open(QIODevice::WriteOnly | QIODevice::Text))
    return QString();
  const QByteArray source(
    "import json, sys\n"
    "opts = json.load(sys.stdin)\n"
    "n = len(opts['cjson']['atoms']['elements']['number'])\n"
    "print(json.dumps({'files': [{'filename': 'job.inp',"
    " 'contents': '%d %s\\n$$atomCount$$' % (n, opts['selectedAtoms'])}]}))\n");
  script.write(source);
  script.close();

  InterfaceScript interface(script.fileName());
  QJsonObject settings = hiddenTestOptions(hiddenAtoms);
  if (periodicImages != nullptr)
    settings.insert(QStringLiteral("periodicImages"),
                    QString::fromLatin1(periodicImages));
  interface.setOptionsJson(settings);
  if (!interface.generateInput(QJsonObject(), molecule))
    return QStringLiteral("error: ") +
           interface.errorList().join(QLatin1Char('\n'));
  return interface.fileContents(QStringLiteral("job.inp"));
}

} // namespace

// Duplicate images are left out of the CJSON, the keywords and the selection.
TEST(InterfaceScriptTest, GeneratorLeavesOutPeriodicImages)
{
  Avogadro::Core::Molecule molecule;
  makePeriodicWithImages(molecule);
  molecule.setAtomSelected(3, true);
  EXPECT_EQ(countAtomsAndSelection(molecule, nullptr),
            QStringLiteral("2 [1]\n2"));
  EXPECT_EQ(molecule.atomCount(), 5u);
}

TEST(InterfaceScriptTest, GeneratorCanOptInToPeriodicImages)
{
  Avogadro::Core::Molecule molecule;
  makePeriodicWithImages(molecule);
  molecule.setAtomSelected(3, true);
  EXPECT_EQ(countAtomsAndSelection(molecule, "include"),
            QStringLiteral("5 [3]\n5"));
  // Any other value is not an opt-in
  EXPECT_EQ(countAtomsAndSelection(molecule, "yes"),
            QStringLiteral("2 [1]\n2"));
}

TEST(InterfaceScriptTest, GeneratorKeepsNonPeriodicMoleculeAsIs)
{
  Avogadro::Core::Molecule molecule;
  makeChainWithHiddenAtoms(molecule);
  molecule.layerInfo()->visible = { true, true };
  // Two atoms at the same place, but no unit cell: both are kept.
  molecule.addAtom(6).setPosition3d(Avogadro::Vector3(0, 0, 0));
  EXPECT_EQ(countAtomsAndSelection(molecule, nullptr),
            QStringLiteral("6 []\n6"));
}

// Hidden atoms go first, then the images among what is left.
TEST(InterfaceScriptTest, GeneratorLeavesOutHiddenAtomsAndPeriodicImages)
{
  Avogadro::Core::Molecule molecule;
  makePeriodicWithImages(molecule);
  // Hide the Cl; the Na atoms reduce to one.
  molecule.setLayer(3, 1);
  molecule.layerInfo()->visible = { true, false };
  molecule.setAtomSelected(4, true);
  EXPECT_EQ(countAtomsAndSelection(molecule, nullptr),
            QStringLiteral("1 []\n1"));
}

// The hidden-atom step sees an odd electron count and would drop a triplet,
// but the cell the script gets has an even count, so the triplet stands.
TEST(InterfaceScriptTest, GeneratorChecksSpinAgainstTheFinalCell)
{
  QTemporaryDir temporaryDirectory;
  ASSERT_TRUE(temporaryDirectory.isValid());
  QFile script(temporaryDirectory.filePath("spin.py"));
  ASSERT_TRUE(script.open(QIODevice::WriteOnly | QIODevice::Text));
  const QByteArray source(
    "import json, sys\n"
    "opts = json.load(sys.stdin)\n"
    "c = opts['cjson']\n"
    "print(json.dumps({'files': [{'filename': 'job.inp', 'contents': '%d %d'"
    " % (len(c['atoms']['elements']['number']),"
    " c['properties']['totalSpinMultiplicity'])}]}))\n");
  ASSERT_EQ(script.write(source), source.size());
  script.close();

  Avogadro::Core::Molecule molecule;
  makePeriodicWithImages(molecule);
  // Hide two Na images: Na, Cl, Na (39 electrons) are visible, Na + Cl (28)
  // are unique.
  molecule.setLayer(1, 1);
  molecule.setLayer(2, 1);
  molecule.layerInfo()->visible = { true, false };
  molecule.setData("totalCharge", 0);
  molecule.setData("totalSpinMultiplicity", 3);

  InterfaceScript interface(script.fileName());
  interface.setOptionsJson(hiddenTestOptions());
  ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule))
    << interface.errorList().join(QLatin1Char('\n')).toStdString();
  EXPECT_EQ(interface.fileContents(QStringLiteral("job.inp")),
            QStringLiteral("2 3"));

  // A triplet that does not fit the final cell is still dropped.
  molecule.setLayer(1, 0);
  molecule.setLayer(2, 0);
  molecule.setLayer(3, 1); // hide the Cl: one Na is left, 11 electrons
  ASSERT_TRUE(interface.generateInput(QJsonObject(), molecule))
    << interface.errorList().join(QLatin1Char('\n')).toStdString();
  EXPECT_EQ(interface.fileContents(QStringLiteral("job.inp")),
            QStringLiteral("1 2"));
}

TEST(InterfaceScriptTest, SetDisplayNameIsReturned)
{
  InterfaceScript interface(QStringLiteral("no-such-script.py"));
  interface.setDisplayName(QStringLiteral(" Open Job "));
  EXPECT_EQ(interface.displayName(), QStringLiteral("Open Job"));
}

// The undo entry takes its text from the display name, which Command sets
// without ever asking the script for it.
TEST(InterfaceScriptTest, ReplacementUndoEntryIsNamed)
{
  QTemporaryDir directory;
  ASSERT_TRUE(directory.isValid());
  InterfaceScript interface(
    writeEchoScript(directory, directory.filePath("sent.json"),
                    "{'moleculeFormat': 'xyz', " + threeAtomsXyz + "}"));
  interface.setOptionsJson(hiddenTestOptions());
  interface.setDisplayName(QStringLiteral("Open Job"));

  Avogadro::QtGui::Molecule molecule;
  molecule.addAtom(1);

  QSignalSpy finishedSpy(&interface, &InterfaceScript::finished);
  ASSERT_TRUE(interface.runCommand(QJsonObject(), &molecule));
  ASSERT_TRUE(finishedSpy.wait(30000));
  ASSERT_TRUE(interface.processCommand(&molecule));

  ASSERT_EQ(molecule.atomCount(), 3u);
  EXPECT_EQ(molecule.undoMolecule()->undoStack().undoText(),
            QStringLiteral("Open Job"));
}
