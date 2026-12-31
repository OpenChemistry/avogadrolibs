/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTGUI_INTERFACESCRIPT_H
#define AVOGADRO_QTGUI_INTERFACESCRIPT_H

#include <QtCore/QObject>

#include "avogadroqtguiexport.h"

#include <avogadro/core/avogadrocore.h>
#include <avogadro/core/matrix.h>

#include <QRegularExpression>
#include <QtCore/QJsonObject>
#include <QtCore/QMap>
#include <QtCore/QStringList>

#include <vector>

class QJsonDocument;
class QProcess;
class QTextCharFormat;

namespace Avogadro {

namespace Core {
class Molecule;
}

namespace QtGui {
class Molecule;
class GenericHighlighter;
class PythonScript;

/**
 * @class InterfaceScript interfacescript.h
<avogadro/molequeue/interfacescript.h>
 * @brief The Interface class provides an interface to external scripts
 * @sa InterfaceWidget
 *
 * The QuantumInput extension provides a scriptable method for users to add
 * custom input generators to Avogadro. By writing an executable that implements
 * the interface defined below, new input generators can be created faster and
 * easier than writing full Avogadro extensions.
 *
 * Script Entry Points
 * ===================
 *
 * The script must handle the following command-line arguments:
 * - `--debug` Enable extra debugging output. Used with other commands.
 *   It is not required that the script support extra debugging, but it should
 *   not crash when this option is passed.
 * - `--print-options` Print the available options supported by the
 *   script, e.g. simulation parameters, etc. See below for more details.
 * - `--generate-input` Read an option block from stdin and print
 *   input files to stdout. See below for more details.
 * - `--display-name` Print a user-friendly name for the input generator.
 *   This is used in the GUI for menu entries, window titles, etc.
 *
 * Specifying parameters with `--print-options`
 * ============================================
 *
 * The format of the `--print-options` output must be a JSON object of
 * the following form:
~~~{.js}
{
  "userOptions": {
    ...
  },
  "highlightStyles": [
    {
      "style": "Descriptive name",
      "rules": [
        {
          "patterns": [ ... ],
          "format": { ... }
        },
        ...
      ],
    },
    ...
  ],
  "inputMoleculeFormat": "cjson"
}
~~~
 * The `userOptions` block contains a JSON object keyed with option names
 * (e.g. "First option name"), which are used in the GUI to label simulation
 * parameter settings. Various parameter types are supported:
 *
 * Fixed Mutually-Exclusive Parameter Lists
 * ----------------------------------------
 *
 * Parameters that have a fixed number of mutually-exclusive string values will
 * be presented using a QComboBox. Such a parameter can be specified in the
 * `userOptions` block as:
~~~{.js}
{
  "userOptions": {
    "Parameter Name": {
      "type": "stringList",
      "values": ["Option 1", "Option 2", "Option 3"],
      "default": 0
    }
  }
}
~~~
 * Here, `Parameter Name` is the label that will be displayed in the GUI as a
 * label next to the combo box.
 * The array of strings in `values` will be used as the available entries in
 * the combo box in the order they are written.
 * `default` is a zero-based index into the `values` array and indicates
 * which value should be initially selected by default.
 *
 * Short Free-Form Text Parameters
 * -------------------------------
 *
 * A short text string can be requested (e.g. for the "title" of an
 * optimization) via:
~~~{.js}
{
  "userOptions": {
    "Parameter Name": {
      "type": "string",
      "default": "blah blah blah"
    }
  }
}
~~~
 * This will add a QLineEdit to the GUI, initialized with the text specified by
 * `default`.
 *
 * Existing files
 * --------------
 *
 * An input generator can ask for the absolute path to an existing file using
 * the following option block:
~~~{.js}
{
  "userOptions": {
    "Parameter Name": {
      "type": "filePath",
      "default": "/path/to/some/file"
    }
  }
}
~~~
 * This will add an Avogadro::QtGui::FileBrowseWidget to the GUI, initialized to
 * the file pointed to by default.
 *
 * Clamped Integer Values
 * ----------------------
 *
 * Scripts may request integer values from a specified range by adding a
 * user-option of the following form:
~~~{.js}
{
  "userOptions": {
    "Parameter Name": {
      "type": "integer",
      "minimum": -5,
      "maximum": 5,
      "default": 0,
      "prefix": "some text ",
      "suffix": " units"
    }
  }
}
~~~
 * This block will result in a QSpinBox, configured as follows:
 * - `minimum` and `maximum` indicate the valid range of integers for the
 *   parameter.
 * - `default` is the integer value that will be shown initially.
 * - (optional) `prefix` and `suffix` are used to insert text before or
 *   after the integer value in the spin box.
 *   This is handy for specifying units.
 *   Note that any prefix or suffix will be stripped out of the corresponding
 *   entry in the call to `--generate-input`, and just the raw integer value
 *   will be sent.
 *
 * Boolean Parameters
 * ------------------
 *
 * If a simple on/off value is needed, a boolean type option can be requested:
~~~{.js}
{
  "userOptions": {
    "Parameter Name": {
      "type": "boolean",
      "default": true,
    }
  }
}
~~~
 * This will result in a QCheckBox in the dynamically generated GUI, with
 * the initial check state shown in `default`.
 *
 * Special Parameters
 * ------------------
 *
 * Some parameters are common to most calculation codes.
 * If the following parameter names are found, they will be handled specially
 * while creating the GUI.
 * It is recommended to use the names below for these options to provide a
 * consistent interface and ensure that MoleQueue job staging uses correct
 * values where appropriate.
 *
 * | Option name        | type       | description |
 * | :----------------: | :--------: |
:------------------------------------------------------------------ |
 * | "Title"            | string     | Input file title comment, MoleQueue job
description.                |
 * | "Filename Base"    | string     | Input file base name, e.g. "job" in
"job.inp".                      |
 * | "Processor Cores"  | integer    | Number of cores to use. Will be passed to
MoleQueue.                |
 * | "Calculation Type" | stringList | Type of calculation, e.g. "Single Point"
or "Equilibrium Geometry". |
 * | "Theory"           | stringList | Levels of QM theory, e.g. "RHF", "B3LYP",
"MP2", "CCSD", etc.       |
 * | "Basis"            | stringList | Available basis sets, e.g. "STO-3G",
"6-31G**", etc.                |
 * | "Charge"           | integer    | Charge on the system. |
 * | "Multiplicity"     | integer    | Spin multiplicity of the system. |
 *
 * Syntax Highlighting
 * -------------------
 *
 * Rules for syntax highlighting can be specified as a collection of regular
 * expressions or wildcard patterns and text format specifications in the
 * "highlightRules" array. The `highlightRules` format is:
~~~{.js}
  "highlightStyles": [
    {
      "style": "Style 1",
      "rules": [ (list of highlight rules, see below) ],
    },
    {
      "style": "Style 2",
      "rules": [ (list of highlight rules, see below) ],
    },
    ...
  ],
~~~
 * The `style` name is unique to the style object, and used to associate a
 * set of highlighting rules with particular output files. See the
 * `--generate-input` documentation for more details.
 *
 * The general form of a highlight rule is:
~~~{.js}
{
  "patterns": [
    { "regexp": "^Some regexp?$" },
    { "wildcard": "A * wildcard expression" },
    { "string": "An exact string to match.",
      "caseSensitive": false
    },
    ...
  ],
  "format": {
    "preset": "<preset name>"
  }
}
~~~
 *
 * or,
 *
~~~{.js}
{
  "patterns": [
    ...
  ],
  "format": {
    "foreground": [ 255, 128,  64 ],
    "background": [   0, 128, 128 ],
    "attributes": ["bold", "italic", "underline"],
    "family": "serif"
  }
}
~~~
 *
 * The `patterns` array contains a collection of fixed strings, wildcard
 * expressions, and regular expressions (using the QRegularExpression syntax
 * flavor, see the QRegularExpression documentation) that are used to identify
 * strings that should be formatted.
 * There must be one of the following members present in each pattern object:
 * - `regexp` A QRegularExpression-style regular expression. If no capture
 *   groups ("(...)") are defined, the entire match is formatted. If one or more
 *   capture groups, only the captured texts will be marked.
 * - `wildcard` A wildcard expression
 * - `string` An exact string to match.
 *
 * Any pattern object may also set a boolean `caseSensitive` member to indicate
 * whether the match should consider character case. If omitted, a
 * case-sensitive match is assumed.
 *
 * The preferred form of the `format` member is simply a specification of a
 * preset format.
 * This allows for consistent color schemes across input generators.
 * The recognized presets are:
 * - `"title"`: A human readable title string.
 * - `"keyword"`: directives defined by the target input format specification
 *   to have special meaning, such as tags indicating where coordinates are
 *   to be found.
 * - `"property"`: A property of the simulation, such as a convergence
 *   criterion or other job setting.
 * - `"num_literal"`: A numeric literal (i.e. a raw number, such as a
 *   coordinate).
 * - `"str_literal"`: A quoted string literal.
 * - `"method"`: A computational method (level of theory) keyword.
 * - `"basis"`: A basis set name.
 * - `"block"`: A block or section delimiter in the input.
 * - `"comment"`: Sections of the input that are ignored by the simulation code.
 *
 * The name `"literal"` is accepted as an alias for `"num_literal"`.
 *
 * If advanced formatting is desired, the second form of the `format` member
 * allows fine-tuning of the font properties:
 * - `foreground` color as an RGB tuple, ranged 0-255
 * - `background` color as an RGB tuple, ranged 0-255
 * - `attributes` array of font attributes, valid strings are `"bold"`,
 *   `"italic"`, or `"underline"`
 * - `family` of font. Valid values are `"serif"`, `"sans"`, or `"mono"`
 *
 * Any of the font property members may be omitted and default QTextCharFormat
 * settings will be substituted.
 *
 * The input generator extension will apply the entries in the `highlightRules`
 * object to the text in the order they appear. Thus, later rules will
 * override the formatting of earlier rules should a conflict arise.
 *
 * Requesting Full Structure of Current Molecule
 * ---------------------------------------------
 *
 * The `inputMoleculeFormat` is optional, and can be used to request a
 * representation of the current molecule's geometry when
 * `--generate-input` is called. The corresponding value
 * indicates the format of the molecule that the script expects. If this value
 * is omitted, no representation of the structure will be provided (the
 * geometry keywords still work). Cube data is never sent to input generators.
 *
 * @note Currently valid options for inputMoleculeFormat are "cjson" for
 * Chemical JSON or "cml" for Chemical Markup Language.
 *
 * Hidden Atoms
 * ------------
 *
 * Atoms on hidden layers are invisible to scripts by default: everything sent
 * to the script (the molecule in every format, `selectedAtoms`, `charge`,
 * `spin`, and the coordinate and z-matrix keywords) describes only the visible
 * atoms, renumbered from zero. A script that needs the whole molecule (to
 * manage layers, say) can declare
 *
@code
{
  "hiddenAtoms": "include"
}
@endcode
 *
 * in its options (`hidden-atoms = "include"` in the package's
 * `pyproject.toml` feature table). Any other value, or none, means visible
 * atoms only. Python charge models are not affected: they always receive
 * every atom.
 *
 * When atoms were left out, the reply of a command script is mapped back onto
 * the full molecule. A returned molecule that replaces the current one must
 * have the same atoms, in the same order, as the visible atoms that were sent;
 * its positions are then applied and the hidden atoms are kept as they were.
 * Otherwise the reply is refused and the molecule is not changed, as it is for
 * a `readProperties` reply, which would attach properties of part of the
 * molecule to all of it. Appended molecules are unaffected, and the indices in
 * `selectedAtoms` are translated back to the full molecule.
 *
 * Periodic Images
 * ---------------
 *
 * A periodic structure may display translational duplicates, such as an atom
 * at fractional coordinate 0.0 and its image at 1.0. Input generators are sent
 * the translational cell instead: the duplicates are left out of everything
 * the script gets (the molecule, `selectedAtoms`, and the coordinate and atom
 * count keywords), and the kept atoms are not moved. A stored total charge
 * applies to that cell unchanged. A generator that needs every displayed atom
 * can declare
 *
@code
{
  "periodicImages": "include"
}
@endcode
 *
 * in its options (`periodic-images = "include"` in the package's
 * `pyproject.toml` feature table). Commands are not affected.
 *
 * Handling User Selections: `--generate-input`
 * ============================================
 *
 * When `--generate-input` is passed, the information needed to generate
 * the input file will be written to the script's standard input
 * channel as JSON string of the following form:
~~~{.js}
{
  "cjson": {...},
  "options": {
    "First option name": "Value 2",
    "Second option name": "Value 1",
    ...
  }
}
~~~
 * The `cjson` entry will contain a Chemical JSON representation
 * of the molecule if `inputMoleculeFormat` is set to "cjson" in the
 * `--print-options` output.
 * Similarly, a `cml` entry and CML string will exist if a Chemical Markup
 * Language representation was requested.
 * It will be omitted entirely if `inputMoleculeFormat` is not set.
 * The `options` block contains key/value
 * pairs for each of the options specified in the `userOptions` block of the
 * `--print-options` output.
 *
 * If the script is called with `--generate-input`, it must write a JSON
 * string to standard output with the following format:
~~~{.js}
{
  "files": [
    {
      "filename": "file1.ext",
      "contents": "...",
      "highlightStyles": [ ... ]
    },
    {
      "filename": "file2.ext",
      "filePath": "/path/to/file/on/local/filesystem"
    },
    ...
  ],
  "warnings": ["First warning.", "Second warning.", ... ],
  "mainFile": "file2.ext"
}
~~~
 * The `files` block is an array of objects, which define the actual input
 * files. The `filename` member provides the name of the file, and
 * either `contents` or `filePath` provide the text that goes into the file.
 * The `contents` string will be used as the file contents, and `filePath`
 * should contain an absolute path to a file on the filesystem to read and use
 * as the input file contents.
 * The optional `highlightStyles` member is an array of strings describing any
 * highlight styles to apply to the file (see `--print-options` documentation).
 * Each string in this array must match a `style` description in a highlighting
 * rule in the `--print-options` output.
 * If a file omits its `highlightStyles` array, a style named `"default"` is
 * applied when one is defined.
 * Zero or more highlighting styles may be applied to any file.
 * The order of the files in the
 * GUI will match the order of the files in the array, and the first file will
 * be displayed first.
 *
 * The `warnings` member provides an array of strings that describe non-fatal
 * warnings to be shown to the users. This is useful for describing
 * the resolution of conflicting options, e.g. "Ignoring basis set for
 * semi-empirical calculation.". This member is optional and should be omitted
 * if no warnings are present.
 *
 * The `mainFile` member points to the primary input file for a calculation.
 * This is the file that will be used as a command line argument when executing
 * the simulation code (if applicable), and used by MoleQueue to set the
 * `$$inputFileName$$` and `$$inputFileBaseName$$` input template keywords.
 * This is optional; if present, the filename must exist in the `files` array.
 * If absent and only one file is specified in `files`, the single input file
 * will be used. Otherwise, the main file will be left unspecified.
 *
 * Automatic Generation of Geometry
 * ================================
 *
 * The generation of molecular geometry descriptions may be skipped in the
 * script and deferred to the InterfaceScript class by use of a special keyword.
 * The "contents" string may contain a keyword of the form
~~~
$$coords:[coordSpec]$$
~~~
 * where `[coordSpec]` is a sequence of characters.
 * The characters in `[coordSpec]` indicate the information needed about each
 * atom in the coordinate block.
 * See the CoordinateBlockGenerator documentation for a list of recognized
 * characters.
 *
 * The geometry may also be written as a z-matrix, with one of
~~~
$$zmat:[coordSpec]$$
$$zmatpad:[coordSpec]$$
~~~
 * `$$zmat$$` leaves out the fields the opening rows cannot carry, which is
 * what Gaussian, NWChem, Q-Chem, Psi4, Molpro and CFOUR expect;
 * `$$zmatpad$$` pads them with zeros instead, which is what ORCA's `int`
 * format, MOPAC and SIESTA expect. Both take the same `[coordSpec]`
 * alphabet, extended with `I`, `J` and `K` for the three reference rows and
 * `R`, `A` and `T` for the distance, angle and torsion.
 *
 * A script that can write either form declares a `Coordinates` string list
 * option whose values are `Cartesian` and `Z-Matrix / Internal`, and puts
 * *both* keywords in its generated file, each on its own line. Whichever
 * form the user did not choose is removed along with its line, so the script
 * itself needs no branch. A file that offers both forms but comes with no
 * `Coordinates` option gets the Cartesian block, as it always did.
 *
 * Only a file offering both forms has anything to choose between: where the
 * surrounding syntax differs too much to write both -- ORCA's `* gzmt` block
 * header, say -- the script can branch itself and emit just the one keyword,
 * which is then always used. A file whose only geometry keyword is
 * `$$zmat$$` therefore gets a z-matrix whatever the option says, rather than
 * losing its geometry altogether.
 *
 * Writing a z-matrix may require the atoms to be reordered, since every row
 * has to be measured against atoms already placed. When that happens, or
 * when a linear fragment leaves a row's angle or torsion meaningless, a
 * warning is added to the generated input's warning list.
 *
 * Other keywords that can be used in the input files are:
 * - `$$atomCount$$`: Number of atoms in the molecule.
 * - `$$bondCount$$`: Number of bonds in the molecule.
 *
 * Progress and Status Updates
 * ===========================
 *
 * A long-running command script can report its progress while it works, so the
 * user sees a determinate progress bar and/or a status message instead of an
 * anonymous spinner. To do so, print a single line of JSON to standard output
 * of the form:
~~~{.js}
{"avogadro": {"message": "Optimizing conformer 3 of 25", "value": 3, "maximum":
25}}
~~~
 * All three members are optional:
 * - `message`: status text to display, e.g. "Current energy: -135.2 eV".
 * - `value`: the current step of a determinate progress bar.
 * - `maximum`: the total number of steps. Supply `value` and `maximum`
 *   together; a `message` on its own just updates the text and leaves the bar
 *   as it was.
 *
 * These lines are consumed by Avogadro and removed from the script's output,
 * so they do not interfere with the final result. A line is only treated as a
 * progress update if it is a complete JSON object on one line with exactly one
 * member, named `avogadro`, whose value is an object — a pretty-printed result
 * block is never mistaken for one, and any other output the script prints is
 * passed through untouched.
 *
 * **Check `AVO_PROGRESS_PROTOCOL` before printing an envelope.** Avogadro
 * 2.0.0 and earlier read the whole of a script's standard output as a single
 * JSON document, so an extra line makes that parse fail and the command
 * reports an error instead of its result. Avogadro sets this environment
 * variable only when it is reading progress updates, so a script that guards
 * on it keeps working on older releases — it just shows the old indeterminate
 * spinner. The value is the protocol revision, currently `1`.
 *
 * **`flush=True` is required.** Python block-buffers standard output when it is
 * connected to a pipe rather than a terminal, so without an explicit flush the
 * updates sit in the buffer and only reach Avogadro when the script exits — by
 * which point the progress bar is gone.
 *
 * The `avogadro.command` module (shipped with Avogadro) handles both of these,
 * and is a no-op when progress is unsupported, so it is always safe to call:
~~~{.py}
from avogadro.command import report_progress

for i, conformer in enumerate(conformers, start=1):
    report_progress(f"Conformer {i} of {len(conformers)}", i, len(conformers))
    optimize(conformer)

report_progress("Writing results")
~~~
 * That module is not importable in every environment a script may run in (for
 * example a package plugin with its own pixi environment), so scripts are free
 * to copy this self-contained equivalent instead. Do not drop the environment
 * check — without it the script breaks on Avogadro 2.0.0:
~~~{.py}
import json, os

def report_progress(message=None, value=None, maximum=None):
    # Older Avogadro cannot parse these lines; stay silent there.
    if not os.environ.get("AVO_PROGRESS_PROTOCOL"):
        return
    payload = {}
    if message is not None: payload["message"] = message
    if value is not None:   payload["value"] = value
    if maximum is not None: payload["maximum"] = maximum
    # flush=True is required - stdout is block-buffered when piped
    print(json.dumps({"avogadro": payload}), flush=True)
~~~
 * Reporting progress is entirely optional; a script that prints nothing until
 * it is finished behaves exactly as it always has.
 *
 * The progress dialog shown while a command runs has a Cancel button, which
 * kills the script's process. Scripts that write files or otherwise touch state
 * outside Avogadro should be prepared to be terminated partway through.
 *
 * Error Handling
 * ==============
 *
 * In general, these scripts should be written robustly so that they will not
 * fail under normal circumstances. However, if for some reason an error
 * occurs that must be reported to the user, simply write the error message to
 * standard output as plain text (i.e. not JSON), and it will be shown to the
 * user.
 *
 * While a command script runs (`--run-command`), its standard output and
 * standard error are kept separate: the result and any plain-text error belong
 * on standard output, while standard error is captured for diagnostics and
 * reported if the output cannot be parsed. This means library chatter and
 * warnings on standard error cannot corrupt the result.
 *
 * Debugging
 * =========
 *
 * Debugging may be enabled by defining AVO_QM_INPUT_DEBUG in the process's
 * environment. This will cause the <tt>--debug</tt> option to be passed in
 * all calls to generator scripts, and will print extra information to the
 * qDebug() stream from within avogadro. The script is free to handle the
 * debug flag as the author wishes.
 */
class AVOGADROQTGUI_EXPORT InterfaceScript : public QObject
{
  Q_OBJECT
public:
  /**
   * Constructor
   * @param scriptFilePath_ Absolute path to generator script.
   */
  explicit InterfaceScript(const QString& scriptFilePath_,
                           QObject* parent_ = nullptr);
  explicit InterfaceScript(QObject* parent_ = nullptr);
  ~InterfaceScript() override;

  /**
   * @return True if debugging is enabled.
   */
  bool debug() const;

  /**
   * @return True if the generator is configured with a valid script.
   */
  bool isValid() const;

  /**
   * Query the script for the available options (<tt>--generate-options</tt>)
   * and return the output as a JSON object.
   * @note The results will be cached the first time this function is called
   * and reused in subsequent calls.
   * @note If an error occurs, the error string will be set. Call hasErrors()
   * to check for success, and errorString() or errorList() to get a
   * user-friendly description of the error.
   */
  QJsonObject options() const;

  /**
   * Return a user-friendly name for the script.
   * @note In package mode this is taken from package metadata. For legacy
   *       script mode, the value is queried from <tt>--display-name</tt>.
   * @note The results will be cached the first time this function is called
   * and reused in subsequent calls.
   * @note If an error occurs, the error string will be set. Call hasErrors()
   * to check for success, and errorString() or errorList() to get a
   * user-friendly description of the error.
   */
  QString displayName() const;

  /**
   * Set the name returned by displayName(), for a caller which knows it
   * already, so that the script need not be asked. It is cleared by
   * setScriptFilePath().
   */
  void setDisplayName(const QString& name);

  /**
   * Query the script for the menu path (<tt>--menu-path</tt>).
   * @note The results will be cached the first time this function is called
   * and reused in subsequent calls.
   * @note If an error occurs, the error string will be set. Call hasErrors()
   * to check for success, and errorString() or errorList() to get a
   * user-friendly description of the error.
   */
  QString menuPath() const;

  /**
   * @return The path to the generator file.
   */
  QString scriptFilePath() const;

  /**
   * Set the path to the input generator script file. This will reset any
   * cached data held by this class.
   */
  void setScriptFilePath(const QString& scriptFile);

  /**
   * Access to the underlying PythonScript interpreter for direct
   * configuration (e.g. setting package mode via setPackageInfo()).
   * @{
   */
  PythonScript& interpreter() { return *m_interpreter; }
  const PythonScript& interpreter() const { return *m_interpreter; }
  /** @} */

  /**
   * Clear any cached data and return to an uninitialized state.
   */
  void reset();

  /**
   * Set the user options directly from a JSON object, bypassing the
   * --print-options script call. Use this for package-based plugins whose
   * options are stored in a file referenced by the pyproject.toml metadata.
   * Insert "inputMoleculeFormat" into @p opts before calling if you need a
   * specific molecule format (mirrors the InputGenerator::setOptions()
   * pattern). A "highlightStyles" array in @p opts replaces any styles parsed
   * earlier, so a package can supply its styles this way. After calling this,
   * reloadOptions() on the widget will use the cached options without
   * invoking the script.
   */
  void setOptionsJson(const QJsonObject& opts);

  /**
   * Asynchronously run a command script using the supplied options object and
   * molecule. See the class documentation for details on the @p options_
   * object format.
   *
   * @return true on success and false on failure.
   * @note If an error occurs, the error string will be set. Call hasErrors()
   * to check for success, and errorString() or errorList() to get a
   * user-friendly description of the error.
   */
  bool runCommand(const QJsonObject& options_, Core::Molecule* mol);

  /**
   * Supply the current view camera, so that the CJSON handed to the script
   * carries the orientation the user is actually looking at.
   *
   * The matrices are written to the CJSON as \c properties.modelView and
   * \c properties.projection, the same keys CjsonFormat uses, and they
   * override any stale matrices the molecule kept from the file it was read
   * from. Without this, a script only ever sees the camera as of the last
   * save.
   *
   * @param modelView The camera's world-to-eye transform.
   * @param projection The camera's projection matrix. Its (3, 3) element is 0
   * for a perspective camera and 1 for an orthographic one.
   */
  void setCamera(const Matrix4f& modelView, const Matrix4f& projection);

  /**
   * Finish processing an asynchronous command script
   */
  bool processCommand(Core::Molecule* mol);

  /**
   * Request input files from the script using the supplied options object and
   * molecule. See the class documentation for details on the @p options_
   * object format.
   *
   * If the files are generated successfully, use the functions
   * numberOfInputFiles(), fileNames(), and fileContents() to retrieve them.
   *
   * @return true on success and false on failure.
   * @note If an error occurs, the error string will be set. Call hasErrors()
   * to check for success, and errorString() or errorList() to get a
   * user-friendly description of the error.
   */
  bool generateInput(const QJsonObject& options_, const Core::Molecule& mol);

  /**
   * @return The number of input files stored by generateInput().
   * @note This function is only valid after a successful call to
   * generateInput().
   */
  int numberOfInputFiles() const;

  /**
   * @return A list of filenames created by generateInput().
   * @note This function is only valid after a successful call to
   * generateInput().
   */
  QStringList fileNames() const;

  /**
   * @return The "main" input file of the collection. This is the input file
   * used by MoleQueue to determine the $$inputFileName$$ and
   * $$inputFileBaseName$$ keywords.
   * @note This function is only valid after a successful call to
   * generateInput().
   */
  QString mainFileName() const;

  /**
   * @return A file contents corresponding to @p fileName. Must call
   * generateInput() first.
   * @sa fileNames
   */
  QString fileContents(const QString& fileName) const;

  /**
   * @return A syntax highlighter for the file @a fileName. Must call
   * generateInput() first. The caller takes ownership of the returned object.
   * If no syntax highlighter is defined, this function returns nullptr.
   * @sa fileNames
   */
  QtGui::GenericHighlighter* createFileHighlighter(
    const QString& fileName) const;

  /**
   * @return True if an error is set.
   */
  bool hasErrors() const { return !m_errors.isEmpty(); }

  /**
   * Reset the error counter.
   */
  void clearErrors() { m_errors.clear(); }

  /**
   * @return A QStringList containing all errors that occurred in the last call
   * to the input generator script.
   */
  QStringList errorList() const { return m_errors; }

  /**
   * @return A QStringList containing all warnings returned by the input
   * generator script in the last call to generateInput. These are
   * script-specific warnings.
   */
  QStringList warningList() const { return m_warnings; }

signals:
  void finished();

  /**
   * A running command script reported its progress. See the "Progress and
   * Status Updates" section above for the script-side protocol.
   * @param message Status text to show, or an empty string if the script did
   * not supply one.
   * @param value The current step, or -1 if the script did not supply one.
   * @param maximum The total number of steps, or -1 if the script did not
   * supply one.
   */
  void progress(const QString& message, int value, int maximum);

public slots:
  /**
   * Enable/disable debugging.
   */
  void setDebug(bool d);

  /**
   * Receives a signal when asynchronous command scripts are finished
   */
  void commandFinished();

private slots:
  /**
   * Translate a progress envelope from a running command script into the
   * progress() signal.
   */
  void handleProgress(const QJsonObject& payload);

protected:
  bool parseJson(const QByteArray& json, QJsonDocument& doc) const;
  QString generateCoordinateBlock(const QString& spec,
                                  const Core::Molecule& mol) const;
  void replaceKeywords(QString& str, const Core::Molecule& mol,
                       const QJsonObject& options) const;
  QString generateZMatrixBlock(const QString& spec, const Core::Molecule& mol,
                               bool padded) const;
  bool parseHighlightStyles(const QJsonArray& json) const;
  bool parseRules(const QJsonArray& json,
                  QtGui::GenericHighlighter& highligher) const;
  bool parseFormat(const QJsonObject& json, QTextCharFormat& format) const;
  bool parsePattern(const QJsonValue& json, QRegularExpression& pattern) const;

private:
  QtGui::PythonScript* m_interpreter;

  void setDefaultPythonInterpreter();
  QByteArray execute(const QStringList& args,
                     const QByteArray& scriptStdin = QByteArray()) const;
  QString processErrorString(const QProcess& proc) const;
  bool insertMolecule(QJsonObject& json, const Core::Molecule& mol,
                      bool includeCubes = true) const;
  void insertCamera(QJsonObject& cjson) const;

  /**
   * @return true if the script declared <tt>"hiddenAtoms": "include"</tt>.
   */
  bool includesHiddenAtoms() const;

  /**
   * @return true if the script declared <tt>"periodicImages": "include"</tt>,
   * asking for every displayed atom of a periodic structure rather than the
   * translational cell without duplicate images.
   */
  bool includesPeriodicImages() const;

  /**
   * Decide what the script is shown of @p mol, and reset the bookkeeping for
   * the reply.
   *
   * @param copy Receives the molecule without its hidden atoms when there are
   * any, and the script has not opted out.
   * @param skipIfNoMolecule true if nothing is left out when the script is
   * sent no molecule at all (inputMoleculeFormat "None").
   * @return The molecule to send (@p mol itself, or @p copy), or nullptr, with
   * an error set, if nothing visible is left.
   */
  const Core::Molecule* visibleMolecule(const Core::Molecule& mol,
                                        Core::Molecule& copy,
                                        bool skipIfNoMolecule);

  /**
   * Write the positions of @p returned onto the atoms that were sent, if it
   * has the same atoms in the same order. Otherwise set an error and change
   * nothing.
   */
  bool applyVisiblePositions(const Core::Molecule& returned,
                             QtGui::Molecule* guiMol);

  /** Map a reply's atom index to the full molecule. */
  bool originalAtomIndex(double visibleIndex, Index fullCount,
                         Index& original) const;

  // File extension of requested molecule format
  mutable QString m_moleculeExtension;
  mutable QString m_displayName;
  mutable QString m_menuPath;
  mutable QJsonObject m_options;
  // True once options came from the script or setOptionsJson(), even if empty
  mutable bool m_optionsLoaded = false;
  mutable QStringList m_warnings;
  mutable QStringList m_errors;

  // Filled in when atoms on hidden layers were not sent. The map gives, for
  // each visible atom, its index in the full molecule; it and the full atom
  // count are what the reply must match.
  // (Empty when nothing was left out.)
  std::vector<Index> m_visibleMap;
  Index m_fullAtomCount = 0;

  QStringList m_filenames;
  QString m_mainFileName;
  QMap<QString, QString> m_files;
  QMap<QString, QtGui::GenericHighlighter*> m_fileHighlighters;

  mutable QMap<QString, QtGui::GenericHighlighter*> m_highlightStyles;

  // The view camera, when the caller has one to offer.
  bool m_hasCamera = false;
  Matrix4f m_modelView;
  Matrix4f m_projection;
};

inline bool InterfaceScript::isValid() const
{
  displayName();
  return !hasErrors();
}

} // namespace QtGui
} // namespace Avogadro

#endif // AVOGADRO_MOLEQUEUE_INTERFACESCRIPT_H
