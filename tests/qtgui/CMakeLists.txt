# Fail any registered test that runs no gtest cases (see tests/CMakeLists.txt).
cmake_language(DEFER CALL avogadro_fail_on_empty_gtest)

include_directories("${CMAKE_CURRENT_BINARY_DIR}"
  "${AvogadroLibs_BINARY_DIR}/avogadro/qtgui"
  "${AvogadroLibs_BINARY_DIR}/avogadro/molequeue"
  "${AvogadroLibs_SOURCE_DIR}/tests/core")

find_package(Qt${QT_VERSION} COMPONENTS Widgets Network Test REQUIRED)

# Find python interpreter for input generator
if(USE_SUBPROCESS)
  find_package(Python3 COMPONENTS Interpreter)
endif()

# Setup config file with data location
set(AVOGADRO_DATA ${AVOGADRO_DATA_ROOT})
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/qtguitests.h.in"
  "${CMAKE_CURRENT_BINARY_DIR}/qtguitests.h" @ONLY)

# Specify the name of each test (the Test will be appended where needed).
set(tests
  BackgroundFileFormat
  CalcWorker
  ColorTheme
  CommandRegistry
  ElementTranslator
  EnergyUnits
  ExtensionPlugin
  FileFormatDialog
  FragmentTools
  GaussianSetConcurrent
  GenericHighlighter
  HydrogenTools
  JsonWidget
  LayerModel
  MeshGenerator
  Molecule
  MoleculeModel
  PluginLayerManager
  RWLayerManager
  RWMolecule
  ScientificSpinBox
  TimedProgressDialog
  TomlParse
  UndoMergeTracker
  Utilities
)

# GLWidget lives in QtOpenGL, which is only built with USE_OPENGL.
if(TARGET Avogadro::QtOpenGL)
  list(APPEND tests GLWidgetMolecule ImageSizeDialog)
  # On WASM, GLWidget's makeCurrent(), doneCurrent() and context() are private.
  if(NOT EMSCRIPTEN)
    list(APPEND tests GLWidgetRenderImage)
  endif()
  set(QtOpenGLLink Avogadro::QtOpenGL)
endif()

if(USE_SUBPROCESS)
  list(APPEND tests PackageManager ScriptProgress)
  if(Python3_EXECUTABLE)
    list(APPEND tests InterfaceScript PythonScript)
  endif()
endif()

if(USE_SUBPROCESS AND Python3_EXECUTABLE AND TARGET Avogadro::MoleQueue)
  list(APPEND tests InputGeneratorError)
  set(InputGeneratorLink Avogadro::MoleQueue)
endif()

if (BUILD_MOLEQUEUE AND USE_SUBPROCESS)
  # Pull in MoleQueue
  find_package(MoleQueue REQUIRED NO_MODULE)
  include_directories(${MoleQueue_INCLUDE_DIRS})
  list(APPEND tests
    MoleQueueQueueListModel
  )
  set(MoleQueueLink Avogadro::MoleQueue MoleQueueClient)
endif()

if(USE_SUBPROCESS AND Python3_EXECUTABLE AND AVOGADRO_DATA)
  list(APPEND tests
    # these are still somewhat broken
    # but it's not crucial
    #FileBrowseWidget
    #InputGenerator
    #InputGeneratorWidget
  )
  list(APPEND MoleQueueLink Avogadro::MoleQueue)
endif()

# Build up the source file names.
set(testSrcs "")
foreach(TestName ${tests})
  message(STATUS "Adding ${TestName} test.")
  string(TOLOWER ${TestName} testname)
  list(APPEND testSrcs ${testname}test.cpp)
endforeach()

# Add a single executable for all of our tests.
# main.cpp creates the one QApplication, so link gtest without gtest_main.
add_executable(AvogadroQtGuiTests main.cpp ${testSrcs})
target_link_libraries(AvogadroQtGuiTests Avogadro::QtGui ${QtOpenGLLink}
 ${MoleQueueLink} ${InputGeneratorLink}
 ${GTEST_LIBRARIES} ${EXTRA_LINK_LIB}
 Qt${QT_VERSION}::Widgets Qt${QT_VERSION}::Test)

# Regression: colorTheme() must work under a plain QCoreApplication, which the
# QApplication in main.cpp rules out, so this one test has a binary of its own.
add_executable(AvogadroQtGuiCoreAppTests colorthemecoreapptest.cpp)
target_link_libraries(AvogadroQtGuiCoreAppTests Avogadro::QtGui
 ${GTEST_LIBRARIES} ${EXTRA_LINK_LIB} Qt${QT_VERSION}::Core)
add_test(NAME "QtGui-ColorThemeCoreApp" COMMAND AvogadroQtGuiCoreAppTests)

# The peptide builder of the InsertPeptide plugin has no widgets, so it is
# compiled straight into its test rather than through the plugin. It reads the
# amino acid z-matrices of the fragments repository, which the test skips
# itself without.
set(peptideSrc "${AvogadroLibs_SOURCE_DIR}/avogadro/qtplugins/insertpeptide")
add_executable(AvogadroPeptideBuilderTests
  peptidebuildertest.cpp "${peptideSrc}/peptidebuilder.cpp")
target_include_directories(AvogadroPeptideBuilderTests PRIVATE "${peptideSrc}")
target_compile_definitions(AvogadroPeptideBuilderTests PRIVATE
  PEPTIDE_AMINO_DIR="${AvogadroLibs_SOURCE_DIR}/../fragments/amino")
target_link_libraries(AvogadroPeptideBuilderTests Avogadro::Core
 ${GTEST_BOTH_LIBRARIES} ${EXTRA_LINK_LIB} Qt${QT_VERSION}::Core)
add_test(NAME "QtGui-PeptideBuilder" COMMAND AvogadroPeptideBuilderTests)

# Now add all of the tests, using the gtest_filter argument so that only those
# cases are run in each test invocation.
foreach(TestName ${tests})
  if(TestName STREQUAL "PackageManager")
    # packagemanagertest.cpp also defines the TomlParsing and LocalInstallTest
    # suites.
    add_test(NAME "QtGui-PackageManager"
      COMMAND AvogadroQtGuiTests
      "--gtest_filter=PackageManagerTest.*:TomlParsing.*:LocalInstallTest.*")
  else()
    add_test(NAME "QtGui-${TestName}"
      COMMAND AvogadroQtGuiTests "--gtest_filter=${TestName}Test.*")
  endif()
endforeach()

if (DEFINED ENV{LIB_FUZZING_ENGINE})
  option(ENABLE_FUZZ "Enable fuzz testing." ON)
else()
  option(ENABLE_FUZZ "Enable fuzz testing." OFF)
endif()

if(ENABLE_FUZZ OR DEFINED ENV{LIB_FUZZING_ENGINE})
  set(qtgui_fuzz rwmolecule generichighlighter jsonwidget layermanager)
  if(USE_SUBPROCESS)
    list(APPEND qtgui_fuzz interfacescript-json)
  endif()
  foreach(fuzzName ${qtgui_fuzz})
    add_executable(fuzz_qtgui_${fuzzName} fuzz-${fuzzName}.cpp)
    if(DEFINED ENV{LIB_FUZZING_ENGINE})
      target_link_libraries(fuzz_qtgui_${fuzzName}
        PRIVATE Avogadro::QtGui
        Qt${QT_VERSION}::Widgets Qt${QT_VERSION}::Test
        $ENV{LIB_FUZZING_ENGINE})
    else()
      target_compile_options(fuzz_qtgui_${fuzzName} PRIVATE ${AvogadroLibs_FUZZ_COMPILE_OPTIONS})
      target_link_options(fuzz_qtgui_${fuzzName} PRIVATE ${AvogadroLibs_FUZZ_LINK_OPTIONS})
      target_link_libraries(fuzz_qtgui_${fuzzName}
        PRIVATE Avogadro::QtGui
        Qt${QT_VERSION}::Widgets Qt${QT_VERSION}::Test ${AvogadroLibs_FUZZ_LINK_LIBS})
    endif()
  endforeach()
endif()
