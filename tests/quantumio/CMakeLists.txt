# Fail any registered test that runs no gtest cases (see tests/CMakeLists.txt).
cmake_language(DEFER CALL avogadro_fail_on_empty_gtest)

# Specify the name of each test (the Test will be appended where needed).
set(tests
  cube
  densitycube
  fchk
  gamessus
  gaussiansettools
  genericoutput
  mkl
  molden
  mopacaux
  nwchemlog
  orca
  qcschema
  referencedensity
  # TODO
  # GAMESS UK
  # NWChem JSON
)

include_directories("${CMAKE_CURRENT_BINARY_DIR}"
	"${AvogadroLibs_BINARY_DIR}/avogadro/quantumio")

set(AVOGADRO_DATA ${AVOGADRO_DATA_ROOT})

configure_file("${CMAKE_CURRENT_SOURCE_DIR}/quantumiotests.h.in"
  "${CMAKE_CURRENT_BINARY_DIR}/quantumiotests.h" @ONLY)

# Build up the source file names.
set(testSrcs "")
foreach(TestName ${tests})
  message(STATUS "Adding ${TestName} test.")
  string(TOLOWER ${TestName} testname)
  list(APPEND testSrcs ${testname}test.cpp)
endforeach()
message(STATUS "Test source files: ${testSrcs}")

# Add a single executable for all of our tests.
add_executable(AvogadroQuantumIOTests ${testSrcs})
target_link_libraries(AvogadroQuantumIOTests Avogadro::IO Avogadro::QuantumIO
  nlohmann_json::nlohmann_json ${GTEST_BOTH_LIBRARIES} ${EXTRA_LINK_LIB})

# Now add all of the tests, using the gtest_filter argument so that only those
# cases are run in each test invocation.
foreach(TestName ${tests})
  if(TestName STREQUAL "cube")
    add_test(NAME "QuantumIo-cube"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=GaussianCubeTest.*")
  elseif(TestName STREQUAL "densitycube")
    # Parameterized (TEST_P): gtest names these cases
    # "Prefix/DensityCubeTest.case/index", which a "DensityCubeTest.*"
    # filter would not match -- ctest would run nothing and report success.
    add_test(NAME "QuantumIo-densitycube"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=*DensityCubeTest*")
  elseif(TestName STREQUAL "referencedensity")
    # Parameterized (TEST_P), see densitycube above.
    add_test(NAME "QuantumIo-referencedensity"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=*ReferenceDensityTest*")
  elseif(TestName STREQUAL "fchk")
    add_test(NAME "QuantumIo-fchk"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=GaussianFchkTest.*")
  elseif(TestName STREQUAL "gamessus")
    add_test(NAME "QuantumIo-gamessus"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=GAMESSUSTest.*")
  elseif(TestName STREQUAL "gaussiansettools")
    add_test(NAME "QuantumIo-gaussiansettools"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=GaussianSetToolsTest.*")
  elseif(TestName STREQUAL "genericoutput")
    # genericoutputtest.cpp also defines GenericOutputPatternTest.
    add_test(NAME "QuantumIo-genericoutput"
      COMMAND AvogadroQuantumIOTests
      "--gtest_filter=GenericOutputTest.*:GenericOutputPatternTest.*")
  elseif(TestName STREQUAL "mkl")
    add_test(NAME "QuantumIo-mkl"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=MklTest.*")
  elseif(TestName STREQUAL "molden")
    add_test(NAME "QuantumIo-molden"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=MoldenTest.*")
  elseif(TestName STREQUAL "mopacaux")
    add_test(NAME "QuantumIo-mopacaux"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=MopacAuxTest.*")
  elseif(TestName STREQUAL "nwchemlog")
    add_test(NAME "QuantumIo-nwchemlog"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=NWChemLogTest.*")
  elseif(TestName STREQUAL "orca")
    add_test(NAME "QuantumIo-orca"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=OrcaTest.*")
  elseif(TestName STREQUAL "qcschema")
    add_test(NAME "QuantumIo-qcschema"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=QCSchemaTest.*")
  else()
    add_test(NAME "QuantumIo-${TestName}"
      COMMAND AvogadroQuantumIOTests "--gtest_filter=${TestName}Test.*")
  endif()
endforeach()

if (DEFINED ENV{LIB_FUZZING_ENGINE})
  option(ENABLE_FUZZ "Enable fuzz testing." ON)
else()
  option(ENABLE_FUZZ "Enable fuzz testing." OFF)
endif()

if(ENABLE_FUZZ OR DEFINED ENV{LIB_FUZZING_ENGINE})
  # File extensions, not format names -- fuzztest.cpp hands each straight to
  # readString(), and an extension no registered format claims for reading
  # builds a target that silently tests nothing. QCSchema's extension is
  # "qcjson"; "qcschema" matched nothing and never reached a parser.
  set(fuzz
    aux
    cube
    fchk
    gamess
    mkl
    molden
    nwchem
    orca
    qcjson
  )
  foreach(fuzzName ${fuzz})
    add_executable(fuzz_${fuzzName} fuzztest.cpp)
    target_compile_definitions(fuzz_${fuzzName} PRIVATE -DFUZZ_INPUT_FORMAT="${fuzzName}")
    if(DEFINED ENV{LIB_FUZZING_ENGINE})
      target_link_libraries(fuzz_${fuzzName} PRIVATE Avogadro::IO Avogadro::QuantumIO $ENV{LIB_FUZZING_ENGINE})
    else()
      target_compile_options(fuzz_${fuzzName} PRIVATE ${AvogadroLibs_FUZZ_COMPILE_OPTIONS})
      target_link_options(fuzz_${fuzzName} PRIVATE ${AvogadroLibs_FUZZ_LINK_OPTIONS})
      target_link_libraries(fuzz_${fuzzName} PRIVATE Avogadro::IO Avogadro::QuantumIO ${AvogadroLibs_FUZZ_LINK_LIBS})
    endif()
  endforeach()
endif()
