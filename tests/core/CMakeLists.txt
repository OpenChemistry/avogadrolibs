# Fail any registered test that runs no gtest cases (see tests/CMakeLists.txt).
cmake_language(DEFER CALL avogadro_fail_on_empty_gtest)

# Specify the name of each test (the Test will be appended where needed).
set(tests
  AngleIterator
  AngleTools
  Aromaticity
  Array
  Atom
  AtomState
  AtomTuple
  AtomTyper
  AtomUtilities
  BasisSet
  Bond
  BondOrderPerception
  BondState
  Column
  Constraint
  ConstraintTools
  ContrastColor
  ConformerQuantity
  ConvexHull
  CoordinateBlockGenerator
  CoordinateSet
  CrystalTools
  Cube
  DihedralIterator
  Eigen
  FrozenMaskColumn
  Element
  GaussianPrimitiveNormalization
  GaussianSet
  GaussianShellNormalization
  Graph
  HiddenAtoms
  InternalCoordinates
  Kekulize
  Layer
  LayerManager
  Mesh
  Molecule
  MoleculeSnapshot
  Mutex
  NeighborPerceiver
  PropertyMap
  Residue
  RingPerceiver
  SecondaryStructure
  SlaterSet
  Superposition
  Utilities
  UnitCell
  Variant
  VariantMap
  )
# The space group table does not need spglib; only some of the SpaceGroup
# cases do, and they are compiled out without it.
list(APPEND tests SpaceGroup)

# Build up the source file names.
set(testSrcs "")
foreach(TestName ${tests})
  message(STATUS "Adding ${TestName} test.")
  string(TOLOWER ${TestName} testname)
  list(APPEND testSrcs ${testname}test.cpp)
endforeach()
message(STATUS "Test source files: ${testSrcs}")

# Add a single executable for all of our tests.
add_executable(AvogadroTests ${testSrcs})
target_link_libraries(AvogadroTests Avogadro::Core
  ${GTEST_BOTH_LIBRARIES} ${EXTRA_LINK_LIB})
# Helpers shared between the core and io bond order tests.
target_include_directories(AvogadroTests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/..")

if(USE_SPGLIB)
  target_compile_definitions(AvogadroTests PRIVATE AVOGADRO_TEST_HAS_SPGLIB)
endif()

# Now add all of the tests, using the gtest_filter argument so that only those
# cases are run in each test invocation.
# Tests written as gtest parameterized suites (TEST_P). Their full case
# names are "Prefix/SuiteTest.case/index", which the plain "SuiteTest.*"
# filter below would not match -- ctest would then run zero cases and still
# report success.
set(parameterizedTests
  GaussianPrimitiveNormalization
  GaussianShellNormalization
  )

foreach(TestName ${tests})
  if(TestName STREQUAL "GaussianPrimitiveNormalization")
    # gaussianprimitivenormalizationtest.cpp also defines the parameterized
    # GaussianRadialIncludedTest.
    set(testFilter "*GaussianPrimitiveNormalizationTest*:*GaussianRadialIncludedTest*")
  elseif(${TestName} IN_LIST parameterizedTests)
    set(testFilter "*${TestName}Test*")
  elseif(TestName STREQUAL "Molecule")
    # moleculetest.cpp also defines MoleculeCoordinateSetTest and
    # MoleculeResidueTest.
    set(testFilter
      "MoleculeTest.*:MoleculeCoordinateSetTest.*:MoleculeResidueTest.*")
  else()
    set(testFilter "${TestName}Test.*")
  endif()
  add_test(NAME "Core-${TestName}"
    COMMAND AvogadroTests "--gtest_filter=${testFilter}")
endforeach()

if (DEFINED ENV{LIB_FUZZING_ENGINE})
  option(ENABLE_FUZZ "Enable fuzz testing." ON)
else()
  option(ENABLE_FUZZ "Enable fuzz testing." OFF)
endif()

if(ENABLE_FUZZ OR DEFINED ENV{LIB_FUZZING_ENGINE})
  set(core_fuzz array bond coordinateblockgenerator crystal graph layer molecule neighbor residue ring secondarystructure utilities variant variantmap)
  foreach(fuzzName ${core_fuzz})
    add_executable(fuzz_core_${fuzzName} fuzz-${fuzzName}.cpp)
    if(DEFINED ENV{LIB_FUZZING_ENGINE})
      target_link_libraries(fuzz_core_${fuzzName} PRIVATE Avogadro::Core $ENV{LIB_FUZZING_ENGINE})
    else()
      target_compile_options(fuzz_core_${fuzzName} PRIVATE ${AvogadroLibs_FUZZ_COMPILE_OPTIONS})
      target_link_options(fuzz_core_${fuzzName} PRIVATE ${AvogadroLibs_FUZZ_LINK_OPTIONS})
      target_link_libraries(fuzz_core_${fuzzName} PRIVATE Avogadro::Core ${AvogadroLibs_FUZZ_LINK_LIBS})
    endif()
  endforeach()
endif()
