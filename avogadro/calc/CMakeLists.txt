add_library(Calc)

avogadro_headers(Calc
  chargemodel.h
  chargemanager.h
  defaultmodel.h
  eeqdata.h
  eeqmodel.h
  energycalculator.h
  energyoptimizer.h
  energymanager.h
  gradients.h
  internalpreconditioner.h
  lennardjones.h
  uff.h
  uffdata.h
)

target_sources(Calc PRIVATE
  chargemodel.cpp
  chargemanager.cpp
  defaultmodel.cpp
  eeqmodel.cpp
  energycalculator.cpp
  energyoptimizer.cpp
  energymanager.cpp
  internalpreconditioner.cpp
  lennardjones.cpp
  uff.cpp
)

avogadro_add_library(Calc)

find_package(Threads REQUIRED)

target_link_libraries(Calc
  PUBLIC Avogadro::Core
  PRIVATE cppoptlib Threads::Threads)
