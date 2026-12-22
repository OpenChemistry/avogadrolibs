if(QT_VERSION EQUAL 6)
  find_package(Qt6 COMPONENTS Widgets Concurrent REQUIRED)
endif()

# Provide some simple API to find the plugins, scripts, etc.
if(APPLE)
  # It is a special case, the app bundle logic breaks the relative pathing.
  add_definitions(-DAvogadroLibs_LIB_DIR=\"lib\")
  add_definitions(-DAvogadroLibs_DATA_DIR=\"share\")
else()
  add_definitions(-DAvogadroLibs_LIB_DIR=\"${INSTALL_LIBRARY_DIR}\")
  add_definitions(-DAvogadroLibs_DATA_DIR=\"${INSTALL_DATA_DIR}\")
endif()

if(USE_SPGLIB)
  add_definitions(-DUSE_SPGLIB)
endif()

if(USE_SUBPROCESS)
  # Find python for input generator scripts:
  find_package(Python3 COMPONENTS Interpreter)

  file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/avogadropython.h.in"
"namespace Avogadro {
static const char *pythonInterpreterPath = \"${Python3_EXECUTABLE}\";
}
")
  configure_file("${CMAKE_CURRENT_BINARY_DIR}/avogadropython.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/avogadropython.h")
endif()

add_library(QtGui)

if(USE_PLOTTER)
  find_package(JKQTPlotter${QT_VERSION} REQUIRED)
endif()

avogadro_headers(QtGui
  backgroundfileformat.h
  calcworker.h
  colorbutton.h
  colortheme.h
  commandregistry.h
  containerwidget.h
  customelementdialog.h
  conformerquantitytranslator.h
  elementtranslator.h
  energyunits.h
  energyunitsdialog.h
  extensionplugin.h
  filebrowsewidget.h
  fileformatdialog.h
  gaussiansetconcurrent.h
  generichighlighter.h
  fragmenttools.h
  hydrogentools.h
  insertfragmentdialog.h
  iodevicestreambuf.h
  jsonwidget.h
  layermodel.h
  rwlayermanager.h
  scientificspinbox.h
  meshgenerator.h
  molecule.h
  moleculemodel.h
  multiviewwidget.h
  periodictableview.h
  tomlparse.h
  persistentatom.h
  persistentbond.h
  pluginlayermanager.h
  richtextdelegate.h
  rwmolecule.h
  sceneplugin.h
  scenepluginmodel.h
  slatersetconcurrent.h
  sortfiltertreeproxymodel.h
  timedprogressdialog.h
  toolplugin.h
  undomergetracker.h
  utilities.h
  viewfactory.h
)

target_sources(QtGui PRIVATE
  backgroundfileformat.cpp
  calcworker.cpp
  colorbutton.cpp
  colortheme.cpp
  commandregistry.cpp
  containerwidget.cpp
  customelementdialog.cpp
  elementdetail_p.cpp
  elementitem_p.cpp
  conformerquantitytranslator.cpp
  elementtranslator.cpp
  energyunits.cpp
  energyunitsdialog.cpp
  extensionplugin.cpp
  filebrowsewidget.cpp
  fileformatdialog.cpp
  gaussiansetconcurrent.cpp
  generichighlighter.cpp
  fragmenttools.cpp
  hydrogentools.cpp
  insertfragmentdialog.cpp
  jsonwidget.cpp
  layermodel.cpp
  richtextdelegate.cpp
  scientificspinbox.cpp
  rwlayermanager.cpp
  meshgenerator.cpp
  molecule.cpp
  moleculemodel.cpp
  multiviewwidget.cpp
  periodictablescene_p.cpp
  tomlparse.cpp
  periodictableview.cpp
  pluginlayermanager.cpp
  rwmolecule.cpp
  sceneplugin.cpp
  scenepluginmodel.cpp
  slatersetconcurrent.cpp
  sortfiltertreeproxymodel.cpp
  timedprogressdialog.cpp
  toolplugin.cpp
  undomergetracker.cpp
  utilities.cpp
  viewfactory.cpp
)

set(UIS
  customelementdialog.ui
  insertfragmentdialog.ui
)
qt_wrap_ui(UI_SOURCES ${UIS})
target_sources(QtGui PRIVATE ${UI_SOURCES})

set(RCS
  qtgui.qrc
)
qt_add_resources(RC_SOURCES ${RCS})
target_sources(QtGui PRIVATE ${RC_SOURCES})

if(USE_PLOTTER)
  avogadro_headers(QtGui
    chartdialog.h
    chartwidget.h
  )
  target_sources(QtGui PRIVATE
    chartdialog.cpp
    chartwidget.cpp
  )
endif()

avogadro_add_library(QtGui)
target_link_libraries(QtGui PUBLIC Avogadro::IO Avogadro::Calc Qt::Widgets Qt::Concurrent
  PRIVATE tomlplusplus::tomlplusplus)
if(USE_PLOTTER)
  target_link_libraries(QtGui PUBLIC JKQTPlotter${QT_VERSION}::JKQTPlotter${QT_VERSION})
  target_compile_definitions(QtGui PUBLIC USE_PLOTTER)
endif()

if(USE_SUBPROCESS)
  target_compile_definitions(QtGui PUBLIC AVOGADRO_USE_SUBPROCESS)
  avogadro_headers(QtGui
    pythonscript.h
    packagemanager.h
    interfacescript.h
    interfacewidget.h
  )
  target_sources(QtGui PRIVATE
    pythonscript.cpp
    packagemanager.cpp
    interfacescript.cpp
    interfacewidget.cpp
  )
endif()
