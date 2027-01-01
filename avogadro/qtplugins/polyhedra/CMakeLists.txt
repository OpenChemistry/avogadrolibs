avogadro_plugin(Polyhedra
  "Coordination polyhedra rendering scheme"
  ScenePlugin
  polyhedra.h
  Polyhedra
  polyhedra.cpp
  "")

target_link_libraries(Polyhedra PRIVATE Avogadro::Rendering)
