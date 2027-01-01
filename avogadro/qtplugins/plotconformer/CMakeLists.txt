set(plotconformer_srcs
  plotconformer.cpp
  fluctuationdialog.cpp
  fluctuationseries.cpp
)

avogadro_plugin(PlotConformer
  "Create Conformer plots (RMSD and Energy)."
  ExtensionPlugin
  plotconformer.h
  PlotConformer
  "${plotconformer_srcs}"
  ""
)
