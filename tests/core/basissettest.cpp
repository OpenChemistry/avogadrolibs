/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/basisset.h>
#include <avogadro/core/slaterset.h>

using Avogadro::Core::BasisSet;
using Avogadro::Core::SlaterSet;

TEST(BasisSetTest, homo)
{
  SlaterSet basis;

  basis.setElectronCount(2, BasisSet::Paired);
  EXPECT_EQ(basis.homo(), 1);
  // EXPECT_TRUE(basis.homo(basis.homo()));

  EXPECT_EQ(basis.lumo(), 2);
  // EXPECT_TRUE(basis.lumo(basis.lumo()));

  basis = SlaterSet();
  basis.setElectronCount(2, BasisSet::Alpha);
  basis.setElectronCount(1, BasisSet::Beta);

  // the alpha HOMO (two alpha electrons)
  EXPECT_EQ(basis.homo(), 2);
  //  EXPECT_TRUE(basis.homo(basis.homo()));

  // This is broken: the lumo could be either the
  // next alpha or the next beta depending on the
  // energetics of the system

  // EXPECT_EQ(basis.lumo(), 2);
  // EXPECT_TRUE(basis.lumo(basis.lumo()));
}

// Orbitals are numbered from one: homo() is the number of occupied orbitals
// and lumo() is homo() + 1, with or without occupation data.
TEST(BasisSetTest, openShellHomoLumo)
{
  SlaterSet basis;

  // no electrons: nothing underflows
  EXPECT_EQ(basis.homo(), 0u);
  EXPECT_EQ(basis.lumo(), 1u);
  EXPECT_EQ(basis.homo(BasisSet::Beta), 0u);
  EXPECT_EQ(basis.lumo(BasisSet::Beta), 1u);

  // a doublet with 12 alpha and 11 beta electrons (e.g. NO2)
  basis.setElectronCount(12, BasisSet::Alpha);
  basis.setElectronCount(11, BasisSet::Beta);
  EXPECT_EQ(basis.homo(BasisSet::Alpha), 12u);
  EXPECT_EQ(basis.lumo(BasisSet::Alpha), 13u);
  EXPECT_EQ(basis.homo(BasisSet::Beta), 11u);
  EXPECT_EQ(basis.lumo(BasisSet::Beta), 12u);

  // the default type follows the alpha HOMO once spins are counted separately
  EXPECT_EQ(basis.homo(), 12u);
  EXPECT_EQ(basis.lumo(), 13u);

  // the beta fallback must not use the alpha count
  basis.setElectronCount(3, BasisSet::Beta);
  EXPECT_EQ(basis.homo(BasisSet::Beta), 3u);
  EXPECT_EQ(basis.lumo(BasisSet::Beta), 4u);

  // closed shell, including an odd number of electrons
  basis = SlaterSet();
  basis.setElectronCount(10, BasisSet::Paired);
  EXPECT_EQ(basis.homo(), 5u);
  EXPECT_EQ(basis.lumo(), 6u);
  basis.setElectronCount(9, BasisSet::Paired);
  EXPECT_EQ(basis.homo(), 5u);
  EXPECT_EQ(basis.lumo(), 6u);

  // closed shell given as separate, equal alpha and beta counts
  basis = SlaterSet();
  basis.setElectronCount(5, BasisSet::Alpha);
  basis.setElectronCount(5, BasisSet::Beta);
  EXPECT_EQ(basis.homo(), 5u);
  EXPECT_EQ(basis.lumo(), 6u);
}

TEST(BasisSetTest, homoLumoFromOccupancy)
{
  SlaterSet basis;
  // the occupation data agrees with the fallback numbering
  basis.setMolecularOrbitalOccupancy({ 2, 2, 2, 0, 0 }, BasisSet::Paired);
  EXPECT_EQ(basis.homo(), 3u);
  EXPECT_EQ(basis.lumo(), 4u);

  basis.setMolecularOrbitalOccupancy({ 1, 1, 1, 0, 0 }, BasisSet::Alpha);
  basis.setMolecularOrbitalOccupancy({ 1, 1, 0, 0, 0 }, BasisSet::Beta);
  EXPECT_EQ(basis.homo(BasisSet::Alpha), 3u);
  EXPECT_EQ(basis.lumo(BasisSet::Alpha), 4u);
  EXPECT_EQ(basis.homo(BasisSet::Beta), 2u);
  EXPECT_EQ(basis.lumo(BasisSet::Beta), 3u);

  // an empty first orbital: the number is still unsigned and defined
  basis.setMolecularOrbitalOccupancy({ 0, 0 }, BasisSet::Beta);
  EXPECT_EQ(basis.homo(BasisSet::Beta), 0u);
  EXPECT_EQ(basis.lumo(BasisSet::Beta), 1u);
}

TEST(BasisSetTest, homoFromOccupancy)
{
  SlaterSet basis;
  basis.setElectronCount(4, BasisSet::Paired);
  // same numbering as the electron-count fallback: HOMO 2, LUMO 3
  EXPECT_EQ(basis.homo(), 2);
  EXPECT_EQ(basis.lumo(), 3);

  basis.setMolecularOrbitalOccupancy({ 2, 2, 0, 0 });
  EXPECT_EQ(basis.homo(), 2);
  EXPECT_EQ(basis.lumo(), 3);
}
