/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/cube.h>
#include <avogadro/core/gaussianset.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/vector.h>
#include <avogadro/qtgui/gaussiansetconcurrent.h>

#include <QCoreApplication>
#include <QSignalSpy>

#include <cmath>
#include <utility>

using Avogadro::Vector3;
using Avogadro::Vector3i;
using Avogadro::Core::BasisSet;
using Avogadro::Core::Cube;
using Avogadro::Core::GaussianSet;
using Avogadro::Core::Molecule;
using Avogadro::QtGui::GaussianSetConcurrent;

namespace {

// One hydrogen atom with a single S shell and one MO.
void fillHydrogen(Molecule& m)
{
  m.addAtom(1);
  m.setAtomPosition3d(0, Vector3::Zero());
  auto* basis = new GaussianSet;
  basis->setMolecule(&m);
  basis->addBasis(0, GaussianSet::S);
  basis->addGto(0, 1.0, 1.0);
  basis->setMolecularOrbitals({ 1.0 });
  m.setBasisSet(basis);
}

void setUpCube(Cube& cube)
{
  cube.setLimits(Vector3(-2.0, -2.0, -2.0), Vector3i(9, 9, 9), 0.5f);
}

// The value at the center of a cube set up by setUpCube().
float center(const Cube& cube)
{
  return cube.value(4, 4, 4);
}
} // namespace

// Setting up a calculation writes into the basis set, so a basis set an undo
// snapshot shares has to be copied for the live molecule first.
TEST(GaussianSetConcurrentTest, setMoleculeDetachesASharedBasisSet)
{
  Molecule live;
  fillHydrogen(live);
  const Molecule snapshot(live);
  const BasisSet* shared = snapshot.basisSet();
  ASSERT_EQ(std::as_const(live).basisSet(), shared);

  GaussianSetConcurrent calculator;
  calculator.setMolecule(&live);
  EXPECT_NE(std::as_const(live).basisSet(), shared);
  EXPECT_EQ(snapshot.basisSet(), shared);
}

// The workers read the basis set the calculation was set up with. If the
// molecule detaches from it and the only other owner goes away, the
// calculator's handle has to keep it alive (ASan reports a use after free
// otherwise).
TEST(GaussianSetConcurrentTest, handleKeepsTheBasisSetAliveForTheJob)
{
  Molecule live;
  fillHydrogen(live);
  GaussianSetConcurrent calculator;
  calculator.setMolecule(&live);
  const BasisSet* used = std::as_const(live).basisSet();

  {
    Molecule snapshot(live);
    ASSERT_NE(live.basisSet(), used); // detaches: the handle holds it too
  }

  Cube cube;
  setUpCube(cube);
  ASSERT_TRUE(calculator.calculateMolecularOrbital(&cube, 0));
  calculator.watcher().waitForFinished();
  EXPECT_GT(center(cube), 0.0f);
}

// The handle is released when the job finishes, so holding nothing between
// jobs, a further calculation sets itself up again from the molecule. The
// basis set the first job used may have been copied away and freed meanwhile
// (ASan reports a use after free if the calculator reads it).
TEST(GaussianSetConcurrentTest, laterCalculationsSetUpAgain)
{
  Molecule live;
  fillHydrogen(live);
  GaussianSetConcurrent calculator;
  QSignalSpy finished(&calculator, &GaussianSetConcurrent::finished);

  Cube first;
  setUpCube(first);
  calculator.setMolecule(&live);
  ASSERT_TRUE(calculator.calculateMolecularOrbital(&first, 0));
  ASSERT_TRUE(finished.wait(5000));
  EXPECT_GT(center(first), 0.0f);

  // No longer holding the basis set, the next mutable access does not copy.
  const BasisSet* own = std::as_const(live).basisSet();
  EXPECT_EQ(live.basisSet(), own);

  // Copy the molecule, detach the live one, and free the copy: the basis set
  // the first job used is gone.
  {
    const Molecule snapshot(live);
    ASSERT_NE(live.basisSet(), own);
  }

  Cube second;
  setUpCube(second);
  ASSERT_TRUE(calculator.calculateMolecularOrbital(&second, 0));
  ASSERT_TRUE(finished.wait(5000));
  EXPECT_FLOAT_EQ(center(second), center(first));

  Cube density;
  setUpCube(density);
  EXPECT_TRUE(calculator.calculateElectronDensity(&density));
  ASSERT_TRUE(finished.wait(5000));
}

// succeeded() tells whether the workers could fill the cube. With two beta
// electrons but one beta orbital, the density needs one that is missing.
TEST(GaussianSetConcurrentTest, reportsWhetherTheCubeWasFilled)
{
  Molecule molecule;
  fillHydrogen(molecule);
  auto* basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  ASSERT_NE(basis, nullptr);
  basis->setScfType(Avogadro::Core::Uhf);
  basis->setMolecularOrbitals({ 1.0 }, BasisSet::Beta);
  basis->setElectronCount(1, BasisSet::Alpha);
  basis->setElectronCount(2, BasisSet::Beta);

  GaussianSetConcurrent calculator;
  QSignalSpy finished(&calculator, &GaussianSetConcurrent::finished);
  calculator.setMolecule(&molecule);
  EXPECT_FALSE(calculator.succeeded());

  Cube cube;
  setUpCube(cube);
  ASSERT_TRUE(calculator.calculateElectronDensity(&cube));
  ASSERT_TRUE(finished.wait(5000));
  EXPECT_FALSE(calculator.succeeded());

  basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  basis->setElectronCount(1, BasisSet::Beta);
  ASSERT_TRUE(calculator.calculateElectronDensity(&cube));
  ASSERT_TRUE(finished.wait(5000));
  EXPECT_TRUE(calculator.succeeded());
  EXPECT_GT(center(cube), 0.0f);
}

// Molden and ORCA files have no spin density matrix, so it is calculated from
// the orbitals: here the density of the first two alpha orbitals less that of
// the first beta one.
TEST(GaussianSetConcurrentTest, spinDensityFromTheOrbitals)
{
  Molecule molecule;
  molecule.addAtom(1);
  molecule.setAtomPosition3d(0, Vector3::Zero());
  auto* basis = new GaussianSet;
  basis->setMolecule(&molecule);
  basis->addBasis(0, GaussianSet::S);
  basis->addGto(0, 1.0, 1.0);
  basis->addBasis(0, GaussianSet::S);
  basis->addGto(1, 1.0, 0.3);
  basis->setScfType(Avogadro::Core::Uhf);
  basis->setMolecularOrbitals({ 0.9, 0.2, -0.7, 1.1 }, BasisSet::Alpha);
  basis->setMolecularOrbitals({ 0.8, 0.3, -0.6, 1.0 }, BasisSet::Beta);
  basis->setElectronCount(2, BasisSet::Alpha);
  basis->setElectronCount(1, BasisSet::Beta);
  molecule.setBasisSet(basis);

  GaussianSetConcurrent calculator;
  QSignalSpy finished(&calculator, &GaussianSetConcurrent::finished);
  calculator.setMolecule(&molecule);

  Cube spin, alpha1, alpha2, beta1;
  for (Cube* cube : { &spin, &alpha1, &alpha2, &beta1 })
    setUpCube(*cube);
  ASSERT_TRUE(calculator.calculateSpinDensity(&spin));
  ASSERT_TRUE(finished.wait(5000));
  EXPECT_TRUE(calculator.succeeded());
  ASSERT_TRUE(calculator.calculateMolecularOrbital(&alpha1, 0));
  ASSERT_TRUE(finished.wait(5000));
  ASSERT_TRUE(calculator.calculateMolecularOrbital(&alpha2, 1));
  ASSERT_TRUE(finished.wait(5000));
  ASSERT_TRUE(calculator.calculateMolecularOrbital(&beta1, 0, true));
  ASSERT_TRUE(finished.wait(5000));

  EXPECT_GT(std::abs(center(spin)), 1.0e-3f);
  for (size_t i = 0; i < spin.data()->size(); ++i) {
    const float a1 = (*alpha1.data())[i];
    const float a2 = (*alpha2.data())[i];
    const float b1 = (*beta1.data())[i];
    EXPECT_NEAR((*spin.data())[i], a1 * a1 + a2 * a2 - b1 * b1, 1.0e-5f) << i;
  }

  // closed shell: there is none
  basis = dynamic_cast<GaussianSet*>(molecule.basisSet());
  basis->setScfType(Avogadro::Core::Rhf);
  basis->spinDensityMatrix().resize(0, 0);
  ASSERT_TRUE(calculator.calculateSpinDensity(&spin));
  ASSERT_TRUE(finished.wait(5000));
  EXPECT_FALSE(calculator.succeeded());
}
