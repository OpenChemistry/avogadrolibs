/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "qtaimcriticalpointlocator.h"
#include "qtaimwavefunction.h"
#include "qtaimwavefunctionevaluator.h"

#include <gtest/gtest.h>

#include <Eigen/Eigenvalues>

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>
#include <QVector3D>

#include <algorithm>
#include <cmath>

using Avogadro::QtPlugins::QTAIMCriticalPointLocator;
using Avogadro::QtPlugins::QTAIMWavefunction;
using Avogadro::QtPlugins::QTAIMWavefunctionEvaluator;

namespace {

// HF/6-31G(d), Cartesian d, Gaussian 16, and critic2 1.4.306 values for it.
const QString DataDir =
  QString(AVOGADRO_DATA_ROOT) + "/data/qtaim/h2o-hf-631gd/";
const QString WfnPath = DataDir + "gaussian-hf-6-31gd-6d/h2o.wfn";
const QString ReferencePath = DataDir + "reference-points.json";
const QString ReferenceKey = "gaussian-hf-6-31gd-6d/h2o.wfn";

constexpr double Tol = 1e-6;

::testing::AssertionResult close(double actual, double expected,
                                 double tol = Tol)
{
  if (std::abs(actual - expected) <= tol + tol * std::abs(expected))
    return ::testing::AssertionSuccess();
  return ::testing::AssertionFailure() << actual << " differs from " << expected
                                       << " by " << std::abs(actual - expected);
}

bool dataExists()
{
  return QFile::exists(WfnPath) && QFile::exists(ReferencePath);
}

} // namespace

TEST(QTAIMWavefunctionTest, nuclei)
{
  if (!dataExists())
    GTEST_SKIP() << "QTAIM test data not found under " << AVOGADRO_DATA_ROOT;

  QTAIMWavefunction wfn;
  ASSERT_TRUE(wfn.initializeWithWFNFile(WfnPath));
  ASSERT_EQ(wfn.numberOfNuclei(), 3);
  EXPECT_EQ(wfn.nuclearCharge(0), 8);
  EXPECT_EQ(wfn.nuclearCharge(1), 1);
  EXPECT_EQ(wfn.nuclearCharge(2), 1);
}

TEST(QTAIMWavefunctionTest, pointValuesMatchCritic2)
{
  if (!dataExists())
    GTEST_SKIP() << "QTAIM test data not found under " << AVOGADRO_DATA_ROOT;

  QFile file(ReferencePath);
  ASSERT_TRUE(file.open(QIODevice::ReadOnly));
  const QJsonObject root = QJsonDocument::fromJson(file.readAll()).object();
  const QJsonArray positions = root["points"].toArray();
  const QJsonArray refs = root["wavefunctions"]
                            .toObject()[ReferenceKey]
                            .toObject()["points"]
                            .toArray();
  ASSERT_FALSE(positions.isEmpty());
  ASSERT_EQ(positions.size(), refs.size());

  QTAIMWavefunction wfn;
  ASSERT_TRUE(wfn.initializeWithWFNFile(WfnPath));
  QTAIMWavefunctionEvaluator evaluator(wfn);

  for (int i = 0; i < refs.size(); ++i) {
    SCOPED_TRACE(testing::Message() << "point " << i);
    const QJsonArray bohr = positions[i].toObject()["bohr"].toArray();
    const QJsonObject ref = refs[i].toObject();
    Eigen::Matrix<qreal, 3, 1> xyz(bohr[0].toDouble(), bohr[1].toDouble(),
                                   bohr[2].toDouble());

    EXPECT_TRUE(close(evaluator.electronDensity(xyz), ref["rho"].toDouble()));

    const auto gradient = evaluator.gradientOfElectronDensity(xyz);
    const auto hessian = evaluator.hessianOfElectronDensity(xyz);
    const QJsonArray refGradient = ref["gradient"].toArray();
    const QJsonArray refHessian = ref["hessian"].toArray();
    for (int a = 0; a < 3; ++a) {
      EXPECT_TRUE(close(gradient(a), refGradient[a].toDouble()))
        << "gradient " << a;
      for (int b = 0; b < 3; ++b) {
        EXPECT_TRUE(close(hessian(a, b), refHessian[a].toArray()[b].toDouble()))
          << "hessian " << a << "," << b;
      }
    }

    EXPECT_TRUE(close(evaluator.laplacianOfElectronDensity(xyz),
                      ref["laplacian"].toDouble()))
      << "laplacian";
    EXPECT_TRUE(
      close(evaluator.kineticEnergyDensityG(xyz), ref["G"].toDouble()))
      << "G";
    EXPECT_TRUE(
      close(evaluator.kineticEnergyDensityK(xyz), ref["K"].toDouble()))
      << "K";
  }
}

// Critical points of the same wavefunction from critic2 1.4.306 (Bohr).
TEST(QTAIMCriticalPointTest, waterNuclearAndBondCriticalPoints)
{
  if (!dataExists())
    GTEST_SKIP() << "QTAIM test data not found under " << AVOGADRO_DATA_ROOT;

  struct Bcp
  {
    int atomA, atomB;
    QVector3D position;
    double rho, laplacian, ellipticity;
  };
  const QVector3D nuclei[3] = {
    { 1.8878741816852802f, -0.11623704957936104f, 0.1413704093045551f },
    { 3.7059040937412413f, -0.17366582915235476f, 0.10673172944016476f },
    { 1.345107054185815f, -1.6030924630189716f, -0.7555313967843686f }
  };
  const Bcp bcps[2] = {
    { 0,
      1,
      { 3.347882933161203f, -0.17029279897791819f, 0.1087657191468706f },
      0.3518256278,
      -1.923126572,
      0.02349785816 },
    { 0,
      2,
      { 1.4607319987966962f, -1.312933295283864f, -0.5805013921060721f },
      0.3518204864,
      -1.923074177,
      0.02349776241 }
  };
  constexpr float PositionTol = 1e-4f;

  QTAIMWavefunction wfn;
  ASSERT_TRUE(wfn.initializeWithWFNFile(WfnPath));
  QTAIMCriticalPointLocator locator(wfn);
  locator.locateNuclearCriticalPoints();
  locator.locateBondCriticalPoints();

  // critic2 reports every NCP at its nucleus. A Gaussian-basis density has no
  // cusp, though, and with s-only functions on H (6-31G(d)) the true maximum
  // sits about 0.06 Bohr from each H nucleus, toward O (|grad rho| is about
  // 0.3 at the H nucleus itself). The locator finds that maximum, so check
  // that each NCP is a real maximum of rho close to its own nucleus, and that
  // the O one (where the offset is negligible) matches critic2.
  const auto ncps = locator.nuclearCriticalPoints();
  ASSERT_EQ(ncps.size(), 3);
  QTAIMWavefunctionEvaluator evaluator(wfn);
  QVector3D ncpOfNucleus[3];
  for (int n = 0; n < 3; ++n) {
    SCOPED_TRACE(testing::Message() << "NCP of nucleus " << n);
    const QVector3D& nucleus = nuclei[n];
    int index = -1;
    for (int i = 0; i < ncps.size(); ++i) {
      if (index < 0 ||
          (ncps[i] - nucleus).length() < (ncps[index] - nucleus).length())
        index = i;
    }
    const QVector3D ncp = ncps[index];
    ncpOfNucleus[n] = ncp;

    const float offset = (ncp - nucleus).length();
    if (n == 0) {
      EXPECT_LT(offset, PositionTol);
    } else {
      EXPECT_LT(offset, 0.1f);
      // The shift is toward the oxygen.
      EXPECT_LT((ncp - nuclei[0]).length(), (nucleus - nuclei[0]).length());
    }

    const Eigen::Matrix<qreal, 3, 1> xyz(ncp.x(), ncp.y(), ncp.z());
    const Eigen::Matrix<qreal, 3, 3> hessian =
      evaluator.hessianOfElectronDensity(xyz);
    const Eigen::SelfAdjointEigenSolver<Eigen::Matrix<qreal, 3, 3>> solver(
      hessian);
    EXPECT_LT(solver.eigenvalues().maxCoeff(), 0.0) << "not a maximum";
    // The curvature at O is ~1e5 times that at H, so test the Newton step
    // (the distance to the stationary point, in Bohr) rather than the
    // gradient itself; positions are floats.
    const Eigen::Matrix<qreal, 3, 1> step =
      hessian.ldlt().solve(evaluator.gradientOfElectronDensity(xyz));
    EXPECT_LT(step.norm(), 1e-4);
  }

  // Exactly the two O-H bonds; the H-H pair must not give a BCP.
  auto positions = locator.bondCriticalPoints();
  auto laplacians = locator.laplacianAtBondCriticalPoints();
  auto ellipticities = locator.ellipticityAtBondCriticalPoints();
  auto paths = locator.bondPaths();
  auto bonded = locator.bondedAtoms();
  ASSERT_EQ(positions.size(), 2);
  ASSERT_EQ(laplacians.size(), 2);
  ASSERT_EQ(ellipticities.size(), 2);
  ASSERT_EQ(paths.size(), 2);
  ASSERT_EQ(bonded.size(), 2);

  for (const Bcp& expected : bcps) {
    SCOPED_TRACE(testing::Message()
                 << "BCP " << expected.atomA << "-" << expected.atomB);
    int index = -1;
    for (int i = 0; i < bonded.size(); ++i) {
      const qint64 a = std::min(bonded[i].first, bonded[i].second);
      const qint64 b = std::max(bonded[i].first, bonded[i].second);
      if (a == expected.atomA && b == expected.atomB)
        index = i;
    }
    ASSERT_GE(index, 0) << "bonded atom pair not found";

    EXPECT_LT((positions[index] - expected.position).length(), PositionTol);
    EXPECT_TRUE(close(laplacians[index], expected.laplacian, 1e-4));
    EXPECT_TRUE(close(ellipticities[index], expected.ellipticity, 1e-4));

    // The path runs from one NCP of the bonded pair to the other.
    const auto& path = paths[index];
    ASSERT_FALSE(path.isEmpty());
    const QVector3D first = path.first();
    const QVector3D last = path.last();
    const QVector3D& ncpA = ncpOfNucleus[expected.atomA];
    const QVector3D& ncpB = ncpOfNucleus[expected.atomB];
    constexpr float EndTol = 0.02f;
    const bool forward =
      (first - ncpA).length() < EndTol && (last - ncpB).length() < EndTol;
    const bool backward =
      (first - ncpB).length() < EndTol && (last - ncpA).length() < EndTol;
    EXPECT_TRUE(forward || backward)
      << "path ends at " << first.x() << ", " << first.y() << ", " << first.z()
      << " and " << last.x() << ", " << last.y() << ", " << last.z();
  }
}
