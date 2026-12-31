/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/superposition.h>

#include <Eigen/Geometry>

#include <cmath>
#include <limits>

using Avogadro::Matrix3;
using Avogadro::Vector3;
using Avogadro::Core::superpose;
using Avogadro::Core::Superposition;

namespace {

std::vector<Vector3> move(const std::vector<Vector3>& points)
{
  const Eigen::AngleAxisd rotation(2.3, Vector3(1, -2, 3).normalized());
  std::vector<Vector3> moved;
  for (const auto& point : points)
    moved.push_back(rotation * point + Vector3(5.0, -3.0, 2.0));
  return moved;
}

// The points are recovered exactly, by a proper rotation.
void expectRecovered(const std::vector<Vector3>& points)
{
  const std::vector<Vector3> moved = move(points);
  const Superposition fit = superpose(moved, points);
  EXPECT_NEAR(fit.rotation.determinant(), 1.0, 1e-10);
  EXPECT_TRUE(
    (fit.rotation * fit.rotation.transpose()).isApprox(Matrix3::Identity()));
  for (size_t i = 0; i < points.size(); ++i)
    EXPECT_NEAR((fit.apply(moved[i]) - points[i]).norm(), 0.0, 1e-10);
}

void expectIdentity(const Superposition& fit)
{
  EXPECT_TRUE(fit.rotation.isApprox(Matrix3::Identity()));
  EXPECT_TRUE(fit.translation.isZero());
}

} // namespace

TEST(SuperpositionTest, recoversRigidMotion)
{
  expectRecovered(
    { Vector3(0, 0, 0), Vector3(1, 0, 0), Vector3(0, 2, 0), Vector3(0, 0, 3) });
}

TEST(SuperpositionTest, degeneratePointSets)
{
  // One point, two points, collinear and planar.
  expectRecovered({ Vector3(1, 2, 3) });
  expectRecovered({ Vector3(1, 2, 3), Vector3(2, 4, 4) });
  expectRecovered({ Vector3(0, 0, 0), Vector3(1, 1, 1), Vector3(3, 3, 3) });
  expectRecovered(
    { Vector3(0, 0, 0), Vector3(2, 0, 0), Vector3(2, 1, 0), Vector3(0, 3, 0) });
}

TEST(SuperpositionTest, neverReflects)
{
  const std::vector<Vector3> points = { Vector3(0, 0, 0), Vector3(1, 0, 0),
                                        Vector3(0, 2, 0), Vector3(0, 0, 3) };
  std::vector<Vector3> mirrored;
  for (const auto& point : points)
    mirrored.emplace_back(-point.x(), point.y(), point.z());

  const Superposition fit = superpose(mirrored, points);
  EXPECT_NEAR(fit.rotation.determinant(), 1.0, 1e-10);
  double sum = 0.0;
  for (size_t i = 0; i < points.size(); ++i)
    sum += (fit.apply(mirrored[i]) - points[i]).squaredNorm();
  EXPECT_GT(sum, 0.1);
}

TEST(SuperpositionTest, unusableInputGivesTheIdentity)
{
  const std::vector<Vector3> one = { Vector3(1, 2, 3) };
  const std::vector<Vector3> two = { Vector3(1, 2, 3), Vector3(2, 2, 3) };
  expectIdentity(superpose({}, {}));
  expectIdentity(superpose(one, two));
  const double nan = std::numeric_limits<double>::quiet_NaN();
  expectIdentity(superpose({ Vector3(nan, 0, 0), Vector3(1, 0, 0) }, two));
}
