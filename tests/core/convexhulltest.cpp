/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/core/array.h>
#include <avogadro/core/convexhull.h>
#include <avogadro/core/vector.h>

#include <Eigen/Geometry>

#include <algorithm>
#include <cmath>
#include <limits>
#include <map>
#include <random>
#include <set>
#include <utility>

using Avogadro::Index;
using Avogadro::PI;
using Avogadro::Real;
using Avogadro::Vector3;
using Avogadro::Core::Array;
using Avogadro::Core::ConvexHull;
using Avogadro::Core::convexHull;

namespace {

const Real tolerance = 1e-6;

Array<Vector3> makeArray(std::initializer_list<Vector3> points)
{
  Array<Vector3> result;
  for (const Vector3& point : points)
    result.push_back(point);
  return result;
}

Array<Vector3> tetrahedron()
{
  return makeArray(
    { { 1, 1, 1 }, { 1, -1, -1 }, { -1, 1, -1 }, { -1, -1, 1 } });
}

Array<Vector3> octahedron()
{
  return makeArray({ { 1, 0, 0 },
                     { -1, 0, 0 },
                     { 0, 1, 0 },
                     { 0, -1, 0 },
                     { 0, 0, 1 },
                     { 0, 0, -1 } });
}

Array<Vector3> cube()
{
  Array<Vector3> result;
  for (int i = 0; i < 8; ++i)
    result.push_back(Vector3(i & 1 ? 1 : -1, i & 2 ? 1 : -1, i & 4 ? 1 : -1));
  return result;
}

Array<Vector3> prism(int sides, Real twist)
{
  Array<Vector3> result;
  for (int layer = 0; layer < 2; ++layer) {
    for (int i = 0; i < sides; ++i) {
      const Real angle = 2.0 * PI * i / sides + layer * twist;
      result.push_back(
        Vector3(std::cos(angle), std::sin(angle), layer ? 0.7 : -0.7));
    }
  }
  return result;
}

Array<Vector3> icosahedron()
{
  const Real phi = (1.0 + std::sqrt(5.0)) / 2.0;
  Array<Vector3> result;
  for (int i : { -1, 1 }) {
    for (int j : { -1, 1 }) {
      result.push_back(Vector3(0, i, j * phi));
      result.push_back(Vector3(i, j * phi, 0));
      result.push_back(Vector3(j * phi, 0, i));
    }
  }
  return result;
}

// std distributions differ between standard libraries, so scale by hand.
Real uniform(std::mt19937& generator)
{
  return 2.0 * (generator() / 4294967295.0) - 1.0;
}

Vector3 randomInBall(std::mt19937& generator)
{
  while (true) {
    const Real x = uniform(generator);
    const Real y = uniform(generator);
    const Real z = uniform(generator);
    const Vector3 point(x, y, z);
    if (point.norm() <= 1.0 && point.norm() > 0.1)
      return point;
  }
}

Vector3 windingNormal(const Array<Vector3>& p, const std::array<Index, 3>& t)
{
  return (p[t[1]] - p[t[0]]).cross(p[t[2]] - p[t[0]]);
}

Real volume(const Array<Vector3>& p, const ConvexHull& hull)
{
  // About the first vertex, to keep precision far from the origin.
  const Vector3 origin = p[hull.triangles.front()[0]];
  Real result = 0.0;
  for (const auto& t : hull.triangles) {
    result +=
      (p[t[0]] - origin).dot((p[t[1]] - origin).cross(p[t[2]] - origin)) / 6.0;
  }
  return result;
}

std::set<Index> usedVertices(const ConvexHull& hull)
{
  std::set<Index> result;
  for (const auto& t : hull.triangles)
    result.insert(t.begin(), t.end());
  return result;
}

void checkSolid(const Array<Vector3>& p, const ConvexHull& hull)
{
  EXPECT_FALSE(hull.degenerate);
  EXPECT_FALSE(hull.planar);
  ASSERT_FALSE(hull.triangles.empty());
  ASSERT_EQ(hull.triangles.size(), hull.normals.size());

  std::map<std::pair<Index, Index>, int> edges;
  for (size_t f = 0; f < hull.triangles.size(); ++f) {
    const auto& t = hull.triangles[f];
    for (int i = 0; i < 3; ++i) {
      ASSERT_LT(t[i], p.size());
      ++edges[{ t[i], t[(i + 1) % 3] }];
    }
    const Vector3 winding = windingNormal(p, t);
    ASSERT_GT(winding.norm(), 1e-9);
    EXPECT_NEAR(hull.normals[f].norm(), 1.0, tolerance);
    EXPECT_LT((hull.normals[f] - winding.normalized()).norm(), tolerance);
    for (const Vector3& point : p)
      EXPECT_LT(hull.normals[f].dot(point - p[t[0]]), tolerance);
  }
  for (const auto& edge : edges) {
    EXPECT_EQ(edge.second, 1);
    const auto reverse = edges.find({ edge.first.second, edge.first.first });
    ASSERT_NE(reverse, edges.end());
    EXPECT_EQ(reverse->second, 1);
  }
  const int v = static_cast<int>(usedVertices(hull).size());
  const int e = static_cast<int>(edges.size()) / 2;
  const int f = static_cast<int>(hull.triangles.size());
  EXPECT_EQ(v - e + f, 2);
  EXPECT_GT(volume(p, hull), 0.0);
}

ConvexHull checkedSolid(const Array<Vector3>& p, size_t triangles)
{
  ConvexHull hull = convexHull(p);
  checkSolid(p, hull);
  EXPECT_EQ(hull.triangles.size(), triangles);
  return hull;
}

// Returns the area.
Real checkPlanar(const Array<Vector3>& p, const ConvexHull& hull)
{
  EXPECT_TRUE(hull.planar);
  EXPECT_FALSE(hull.degenerate);
  EXPECT_EQ(hull.triangles.size(), hull.normals.size());
  Real area = 0.0;
  for (size_t f = 0; f < hull.triangles.size(); ++f) {
    EXPECT_NEAR(hull.normals[f].norm(), 1.0, tolerance);
    EXPECT_LT((hull.normals[f] - hull.normals[0]).norm(), tolerance);
    const Real projected =
      0.5 * hull.normals[f].dot(windingNormal(p, hull.triangles[f]));
    EXPECT_GT(projected, 0.0);
    area += projected;
  }
  return area;
}

void checkDegenerate(const Array<Vector3>& p)
{
  const ConvexHull hull = convexHull(p);
  EXPECT_TRUE(hull.degenerate);
  EXPECT_FALSE(hull.planar);
  EXPECT_TRUE(hull.triangles.empty());
  EXPECT_TRUE(hull.normals.empty());
}

} // namespace

TEST(ConvexHullTest, polyhedra)
{
  checkedSolid(tetrahedron(), 4);
  checkedSolid(prism(3, 0.0), 8);
  checkedSolid(prism(4, PI / 4.0), 12);
  checkedSolid(icosahedron(), 20);
  const ConvexHull oct = checkedSolid(octahedron(), 8);
  EXPECT_NEAR(volume(octahedron(), oct), 4.0 / 3.0, tolerance);
  const ConvexHull box = checkedSolid(cube(), 12);
  EXPECT_NEAR(volume(cube(), box), 8.0, tolerance);
}

TEST(ConvexHullTest, pointsThatAreNotCorners)
{
  Array<Vector3> edge = octahedron();
  edge.push_back(Vector3(0.5, 0.5, 0.0));
  checkedSolid(edge, 8);
  // Also when it comes first.
  std::rotate(edge.begin(), edge.end() - 1, edge.end());
  EXPECT_EQ(usedVertices(checkedSolid(edge, 8)).count(0), 0u);

  Array<Vector3> centered = cube();
  centered.push_back(Vector3::Zero());
  EXPECT_EQ(usedVertices(checkedSolid(centered, 12)).count(8), 0u);

  // Every edge midpoint and face center of a cube.
  Array<Vector3> grid;
  for (int x = -1; x <= 1; ++x)
    for (int y = -1; y <= 1; ++y)
      for (int z = -1; z <= 1; ++z)
        grid.push_back(Vector3(x, y, z));
  EXPECT_EQ(usedVertices(checkedSolid(grid, 12)).size(), 8u);

  Array<Vector3> duplicate = octahedron();
  duplicate.push_back(duplicate[2]);
  checkedSolid(duplicate, 8);
}

TEST(ConvexHullTest, planar)
{
  const Array<Vector3> square =
    makeArray({ { 1, 0, 0 }, { 0, 1, 0 }, { -1, 0, 0 }, { 0, -1, 0 } });
  ConvexHull hull = convexHull(square);
  EXPECT_EQ(hull.triangles.size(), 2u);
  EXPECT_NEAR(checkPlanar(square, hull), 2.0, tolerance);

  Array<Vector3> pentagon;
  for (int i = 0; i < 5; ++i)
    pentagon.push_back(
      Vector3(std::cos(2.0 * PI * i / 5.0), 0.3, std::sin(2.0 * PI * i / 5.0)));
  hull = convexHull(pentagon);
  EXPECT_EQ(hull.triangles.size(), 3u);
  EXPECT_NEAR(checkPlanar(pentagon, hull), 2.5 * std::sin(2.0 * PI / 5.0),
              tolerance);

  // Edge midpoints, center and duplicates of a square add nothing.
  Array<Vector3> grid;
  for (int x = -1; x <= 1; ++x)
    for (int y = -1; y <= 1; ++y)
      grid.push_back(Vector3(x, y, x + y));
  grid.push_back(grid[0]);
  hull = convexHull(grid);
  EXPECT_EQ(hull.triangles.size(), 2u);
  EXPECT_NEAR(checkPlanar(grid, hull), 4.0 * std::sqrt(3.0), tolerance);
}

TEST(ConvexHullTest, planeTolerance)
{
  const Array<Vector3> nearly = makeArray(
    { { 1, 0, 0.015 }, { 0, 1, -0.015 }, { -1, 0, 0.015 }, { 0, -1, -0.015 } });
  ConvexHull hull = convexHull(nearly);
  EXPECT_EQ(hull.triangles.size(), 2u);
  EXPECT_NEAR(checkPlanar(nearly, hull), 2.0, 1e-3);
  checkSolid(nearly, convexHull(nearly, 0.001));

  checkedSolid(
    makeArray(
      { { 1, 0, 0.3 }, { 0, 1, -0.3 }, { -1, 0, 0.3 }, { 0, -1, -0.3 } }),
    4);
}

TEST(ConvexHullTest, degenerate)
{
  checkDegenerate({});
  checkDegenerate(makeArray({ { 1, 2, 3 } }));
  checkDegenerate(makeArray({ { 1, 2, 3 }, { 3, 2, 1 } }));
  checkDegenerate(
    makeArray({ { 1, 2, 3 }, { 1, 2, 3 }, { 1, 2, 3 }, { 1, 2, 3 } }));
  checkDegenerate(makeArray({ { 1, 2, 3 }, { 3, 2, 1 }, { 1, 2, 3 } }));
  Array<Vector3> line;
  for (int i = 0; i < 7; ++i)
    line.push_back(Vector3(1, 2, 3) + i * Vector3(0.1, -0.7, 0.3));
  checkDegenerate(line);

  for (Real bad : { std::numeric_limits<Real>::quiet_NaN(),
                    std::numeric_limits<Real>::infinity() }) {
    Array<Vector3> points = octahedron();
    points[3].y() = bad;
    checkDegenerate(points);
  }
}

TEST(ConvexHullTest, nearlyCollinear)
{
  std::mt19937 generator(17);
  for (Real noise : { 1e-10, 1e-8, 1e-6, 1e-3 }) {
    for (int trial = 0; trial < 50; ++trial) {
      Array<Vector3> line;
      for (int i = 0; i < 6; ++i)
        line.push_back(i * Vector3(0.1, -0.7, 0.3) +
                       noise * randomInBall(generator));
      const ConvexHull hull = convexHull(line);
      EXPECT_EQ(hull.degenerate, hull.triangles.empty());
      for (const Vector3& normal : hull.normals)
        EXPECT_NEAR(normal.norm(), 1.0, tolerance);
    }
  }
}

TEST(ConvexHullTest, noisyCube)
{
  std::mt19937 generator(5);
  for (int trial = 0; trial < 100; ++trial) {
    Array<Vector3> points = cube();
    for (Vector3& point : points)
      point += 0.005 * randomInBall(generator);
    checkedSolid(points, 12);
  }
}

// Noise around the size of the numerical tolerance, on a set full of
// coplanar and collinear points.
TEST(ConvexHullTest, almostExactGrid)
{
  std::mt19937 generator(11);
  for (Real noise : { 1e-10, 3e-9, 1e-8, 3e-8, 1e-7, 1e-5 }) {
    for (int trial = 0; trial < 200; ++trial) {
      Array<Vector3> grid;
      for (int x = -1; x <= 1; ++x)
        for (int y = -1; y <= 1; ++y)
          for (int z = -1; z <= 1; ++z)
            grid.push_back(Vector3(x, y, z) + noise * randomInBall(generator));
      checkSolid(grid, convexHull(grid));
    }
  }
}

TEST(ConvexHullTest, randomSphereAndBall)
{
  for (unsigned int seed = 0; seed < 500; ++seed) {
    std::mt19937 generator(seed);
    const size_t count = 4 + seed % 13;
    Array<Vector3> sphere;
    Array<Vector3> ball;
    for (size_t i = 0; i < count; ++i) {
      sphere.push_back(2.0 * randomInBall(generator).normalized());
      ball.push_back(2.0 * randomInBall(generator));
    }
    // Every point of a sphere is a corner, so Euler fixes the count.
    const ConvexHull hull = convexHull(sphere, 0.0);
    checkSolid(sphere, hull);
    EXPECT_EQ(hull.triangles.size(), 2 * count - 4) << "seed " << seed;
    checkSolid(ball, convexHull(ball, 0.0));
  }
}

TEST(ConvexHullTest, rigidMotionAndPermutation)
{
  std::mt19937 generator(3);
  const std::pair<Array<Vector3>, size_t> shapes[] = {
    { octahedron(), 8 },        { cube(), 12 },        { prism(3, 0.0), 8 },
    { prism(4, PI / 4.0), 12 }, { icosahedron(), 20 }, { tetrahedron(), 4 }
  };
  for (const auto& shape : shapes) {
    const Real expected = volume(shape.first, convexHull(shape.first));
    for (int trial = 0; trial < 50; ++trial) {
      const Vector3 axis = randomInBall(generator).normalized();
      const Eigen::AngleAxis<Real> rotation(PI * uniform(generator), axis);
      const Vector3 shift = 1000.0 * randomInBall(generator).normalized();
      Array<Vector3> moved;
      for (const Vector3& point : shape.first)
        moved.push_back(rotation * point + shift);
      for (size_t i = moved.size() - 1; i > 0; --i)
        std::swap(moved[i], moved[generator() % (i + 1)]);
      const ConvexHull hull = checkedSolid(moved, shape.second);
      EXPECT_NEAR(volume(moved, hull), expected, tolerance);
    }
  }

  // Planar sets, including points on the edges of a rotated square.
  for (int trial = 0; trial < 200; ++trial) {
    const Vector3 axis = randomInBall(generator).normalized();
    const Eigen::AngleAxis<Real> rotation(PI * uniform(generator), axis);
    const Vector3 shift = 1000.0 * randomInBall(generator).normalized();
    Array<Vector3> moved;
    for (int x = -1; x <= 1; ++x)
      for (int y = -1; y <= 1; ++y)
        moved.push_back(rotation * Vector3(x, y, 0) + shift);
    for (size_t i = moved.size() - 1; i > 0; --i)
      std::swap(moved[i], moved[generator() % (i + 1)]);
    const ConvexHull hull = convexHull(moved);
    EXPECT_EQ(hull.triangles.size(), 2u);
    EXPECT_NEAR(checkPlanar(moved, hull), 4.0, tolerance);
  }
}
