/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "convexhull.h"

#include <Eigen/Eigenvalues>

#include <algorithm>
#include <cmath>
#include <numeric>
#include <utility>

namespace Avogadro::Core {

namespace {

// Coordinates are centered and divided by max(1, extent), so this is relative
// to the size of the set, with a floor of 1e-8 Angstrom. A point closer than
// this to the hull is not added to it: far below any meaningful displacement
// of an atom, and far above the rounding error of the distances.
constexpr Real epsilon = 1e-8;

// Which side of a face a point is on is decided exactly: with rounded tests,
// nearly coplanar points can contradict each other and leave holes in the
// surface. Coordinates are rounded to this many bits after the binary point,
// about their precision anyway, so that their differences are exact.
constexpr int coordinateBits = 50;

// A sum of doubles without rounding error (Shewchuk's expansions). The terms
// do not overlap and increase in magnitude. Each value added takes one term, so
// the size is known in advance.
template <int Capacity>
struct Exact
{
  std::array<Real, Capacity> terms;
  int size = 0;
};

template <int Capacity>
void add(Exact<Capacity>& sum, Real value)
{
  for (int i = 0; i < sum.size; ++i) {
    Real& term = sum.terms[i];
    const Real total = value + term;
    const Real rounded = total - value;
    term = (value - (total - rounded)) + (term - rounded);
    value = total;
  }
  if (sum.size < Capacity)
    sum.terms[sum.size++] = value;
}

template <int Capacity>
void addProduct(Exact<Capacity>& sum, Real a, Real b)
{
  const Real product = a * b;
  add(sum, std::fma(a, b, -product));
  add(sum, product);
}

// The nearest double, or close to it. Its sign is exact.
template <int Capacity>
Real estimate(const Exact<Capacity>& sum)
{
  return std::accumulate(sum.terms.begin(), sum.terms.begin() + sum.size,
                         Real(0.0));
}

// Two products for each component of a cross product, and two for each of those
// terms in a triple product.
using ExactCross = std::array<Exact<4>, 3>;
using ExactVolume = Exact<24>;

using Edge = std::pair<Index, Index>;

struct Face
{
  std::array<Index, 3> v;
  ExactCross cross; // (b - a) x (c - a), outward
  Vector3 normal;   // unit, outward
};

// True if @p point is strictly in front of the face.
bool sees(const std::vector<Vector3>& p, const Face& face, Index point)
{
  const Vector3 d = p[point] - p[face.v[0]];
  ExactVolume volume;
  for (int i = 0; i < 3; ++i) {
    for (int j = 0; j < face.cross[i].size; ++j)
      addProduct(volume, d[i], face.cross[i].terms[j]);
  }
  return estimate(volume) > 0.0;
}

// Fails if the corners are collinear.
bool makeFace(const std::vector<Vector3>& p, Index a, Index b, Index c,
              Face& face)
{
  const Vector3 u = p[b] - p[a];
  const Vector3 v = p[c] - p[a];
  face.v = { a, b, c };
  for (int i = 0; i < 3; ++i) {
    const int j = (i + 1) % 3;
    const int k = (i + 2) % 3;
    face.cross[i].size = 0;
    addProduct(face.cross[i], u[j], v[k]);
    addProduct(face.cross[i], -u[k], v[j]);
    face.normal[i] = estimate(face.cross[i]);
  }
  if (face.normal.isZero(0.0))
    return false;
  face.normal.normalize();
  return true;
}

// The index in [0, count) with the largest measure(). Ties go to the point
// farthest from the center: the points that tie lie on a common line or plane,
// and the outermost of them is a corner. So a point in the middle of a hull
// edge or face never becomes a vertex.
template <typename Measure, typename Radius>
Index farthest(Index count, Measure measure, Radius radius)
{
  Real best = 0.0;
  for (Index i = 0; i < count; ++i)
    best = std::max(best, measure(i));
  Index result = 0;
  Real resultRadius = -1.0;
  for (Index i = 0; i < count; ++i) {
    if (measure(i) >= best - epsilon && radius(i) > resultRadius) {
      result = i;
      resultRadius = radius(i);
    }
  }
  return result;
}

// Corners of the 2D convex hull, counter-clockwise. Grows a polygon by the
// point farthest outside it, which unlike a sorted sweep does not depend on
// how rounding orders points with nearly equal abscissae.
std::vector<Index> polygonHull(const std::vector<Vector2>& p)
{
  auto radius = [&p](Index i) { return p[i].norm(); };
  const Index a = farthest(p.size(), radius, radius);
  auto fromA = [&p, a](Index i) { return (p[i] - p[a]).norm(); };
  const Index b = farthest(p.size(), fromA, radius);
  if (!(fromA(b) > epsilon))
    return {};

  std::vector<Index> corners = { a, b };
  std::vector<bool> used(p.size(), false);
  used[a] = used[b] = true;
  while (true) {
    Index point = 0;
    size_t edge = 0;
    Real bestDistance = epsilon;
    Real bestRadius = -1.0;
    for (size_t e = 0; e < corners.size(); ++e) {
      const Vector2& start = p[corners[e]];
      const Vector2 d = p[corners[(e + 1) % corners.size()]] - start;
      const Real length = d.norm();
      if (!(length > 0.0))
        continue;
      for (Index i = 0; i < p.size(); ++i) {
        const Vector2 r = p[i] - start;
        const Real distance = (r.x() * d.y() - r.y() * d.x()) / length;
        if (used[i] || !(distance > epsilon))
          continue;
        // Same tie rule as farthest()
        if (distance > bestDistance + epsilon ||
            (distance >= bestDistance - epsilon && radius(i) > bestRadius)) {
          point = i;
          edge = e;
          bestDistance = std::max(bestDistance, distance);
          bestRadius = radius(i);
        }
      }
    }
    if (bestRadius < 0.0)
      return corners;
    corners.insert(corners.begin() + edge + 1, point);
    used[point] = true;
  }
}

// Replace the faces that see point @p apex with a cone from their horizon to
// it. With exact side tests the horizon is a single loop and none of its edges
// is collinear with the apex.
void addPoint(const std::vector<Vector3>& p, std::vector<Face>& faces,
              Index apex)
{
  std::vector<Face> kept;
  std::vector<Edge> edges;        // directed edges of the visible faces
  kept.reserve(faces.size() + 2); // a closed surface gains two per point
  edges.reserve(3 * faces.size());
  for (const Face& face : faces) {
    if (sees(p, face, apex)) {
      for (int i = 0; i < 3; ++i)
        edges.emplace_back(face.v[i], face.v[(i + 1) % 3]);
    } else {
      kept.push_back(face);
    }
  }

  for (const Edge& edge : edges) {
    const Edge reverse(edge.second, edge.first);
    if (std::find(edges.begin(), edges.end(), reverse) != edges.end())
      continue;
    Face face;
    if (!makeFace(p, edge.first, edge.second, apex, face))
      return; // not expected: keep the hull closed
    kept.push_back(face);
  }
  faces = std::move(kept);
}

} // namespace

ConvexHull convexHull(const Array<Vector3>& points, Real planeTolerance)
{
  ConvexHull hull;
  const Index count = points.size();
  if (count < 3)
    return hull;

  Vector3 center = Vector3::Zero();
  for (const Vector3& point : points)
    center += point / static_cast<Real>(count);
  Real scale = 1.0;
  for (const Vector3& point : points) {
    const Vector3 offset = point - center;
    if (!offset.allFinite())
      return hull; // some point is not finite, and so neither is the center
    scale = std::max(scale, offset.lpNorm<Eigen::Infinity>());
  }

  // Work on the distinct points only, remembering where each came from.
  std::vector<Vector3> p;
  std::vector<Index> original;
  p.reserve(count);
  original.reserve(count);
  for (Index i = 0; i < count; ++i) {
    const Vector3 q = (points[i] - center) / scale;
    auto same = [&q](const Vector3& other) {
      return (q - other).norm() <= epsilon;
    };
    if (std::none_of(p.begin(), p.end(), same)) {
      p.push_back(q);
      original.push_back(i);
    }
  }
  const Index n = p.size();
  if (n < 3)
    return hull;
  // The best-fit plane passes through the centroid of the distinct points.
  Vector3 mean = Vector3::Zero();
  for (const Vector3& q : p)
    mean += q / static_cast<Real>(n);
  for (Vector3& q : p) {
    q -= mean;
    for (int i = 0; i < 3; ++i) {
      q[i] = std::ldexp(std::round(std::ldexp(q[i], coordinateBits)),
                        -coordinateBits);
    }
  }

  // Seed with two distant points and the point farthest from their line.
  auto radius = [&p](Index i) { return p[i].norm(); };
  const Index a = farthest(n, radius, radius);
  auto fromA = [&p, a](Index i) { return (p[i] - p[a]).norm(); };
  const Index b = farthest(n, fromA, radius);
  const Vector3 axis = (p[b] - p[a]).normalized();
  auto fromLine = [&p, &axis, a](Index i) {
    return axis.cross(p[i] - p[a]).norm();
  };
  const Index c = farthest(n, fromLine, radius);
  if (!(fromLine(c) > epsilon))
    return hull; // collinear

  Eigen::Matrix<Real, 3, 3> covariance = Eigen::Matrix<Real, 3, 3>::Zero();
  for (const Vector3& q : p)
    covariance += q * q.transpose();
  Eigen::SelfAdjointEigenSolver<Eigen::Matrix<Real, 3, 3>> solver(covariance);
  // Eigenvalues are sorted in increasing order.
  const Vector3 planeNormal = solver.eigenvectors().col(0).normalized();
  Real thickness = 0.0;
  for (const Vector3& q : p)
    thickness = std::max(thickness, std::abs(planeNormal.dot(q)));
  bool planar = thickness <= std::max(epsilon, planeTolerance / scale);

  Face base;
  Index d = 0;
  if (!planar)
    planar = !makeFace(p, a, b, c, base);
  if (!planar) {
    auto fromBase = [&p, &base, a](Index i) {
      return std::abs(base.normal.dot(p[i] - p[a]));
    };
    d = farthest(n, fromBase, radius);
    planar = !(fromBase(d) > epsilon);
  }

  if (planar) {
    const Vector3 u = solver.eigenvectors().col(2).normalized();
    const Vector3 v = planeNormal.cross(u);
    std::vector<Vector2> projected;
    for (const Vector3& q : p)
      projected.emplace_back(u.dot(q), v.dot(q));
    const std::vector<Index> corners = polygonHull(projected);
    for (size_t i = 2; i < corners.size(); ++i) {
      const Vector2 first = projected[corners[i - 1]] - projected[corners[0]];
      const Vector2 second = projected[corners[i]] - projected[corners[0]];
      if (!(first.x() * second.y() - first.y() * second.x() > 0.0))
        continue;
      hull.triangles.push_back({ original[corners[0]], original[corners[i - 1]],
                                 original[corners[i]] });
      hull.normals.push_back(planeNormal);
    }
  } else {
    // Wind the base so that the fourth point is behind it.
    Index second = b;
    Index third = c;
    if (sees(p, base, d))
      std::swap(second, third);
    const std::array<std::array<Index, 3>, 4> tetrahedron = {
      { { a, second, third },
        { a, d, second },
        { second, d, third },
        { third, d, a } }
    };
    std::vector<Face> faces;
    for (const auto& t : tetrahedron) {
      Face face;
      if (!makeFace(p, t[0], t[1], t[2], face))
        return hull;
      faces.push_back(face);
    }

    std::vector<bool> used(n, false);
    used[a] = used[b] = used[c] = used[d] = true;
    // Always add the point farthest outside the hull: it is a corner of the
    // final hull, so points that are not never get triangles.
    while (true) {
      auto outside = [&p, &faces, &used](Index i) {
        Real distance = 0.0;
        if (!used[i]) {
          for (const Face& face : faces)
            distance = std::max(distance, face.normal.dot(p[i] - p[face.v[0]]));
        }
        return distance > epsilon ? distance : 0.0;
      };
      auto unused = [&radius, &used](Index i) {
        return used[i] ? -1.0 : radius(i);
      };
      const Index next = farthest(n, outside, unused);
      if (!(outside(next) > epsilon))
        break;
      used[next] = true;
      addPoint(p, faces, next);
    }

    hull.triangles.reserve(faces.size());
    hull.normals.reserve(faces.size());
    for (const Face& face : faces) {
      hull.triangles.push_back(
        { original[face.v[0]], original[face.v[1]], original[face.v[2]] });
      hull.normals.push_back(face.normal);
    }
  }

  hull.planar = planar && !hull.triangles.empty();
  return hull;
}

} // namespace Avogadro::Core
