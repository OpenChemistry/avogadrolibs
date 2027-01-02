/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "constrainttools.h"

#include "angletools.h"
#include "molecule.h"

#include <Eigen/Eigenvalues>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <optional>
#include <unordered_set>
#include <utility>

namespace Avogadro::Core {

namespace {

// Distances below this (in Angstrom) are treated as coincident and skipped.
constexpr Real minValidDistance = 1.0e-6;
// Preferred minimum distance (in Angstrom) for seed and torsion legs.
constexpr Real minPreferredDistance = 1.0e-3;
// Selections within this distance (in Angstrom) of a plane are held with
// torsions. Distances alone barely resist out-of-plane motion in a slightly
// puckered sheet, since their stiffness scales as (height / length)^2.
constexpr Real planarTolerance = 0.3;
// Number of nearby anchored atoms examined first when choosing local anchors.
constexpr std::size_t localCandidateLimit = 24;
// Fewest low-degree atoms worth restricting the local candidates to.
constexpr std::size_t minLowDegreeCandidates = 12;
// Soft vertex-degree target so no hub accumulates O(N) stiffness.
constexpr int softDegreeCap = 12;
// How quickly an anchor loses appeal with distance, for the local candidates
// and for the fallback to every anchored atom.
constexpr Real localFalloff = 0.15;
constexpr Real farFalloff = 0.05;

// Squared distance or axis coordinate, and the local index it belongs to.
using RankedIndex = std::pair<Real, std::size_t>;

bool byRank(const RankedIndex& lhs, const RankedIndex& rhs)
{
  return lhs.first < rhs.first;
}

struct Candidate
{
  std::size_t localIdx = 0;
  Real dist = 0.0;
  Vector3 dir = Vector3::Zero();
};

Real distanceWeight(Real dist, Real minDist, Real falloff)
{
  const Real denom = std::max(minDist, minValidDistance);
  return 1.0 / (1.0 + falloff * std::max(0.0, dist / denom - 1.0));
}

Real degreeWeight(int degree)
{
  const int excess = std::max(0, degree - 8);
  return 1.0 / (1.0 + 0.1 * static_cast<Real>(excess));
}

// The first index in [0..count-1] with the largest metric.
template <typename Metric>
std::size_t argMax(std::size_t count, Metric&& metric)
{
  std::size_t best = 0;
  Real bestValue = -std::numeric_limits<Real>::infinity();
  for (std::size_t i = 0; i < count; ++i) {
    const Real value = metric(i);
    if (value > bestValue) {
      bestValue = value;
      best = i;
    }
  }
  return best;
}

// Collects constraints over local atom indices [0..m-1], skipping duplicate
// distances and tracking how many distances each atom has.
class NetworkBuilder
{
public:
  NetworkBuilder(const std::vector<Index>& atomIds,
                 const std::vector<Vector3>& pts)
    : m_atomIds(atomIds), m_pts(pts), m_degree(atomIds.size(), 0)
  {
    m_edges.reserve(4 * atomIds.size());
    m_constraints.reserve(4 * atomIds.size());
  }

  void addDistance(std::size_t i, std::size_t j)
  {
    const Real dist = (m_pts[i] - m_pts[j]).norm();
    if (!std::isfinite(dist) || dist < minValidDistance)
      return;

    const auto [lo, hi] = std::minmax(i, j);
    const std::uint64_t key =
      static_cast<std::uint64_t>(hi) * m_atomIds.size() + lo;
    if (!m_edges.insert(key).second)
      return;

    ++m_degree[i];
    ++m_degree[j];
    m_constraints.emplace_back(m_atomIds[lo], m_atomIds[hi], MaxIndex, MaxIndex,
                               dist);
  }

  void addTriangle(const std::array<std::size_t, 3>& t)
  {
    addDistance(t[0], t[1]);
    addDistance(t[1], t[2]);
    addDistance(t[0], t[2]);
  }

  void addTetrahedron(const std::array<std::size_t, 4>& t)
  {
    for (std::size_t i = 0; i < t.size(); ++i) {
      for (std::size_t j = i + 1; j < t.size(); ++j)
        addDistance(t[i], t[j]);
    }
  }

  void addAngle(std::size_t i, std::size_t j, std::size_t k)
  {
    const Real angle = calculateAngle(m_pts[i], m_pts[j], m_pts[k]);
    if (std::isfinite(angle)) {
      m_constraints.emplace_back(m_atomIds[i], m_atomIds[j], m_atomIds[k],
                                 MaxIndex, angle);
    }
  }

  void addTorsion(std::size_t i, std::size_t j, std::size_t k, std::size_t l)
  {
    const Real dihedral =
      calculateDihedral(m_pts[i], m_pts[j], m_pts[k], m_pts[l]);
    if (std::isfinite(dihedral)) {
      m_constraints.emplace_back(m_atomIds[i], m_atomIds[j], m_atomIds[k],
                                 m_atomIds[l], dihedral);
    }
  }

  int degree(std::size_t i) const { return m_degree[i]; }

  std::vector<Constraint> takeConstraints() { return std::move(m_constraints); }

private:
  const std::vector<Index>& m_atomIds;
  const std::vector<Vector3>& m_pts;
  std::vector<int> m_degree;
  std::unordered_set<std::uint64_t> m_edges;
  std::vector<Constraint> m_constraints;
};

// Squared distances from target to the anchored atoms it does not coincide
// with, leaving out any with maxDegree or more distances.
std::vector<RankedIndex> rankAnchored(
  std::size_t target, const std::vector<std::size_t>& anchored,
  const std::vector<Vector3>& pts, const NetworkBuilder& builder,
  int maxDegree = std::numeric_limits<int>::max())
{
  std::vector<RankedIndex> ranked;
  ranked.reserve(anchored.size());
  for (std::size_t a : anchored) {
    const Real d2 = (pts[a] - pts[target]).squaredNorm();
    if (std::isfinite(d2) && d2 >= minValidDistance * minValidDistance &&
        builder.degree(a) < maxDegree)
      ranked.emplace_back(d2, a);
  }
  return ranked;
}

std::vector<Candidate> toCandidates(std::size_t target,
                                    const std::vector<RankedIndex>& ranked,
                                    const std::vector<Vector3>& pts)
{
  std::vector<Candidate> result;
  result.reserve(ranked.size());
  for (const auto& [d2, a] : ranked) {
    const Real d = std::sqrt(d2);
    result.push_back({ a, d, (pts[a] - pts[target]) / d });
  }
  return result;
}

// Chooses the anchors of one target atom, one at a time. Each pick scores the
// nearest anchored atoms, and falls back to all of them when the local
// neighborhood is too close to collinear or coplanar.
class AnchorPicker
{
public:
  AnchorPicker(std::size_t target, const std::vector<std::size_t>& anchored,
               const std::vector<Vector3>& pts, const NetworkBuilder& builder)
    : m_target(target), m_anchored(anchored), m_pts(pts), m_builder(builder)
  {
    // Prefer atoms below softDegreeCap so no atom accumulates O(N) edges.
    auto pool = rankAnchored(target, anchored, pts, builder, softDegreeCap);
    if (pool.size() < minLowDegreeCandidates)
      pool = rankAnchored(target, anchored, pts, builder);

    if (pool.size() > localCandidateLimit) {
      std::nth_element(pool.begin(), pool.begin() + localCandidateLimit,
                       pool.end(), byRank);
      pool.resize(localCandidateLimit);
    }
    std::sort(pool.begin(), pool.end(), byRank);
    m_local = toCandidates(target, pool, pts);
  }

  // The nearest anchored atoms, closest first.
  const std::vector<Candidate>& local() const { return m_local; }

  // Pick the unused candidate with the best score. measure(candidate) returns
  // its geometric quality and its score before weighting by distance and
  // degree. If the local pick has a quality below minQuality, any anchored atom
  // that improves on the quality is used instead.
  template <typename Measure>
  Candidate pick(Real minQuality, Measure&& measure)
  {
    auto [best, quality] = bestOf(m_local, false, measure);
    if (quality < minQuality) {
      if (m_all.empty()) {
        m_all = toCandidates(
          m_target, rankAnchored(m_target, m_anchored, m_pts, m_builder),
          m_pts);
      }
      const auto [farBest, farQuality] = bestOf(m_all, true, measure);
      if (farQuality > quality)
        best = farBest;
    }
    m_picked.push_back(best.localIdx);
    return best;
  }

  // The most suitable anchor by distance and degree alone.
  Candidate pickNearest()
  {
    return pick(0.0, [](const Candidate&) { return std::pair(1.0, 1.0); });
  }

private:
  template <typename Measure>
  std::pair<Candidate, Real> bestOf(const std::vector<Candidate>& pool,
                                    bool far, Measure& measure) const
  {
    const Real minDist = m_local.front().dist;
    Candidate best;
    Real bestScore = -1.0;
    Real bestQuality = 0.0;
    for (const Candidate& c : pool) {
      if (std::find(m_picked.begin(), m_picked.end(), c.localIdx) !=
          m_picked.end())
        continue;
      const std::pair<Real, Real> measured = measure(c);
      const Real weight = far ? distanceWeight(c.dist, minDist, farFalloff)
                              : distanceWeight(c.dist, minDist, localFalloff) *
                                  degreeWeight(m_builder.degree(c.localIdx));
      const Real score = measured.second * weight;
      if (score > bestScore) {
        bestScore = score;
        bestQuality = measured.first;
        best = c;
      }
    }
    return { best, bestQuality };
  }

  std::size_t m_target;
  const std::vector<std::size_t>& m_anchored;
  const std::vector<Vector3>& m_pts;
  const NetworkBuilder& m_builder;
  std::vector<Candidate> m_local;
  std::vector<Candidate> m_all; // filled on the first fallback
  std::vector<std::size_t> m_picked;
};

// Anchor every atom outside the seed, always taking the one closest to the
// atoms anchored so far (as in Prim's algorithm). attach(atom, picker) adds the
// constraints of one atom, and is only called with at least minAnchors local
// candidates; with fewer, the atom is tied to all of them.
template <std::size_t SeedSize, typename Attach>
void growNetwork(const std::vector<Vector3>& pts,
                 const std::array<std::size_t, SeedSize>& seed,
                 std::size_t minAnchors, NetworkBuilder& builder,
                 Attach&& attach)
{
  const std::size_t m = pts.size();
  std::vector<bool> isAnchored(m, false);
  std::vector<std::size_t> anchored;
  anchored.reserve(m);
  std::vector<Real> minDist2(m, std::numeric_limits<Real>::infinity());

  // Mark an atom as anchored and return the closest one that is not.
  auto anchor = [&](std::size_t added) {
    isAnchored[added] = true;
    anchored.push_back(added);

    std::size_t next = MaxIndex;
    Real nextDist2 = std::numeric_limits<Real>::infinity();
    for (std::size_t i = 0; i < m; ++i) {
      if (isAnchored[i])
        continue;
      minDist2[i] = std::min(minDist2[i], (pts[i] - pts[added]).squaredNorm());
      if (minDist2[i] < nextDist2) {
        nextDist2 = minDist2[i];
        next = i;
      }
    }
    return next;
  };

  std::size_t next = MaxIndex;
  for (std::size_t s : seed)
    next = anchor(s);

  while (next != MaxIndex) {
    AnchorPicker picker(next, anchored, pts, builder);
    if (picker.local().size() >= minAnchors) {
      attach(next, picker);
    } else {
      for (const Candidate& c : picker.local())
        builder.addDistance(next, c.localIdx);
    }
    next = anchor(next);
  }
}

struct SeedTriangle
{
  std::array<std::size_t, 3> atoms;
  // every other atom by squared distance from atoms[0], closest first
  std::vector<RankedIndex> byDist;
};

// Find a compact, well-conditioned triangle: the atom closest to the centroid,
// its nearest distinct neighbor, and a nearby atom off the line through them
// (falling back to any atom if the nearby ones are collinear).
std::optional<SeedTriangle> findSeedTriangle(const std::vector<Vector3>& pts,
                                             const Vector3& centroid)
{
  const std::size_t m = pts.size();
  const std::size_t s0 = argMax(
    m, [&](std::size_t i) { return -(pts[i] - centroid).squaredNorm(); });

  std::vector<RankedIndex> byDist;
  byDist.reserve(m - 1);
  for (std::size_t i = 0; i < m; ++i) {
    if (i != s0)
      byDist.emplace_back((pts[i] - pts[s0]).squaredNorm(), i);
  }
  std::sort(byDist.begin(), byDist.end(), byRank);

  auto firstBeyond = [&](Real minDist) {
    for (const auto& [d2, idx] : byDist) {
      if (d2 >= minDist * minDist)
        return idx;
    }
    return MaxIndex;
  };
  std::size_t s1 = firstBeyond(minPreferredDistance);
  if (s1 == MaxIndex)
    s1 = firstBeyond(minValidDistance);
  if (s1 == MaxIndex)
    return std::nullopt;

  const Real d01 = (pts[s1] - pts[s0]).norm();
  const Vector3 e1 = (pts[s1] - pts[s0]) / d01;

  auto pickThird = [&](std::size_t limit, Real minSin, Real distPenalty) {
    std::size_t best = MaxIndex;
    Real bestScore = 0.0;
    const std::size_t count = std::min(byDist.size(), limit);
    for (std::size_t k = 0; k < count; ++k) {
      const std::size_t idx = byDist[k].second;
      if (idx == s1)
        continue;
      const Vector3 v = pts[idx] - pts[s0];
      const Real d = v.norm();
      if (d < minValidDistance)
        continue;
      const Real sinTheta = v.cross(e1).norm() / d;
      if (sinTheta < minSin)
        continue;
      const Real score = sinTheta / (1.0 + distPenalty * (d / d01));
      if (score > bestScore) {
        bestScore = score;
        best = idx;
      }
    }
    return best;
  };

  std::size_t s2 = pickThird(32, 0.15, 0.25);
  if (s2 == MaxIndex)
    s2 = pickThird(byDist.size(), 1.0e-5, 0.05);
  if (s2 == MaxIndex)
    return std::nullopt;

  return SeedTriangle{ { s0, s1, s2 }, std::move(byDist) };
}

// Find three atoms that span the selection: the farthest from the centroid, the
// farthest from that one, and the farthest from the line through both.
std::optional<std::array<std::size_t, 3>> findExtremalTriangle(
  const std::vector<Vector3>& pts, const Vector3& centroid)
{
  const std::size_t m = pts.size();
  const std::size_t g0 =
    argMax(m, [&](std::size_t i) { return (pts[i] - centroid).squaredNorm(); });
  const std::size_t g1 =
    argMax(m, [&](std::size_t i) { return (pts[i] - pts[g0]).squaredNorm(); });
  const Real g01 = (pts[g1] - pts[g0]).norm();
  if (g01 <= minValidDistance)
    return std::nullopt;

  const Vector3 dir = (pts[g1] - pts[g0]) / g01;
  const std::size_t g2 = argMax(
    m, [&](std::size_t i) { return (pts[i] - pts[g0]).cross(dir).norm(); });
  return std::array<std::size_t, 3>{ g0, g1, g2 };
}

// Build a 1D collinear restraint network along principal axis.
std::vector<Constraint> buildCollinearConstraints(
  const std::vector<Index>& atomIds, const std::vector<Vector3>& pts,
  const Vector3& centroid, const Vector3& axis)
{
  const std::size_t m = atomIds.size();
  std::vector<RankedIndex> ordered;
  ordered.reserve(m);
  for (std::size_t i = 0; i < m; ++i)
    ordered.emplace_back((pts[i] - centroid).dot(axis), i);
  std::sort(ordered.begin(), ordered.end(), byRank);

  // Partition into a spine of non-coincident positions and any coincident
  // twins.
  std::vector<std::size_t> spine;
  std::vector<std::pair<std::size_t, std::size_t>> twins; // (twin, spinePos)
  spine.reserve(m);
  for (const auto& [coord, idx] : ordered) {
    if (!spine.empty() &&
        (pts[idx] - pts[spine.back()]).norm() < minValidDistance) {
      twins.emplace_back(idx, spine.size() - 1);
    } else {
      spine.push_back(idx);
    }
  }

  NetworkBuilder builder(atomIds, pts);
  const std::size_t k = spine.size();
  for (std::size_t i = 0; i + 1 < k; ++i)
    builder.addDistance(spine[i], spine[i + 1]);
  for (std::size_t i = 0; i + 2 < k; ++i) {
    builder.addDistance(spine[i], spine[i + 2]);
    builder.addAngle(spine[i], spine[i + 1], spine[i + 2]);
  }

  // Anchor any coincident atom to its nearest non-coincident spine neighbors.
  for (const auto& [twin, spinePos] : twins) {
    if (spinePos > 0)
      builder.addDistance(twin, spine[spinePos - 1]);
    if (spinePos + 1 < k)
      builder.addDistance(twin, spine[spinePos + 1]);
    if (spinePos == 0 && k > 2)
      builder.addDistance(twin, spine[2]);
    else if (spinePos + 1 == k && k > 2)
      builder.addDistance(twin, spine[k - 3]);
  }

  return builder.takeConstraints();
}

// Add an improper torsion holding target in the plane of its non-collinear
// anchors, choosing the anchor permutation with best-conditioned inner bond
// angles so dihedralGradient() is never near-singular.
void addPlanarTorsion(std::size_t target,
                      const std::array<std::size_t, 3>& anchors,
                      const std::vector<Vector3>& pts, NetworkBuilder& builder)
{
  Real bestSin = -1.0;
  std::array<std::size_t, 3> best = anchors;

  std::array<std::size_t, 3> order = { 0, 1, 2 };
  do {
    const std::array<std::size_t, 3> perm = { anchors[order[0]],
                                              anchors[order[1]],
                                              anchors[order[2]] };
    const Vector3 v01 = pts[perm[0]] - pts[target];
    const Vector3 v12 = pts[perm[1]] - pts[perm[0]];
    const Vector3 v23 = pts[perm[2]] - pts[perm[1]];
    const Real r01 = v01.norm();
    const Real r12 = v12.norm();
    const Real r23 = v23.norm();
    if (r01 < minPreferredDistance || r12 < minPreferredDistance ||
        r23 < minPreferredDistance)
      continue;

    const Real sin1 = (v01 / r01).cross(v12 / r12).norm();
    const Real sin2 = (v12 / r12).cross(v23 / r23).norm();
    const Real minSin = std::min(sin1, sin2);
    if (minSin > bestSin) {
      bestSin = minSin;
      best = perm;
    }
  } while (std::next_permutation(order.begin(), order.end()));

  if (bestSin >= 1.0e-4)
    builder.addTorsion(target, best[0], best[1], best[2]);
}

// Build a 2D planar restraint network: 3 non-collinear distance anchors +
// 1 improper torsion per added atom, plus an optional global triangle brace.
std::vector<Constraint> buildPlanarConstraints(
  const std::vector<Index>& atomIds, const std::vector<Vector3>& pts,
  const Vector3& centroid)
{
  const auto seed = findSeedTriangle(pts, centroid);
  if (!seed)
    return {};

  NetworkBuilder builder(atomIds, pts);
  builder.addTriangle(seed->atoms);

  growNetwork(
    pts, seed->atoms, 3, builder, [&](std::size_t atom, AnchorPicker& picker) {
      const Candidate c0 = picker.pickNearest();

      // a1: non-collinear direction from the atom.
      const Candidate c1 = picker.pick(0.1, [&](const Candidate& c) {
        const Real sinVal = c0.dir.cross(c.dir).norm();
        return std::pair(sinVal, sinVal);
      });

      // a2: non-collinear with line (a0, a1) so the atom has no 2D flip
      // ambiguity and full rank-2 in-plane Jacobian.
      const Real sin01 = c0.dir.cross(c1.dir).norm();
      const Vector3 edge01 = pts[c1.localIdx] - pts[c0.localIdx];
      const Real len01 = edge01.norm();
      const Vector3 dir01 = (len01 > minValidDistance)
                              ? Vector3(edge01 / len01)
                              : Vector3(Vector3::UnitX());
      const Candidate c2 = picker.pick(0.05, [&](const Candidate& c) {
        const Vector3 v = pts[c.localIdx] - pts[c0.localIdx];
        const Real scale = std::max(len01, v.norm());
        const Real alt =
          (scale > minValidDistance) ? (v.cross(dir01).norm() / scale) : 0.0;
        const Real s02 = c0.dir.cross(c.dir).norm();
        const Real s12 = c1.dir.cross(c.dir).norm();
        const Real gram2 = std::sqrt(sin01 * sin01 + s02 * s02 + s12 * s12);
        return std::pair(alt, alt * (0.1 + gram2));
      });

      const std::array<std::size_t, 3> anchors = { c0.localIdx, c1.localIdx,
                                                   c2.localIdx };
      for (std::size_t a : anchors)
        builder.addDistance(atom, a);
      addPlanarTorsion(atom, anchors, pts, builder);
    });

  // Global bounding triangle brace (at most 3 extra edges) for high-aspect-
  // ratio ribbons or disconnected planar fragments.
  if (pts.size() > 6) {
    if (const auto brace = findExtremalTriangle(pts, centroid))
      builder.addTriangle(*brace);
  }

  return builder.takeConstraints();
}

// Build a 3D non-coplanar sparse rigid distance network: a rigid seed
// tetrahedron, 4 non-coplanar local anchors per added atom (guarantees unique
// 3D realization with rank-3 Jacobian and bounded degree), plus an optional
// global bounding-tetrahedron brace (at most 6 extra edges).
std::vector<Constraint> build3DConstraints(const std::vector<Index>& atomIds,
                                           const std::vector<Vector3>& pts,
                                           const Vector3& centroid)
{
  // Step 1: Compact, well-conditioned seed tetrahedron {s0, s1, s2, s3}.
  const auto triangle = findSeedTriangle(pts, centroid);
  if (!triangle)
    return {};
  const auto [s0, s1, s2] = triangle->atoms;
  const Vector3& p0 = pts[s0];
  const Vector3& p1 = pts[s1];
  const Vector3& p2 = pts[s2];

  const Vector3 normal = (p1 - p0).cross(p2 - p0);
  const Real normalLen = normal.norm();
  if (normalLen < minValidDistance * minValidDistance)
    return {};
  const Vector3 unitNormal = normal / normalLen;
  const Vector3 triCenter = (p0 + p1 + p2) / 3.0;
  const Real baseScale =
    std::max({ (p1 - p0).norm(), (p2 - p0).norm(), (p2 - p1).norm() });

  auto pickFourth = [&](std::size_t limit, Real minRatio, Real distPenalty) {
    std::size_t best = MaxIndex;
    Real bestScore = 0.0;
    const std::size_t count = std::min(triangle->byDist.size(), limit);
    for (std::size_t k = 0; k < count; ++k) {
      // s1 and s2 are in the plane, so the height rules them out
      const std::size_t idx = triangle->byDist[k].second;
      const Real height = std::abs((pts[idx] - p0).dot(unitNormal));
      if (height < minValidDistance)
        continue;
      const Real dist = (pts[idx] - triCenter).norm();
      const Real ratio = height / std::max(dist, baseScale);
      if (ratio < minRatio)
        continue;
      const Real score = ratio / (1.0 + distPenalty * (dist / baseScale));
      if (score > bestScore) {
        bestScore = score;
        best = idx;
      }
    }
    return best;
  };

  std::size_t s3 = pickFourth(32, 0.15, 0.25);
  if (s3 == MaxIndex)
    s3 = pickFourth(triangle->byDist.size(), 0.0, 0.05);
  if (s3 == MaxIndex)
    return {};

  NetworkBuilder builder(atomIds, pts);
  const std::array<std::size_t, 4> seed = { s0, s1, s2, s3 };
  builder.addTetrahedron(seed);

  // Step 2: Anchor the remaining atoms, nearest first.
  growNetwork(
    pts, seed, 4, builder, [&](std::size_t atom, AnchorPicker& picker) {
      const Candidate c0 = picker.pickNearest();

      // a1: well-separated direction from a0.
      const Candidate c1 = picker.pick(0.1, [&](const Candidate& c) {
        const Real sinVal = c0.dir.cross(c.dir).norm();
        return std::pair(sinVal, sinVal);
      });

      // a2: completes a 3D frame of unit vectors from the atom.
      const Vector3 cross01 = c0.dir.cross(c1.dir);
      const Real cross01Norm = std::max(cross01.norm(), 1.0e-12);
      const Candidate c2 = picker.pick(0.1, [&](const Candidate& c) {
        const Real vol = std::abs(cross01.dot(c.dir)) / cross01Norm;
        return std::pair(vol, vol);
      });

      // a3: strictly non-coplanar with triangle (a0, a1, a2) to eliminate
      // mirror-flip ambiguity and guarantee a full rank-3 Jacobian even when
      // the atom lies on a face of the anchor tetrahedron.
      const Vector3 edge01 = pts[c1.localIdx] - pts[c0.localIdx];
      const Vector3 edge02 = pts[c2.localIdx] - pts[c0.localIdx];
      const Vector3 edge12 = pts[c2.localIdx] - pts[c1.localIdx];
      const Vector3 triNormal = edge01.cross(edge02);
      const Real triNormLen = triNormal.norm();
      const Vector3 triUnit = (triNormLen > 1.0e-12)
                                ? Vector3(triNormal / triNormLen)
                                : Vector3(Vector3::UnitZ());
      const Real triScale =
        std::max({ edge01.norm(), edge02.norm(), edge12.norm() });
      const Eigen::Matrix3d gramBase = c0.dir * c0.dir.transpose() +
                                       c1.dir * c1.dir.transpose() +
                                       c2.dir * c2.dir.transpose();
      const Candidate c3 = picker.pick(0.05, [&](const Candidate& c) {
        const Vector3 diff = pts[c.localIdx] - pts[c0.localIdx];
        const Real denom = std::max(triScale, diff.norm());
        const Real heightRatio = (denom > minValidDistance)
                                   ? (std::abs(diff.dot(triUnit)) / denom)
                                   : 0.0;
        const Eigen::Matrix3d gram = gramBase + c.dir * c.dir.transpose();
        const Real det = std::max(0.0, gram.determinant());
        const Real cond = std::pow(det, 1.0 / 6.0);
        return std::pair(heightRatio, heightRatio * (0.1 + cond));
      });

      for (const Candidate& c : { c0, c1, c2, c3 })
        builder.addDistance(atom, c.localIdx);
    });

  // Step 3: Global extremal-tetrahedron brace (at most 6 extra edges) to
  // stiffen long-wavelength bending on high-aspect-ratio shapes (e.g.,
  // nanorods) or disconnected fused assemblies.
  if (pts.size() > 8) {
    if (const auto brace = findExtremalTriangle(pts, centroid)) {
      const auto [g0, g1, g2] = *brace;
      const Vector3 origin = pts[g0];
      const Vector3 braceNormal = (pts[g1] - origin).cross(pts[g2] - origin);
      const Real braceNormalLen = braceNormal.norm();
      if (braceNormalLen > minValidDistance * minValidDistance) {
        const Vector3 braceUnit = braceNormal / braceNormalLen;
        const std::size_t g3 = argMax(pts.size(), [&](std::size_t i) {
          return std::abs((pts[i] - origin).dot(braceUnit));
        });
        builder.addTetrahedron({ g0, g1, g2, g3 });
      }
    }
  }

  return builder.takeConstraints();
}

bool constraintAllSelected(const Constraint& constraint,
                           const std::vector<bool>& selected)
{
  auto isIn = [&](Index idx) { return idx < selected.size() && selected[idx]; };

  switch (constraint.type()) {
    case Constraint::TorsionConstraint:
    case Constraint::OutOfPlaneConstraint:
      if (!isIn(constraint.dIndex()))
        return false;
      [[fallthrough]];
    case Constraint::AngleConstraint:
      if (!isIn(constraint.cIndex()))
        return false;
      [[fallthrough]];
    case Constraint::DistanceConstraint:
      return isIn(constraint.aIndex()) && isIn(constraint.bIndex());
    default:
      return false;
  }
}

} // namespace

std::vector<Constraint> fuseConstraints(const Array<Vector3>& positions,
                                        const std::vector<Index>& atoms)
{
  const std::size_t atomCount = positions.size();

  // Deduplicate and filter to valid indices with finite coordinates.
  std::vector<Index> uniqueAtoms;
  uniqueAtoms.reserve(atoms.size());
  for (Index idx : atoms) {
    if (idx < atomCount && positions[idx].allFinite())
      uniqueAtoms.push_back(idx);
  }
  std::sort(uniqueAtoms.begin(), uniqueAtoms.end());
  uniqueAtoms.erase(std::unique(uniqueAtoms.begin(), uniqueAtoms.end()),
                    uniqueAtoms.end());

  const std::size_t m = uniqueAtoms.size();
  if (m < 2)
    return {};

  std::vector<Vector3> pts;
  pts.reserve(m);
  Vector3 centroid = Vector3::Zero();
  for (Index idx : uniqueAtoms) {
    pts.push_back(positions[idx]);
    centroid += positions[idx];
  }
  centroid /= static_cast<Real>(m);

  // Two atoms: single distance constraint.
  if (m == 2) {
    NetworkBuilder builder(uniqueAtoms, pts);
    builder.addDistance(0, 1);
    return builder.takeConstraints();
  }

  // Classify effective dimensionality (1D collinear, 2D planar, or 3D) using
  // the scatter matrix principal axes.
  Eigen::Matrix3d scatter = Eigen::Matrix3d::Zero();
  for (const Vector3& p : pts) {
    const Vector3 d = p - centroid;
    scatter.noalias() += d * d.transpose();
  }

  Eigen::SelfAdjointEigenSolver<Eigen::Matrix3d> eig(scatter);
  if (eig.info() != Eigen::Success)
    return {};

  const Eigen::Matrix3d axes = eig.eigenvectors();
  std::array<Real, 3> extent = { 0.0, 0.0, 0.0 };
  for (const Vector3& p : pts) {
    const Vector3 d = p - centroid;
    for (int k = 0; k < 3; ++k)
      extent[k] = std::max(extent[k], std::abs(d.dot(axes.col(k))));
  }

  if (extent[2] < minValidDistance)
    return {};

  // Much tighter than planarTolerance, as the collinear network has no torsions
  // to hold a zigzag chain.
  const Real collinearTolerance = std::max(1.0e-3, 1.0e-5 * extent[2]);

  if (extent[1] < collinearTolerance)
    return buildCollinearConstraints(uniqueAtoms, pts, centroid, axes.col(2));

  if (m == 3 || extent[0] < planarTolerance)
    return buildPlanarConstraints(uniqueAtoms, pts, centroid);

  return build3DConstraints(uniqueAtoms, pts, centroid);
}

std::size_t fuseAtoms(Molecule& molecule, const std::vector<Index>& atoms)
{
  const std::vector<Constraint> generated =
    fuseConstraints(molecule.atomPositions3d(), atoms);
  if (generated.empty())
    return 0;

  // Replace any existing internal constraints among these atoms so re-fusing
  // after moving atoms leaves no stale or duplicate restraints behind, while
  // preserving every external constraint.
  unfuseAtoms(molecule, atoms);

  auto& existing = molecule.constraints();
  existing.insert(existing.end(), generated.begin(), generated.end());

  return generated.size();
}

std::size_t unfuseAtoms(Molecule& molecule, const std::vector<Index>& atoms)
{
  const std::size_t atomCount = molecule.atomCount();
  auto& constraints = molecule.constraints();
  std::vector<bool> selected(atomCount, false);
  for (Index idx : atoms) {
    if (idx < atomCount)
      selected[idx] = true;
  }

  const std::size_t before = constraints.size();
  constraints.erase(std::remove_if(constraints.begin(), constraints.end(),
                                   [&selected](const Constraint& constraint) {
                                     return constraintAllSelected(constraint,
                                                                  selected);
                                   }),
                    constraints.end());
  return before - constraints.size();
}

} // namespace Avogadro::Core
