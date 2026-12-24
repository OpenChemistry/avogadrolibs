/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "internalpreconditioner.h"

#include <Eigen/Core>

// SimplicialLLT is LGPL before Eigen 5
#if EIGEN_VERSION_AT_LEAST(5, 0, 0)

#include "gradients.h"

#include <avogadro/core/atomtuple.h>
#include <avogadro/core/elements.h>
#include <avogadro/core/molecule.h>
#include <avogadro/core/unitcell.h>

#include <Eigen/SparseCholesky>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <unordered_set>
#include <utility>

namespace Avogadro::Calc {

namespace {

// Ha/bohr^2 to kJ/(mol*Angstrom^2)
constexpr double hessianUnits = HARTREE_TO_EV_D * EV_TO_KJ_PER_MOL_D /
                                (BOHR_TO_ANGSTROM_D * BOHR_TO_ANGSTROM_D);
// Ha/bohr^2, stands in for rigid motion and non-bonded modes
constexpr double diagonalShift = 0.004;
// bohr
constexpr double minBondLength = 1.0e-3;
// below this sin(angle) the bend direction is ill-defined
constexpr double linearSine = 0.05;
// torsions are ill-defined as either inner angle approaches linearity
constexpr double minTorsionSine2 = 0.03;
// a restraint with a larger squared row is left out, in 1/Angstrom^2
constexpr double maxRestraintRow2 = 100.0;

enum class TermType
{
  Bond,
  Angle,
  Torsion,
  DistanceRestraint,
  AngleRestraint,
  TorsionRestraint,
  OutOfPlaneRestraint
};

// atom pairs (p, q <= p) within a term of four atoms
constexpr int maxPairs = 10;

struct Term
{
  TermType type = TermType::Bond;
  int size = 0;
  std::array<int, 4> atoms = { { 0, 0, 0, 0 } };
  // index into the list of 3x3 blocks for each atom pair
  std::array<int, maxPairs> blocks = {};
  // restraints only, the second derivative 2k
  double weight = 0.0;
};

using Rows = std::array<Vector3, 4>;

Term makeTerm(TermType type, std::initializer_list<int> atoms)
{
  Term term;
  term.type = type;
  for (int atom : atoms)
    term.atoms[term.size++] = atom;
  return term;
}

// also false for NaN, and for the infinite norm of a huge finite vector
bool isUsableLength(double r)
{
  return std::isfinite(r) && r >= minBondLength;
}

} // namespace

class InternalPreconditioner::Private
{
public:
  using Matrix = Eigen::SparseMatrix<double>;

  Private(const Core::Molecule& molecule, const Eigen::VectorXd& mask,
          const std::vector<Core::Constraint>& constraints);

  bool update(const Eigen::VectorXd& positions);
  bool applyInverse(Eigen::VectorXd& vector) const;

  bool m_valid = false;

private:
  void addBondedTerms(const Core::Molecule& molecule);
  void addRestraints(const std::vector<Core::Constraint>& constraints);
  bool buildPattern();
  void assembleTerm(const Term& term, const Eigen::VectorXd& positions);
  void addRow(const Term& term, const Rows& row, double weight);
  void addRestraintRow(const Term& term, const Rows& row);
  int diagonalOffset(int i) const;
  Vector3 bondVector(const Eigen::VectorXd& x, int from, int to) const;

  std::size_t m_atomCount = 0;
  std::vector<double> m_radii; // covalent radii in bohr
  std::vector<int> m_degree;
  std::unique_ptr<Core::UnitCell> m_cell; // only set if regular
  std::vector<Term> m_terms;
  std::vector<int> m_frozen;        // coordinate indices
  std::vector<bool> m_isFrozenAtom; // all three coordinates

  Matrix m_matrix;
  // offset into the values of the first row of each column of each block
  std::vector<std::array<int, 3>> m_blockOffsets;
  std::vector<int> m_frozenOffsets;
  Eigen::SimplicialLLT<Matrix, Eigen::Lower> m_solver;
};

InternalPreconditioner::Private::Private(
  const Core::Molecule& molecule, const Eigen::VectorXd& mask,
  const std::vector<Core::Constraint>& constraints)
  : m_atomCount(molecule.atomCount())
{
  // keep the atom and coordinate indices within int
  constexpr auto maxAtoms =
    static_cast<std::size_t>(std::numeric_limits<int>::max() / 9);
  if (m_atomCount == 0 || m_atomCount > maxAtoms)
    return;

  const Core::UnitCell* cell = molecule.unitCell();
  if (cell != nullptr && cell->isRegular())
    m_cell = std::make_unique<Core::UnitCell>(*cell);

  m_radii.resize(m_atomCount);
  for (std::size_t i = 0; i < m_atomCount; ++i) {
    m_radii[i] = Core::Elements::radiusCovalent(molecule.atomicNumber(i)) *
                 ANGSTROM_TO_BOHR_D;
  }

  m_isFrozenAtom.resize(m_atomCount, false);
  if (mask.size() == static_cast<Eigen::Index>(3 * m_atomCount)) {
    for (Eigen::Index i = 0; i < mask.size(); ++i) {
      if (mask[i] == 0.0)
        m_frozen.push_back(static_cast<int>(i));
    }
    for (std::size_t i = 0; i < m_atomCount; ++i)
      m_isFrozenAtom[i] = mask.segment<3>(3 * i).isZero(0.0);
  }

  addBondedTerms(molecule);
  addRestraints(constraints);

  // the shift alone would gain nothing over the optimizer's own scaling
  if (m_terms.empty())
    return;

  // terms between frozen atoms do nothing
  m_terms.erase(std::remove_if(m_terms.begin(), m_terms.end(),
                               [this](const Term& term) {
                                 return std::all_of(
                                   term.atoms.begin(),
                                   term.atoms.begin() + term.size,
                                   [this](int i) { return m_isFrozenAtom[i]; });
                               }),
                m_terms.end());

  if (buildPattern())
    m_solver.analyzePattern(m_matrix);
}

void InternalPreconditioner::Private::addBondedTerms(
  const Core::Molecule& molecule)
{
  // the graph has no self-bonds or repeated bonds
  std::vector<std::vector<int>> neighbors(m_atomCount);
  m_degree.resize(m_atomCount);
  std::uint64_t angleCount = 0;
  for (std::size_t j = 0; j < m_atomCount; ++j) {
    const auto list = molecule.graph().neighbors(j);
    neighbors[j].assign(list.begin(), list.end());
    const std::uint64_t degree = list.size();
    m_degree[j] = static_cast<int>(degree);
    angleCount += degree * (degree - 1) / 2;
  }

  std::vector<std::pair<int, int>> bonds;
  bonds.reserve(molecule.bondCount());
  std::uint64_t torsionCount = 0;
  for (const auto& pair : molecule.bondPairs()) {
    const auto j = static_cast<int>(pair.first);
    const auto k = static_cast<int>(pair.second);
    bonds.emplace_back(j, k);
    m_terms.push_back(makeTerm(TermType::Bond, { j, k }));
    torsionCount += static_cast<std::uint64_t>(m_degree[j] - 1) *
                    static_cast<std::uint64_t>(m_degree[k] - 1);
  }

  // A nonsensical bond graph (e.g., everything bonded to everything) has far
  // too many terms to be worth storing. Leaving them out only costs speed. The
  // floor keeps the torsions of close-packed metal clusters (up to 726 per
  // atom) for a few hundred atoms.
  const std::uint64_t maxTerms =
    std::max<std::uint64_t>(100000, 100 * m_atomCount);

  if (angleCount <= maxTerms) {
    for (std::size_t j = 0; j < m_atomCount; ++j) {
      const auto& list = neighbors[j];
      for (std::size_t a = 0; a < list.size(); ++a) {
        for (std::size_t b = a + 1; b < list.size(); ++b) {
          m_terms.push_back(makeTerm(
            TermType::Angle, { list[a], static_cast<int>(j), list[b] }));
        }
      }
    }
  }

  if (torsionCount <= maxTerms) {
    for (const auto& [j, k] : bonds) {
      for (int i : neighbors[j]) {
        if (i == k)
          continue;
        for (int l : neighbors[k]) {
          if (l != j && l != i)
            m_terms.push_back(makeTerm(TermType::Torsion, { i, j, k, l }));
        }
      }
    }
  }
}

void InternalPreconditioner::Private::addRestraints(
  const std::vector<Core::Constraint>& constraints)
{
  if (constraints.empty())
    return;

  auto key = [this](int a, int b) {
    return static_cast<std::uint64_t>(std::max(a, b)) * m_atomCount +
           static_cast<std::uint64_t>(std::min(a, b));
  };

  std::unordered_set<std::uint64_t> pattern;
  for (const Term& term : m_terms) {
    for (int p = 1; p < term.size; ++p) {
      for (int q = 0; q < p; ++q)
        pattern.insert(key(term.atoms[p], term.atoms[q]));
    }
  }

  // restraining every pair of a large selection would fill the matrix
  std::size_t budget = std::max<std::size_t>(5000, 8 * m_atomCount);
  std::vector<std::uint64_t> added;

  for (const auto& constraint : constraints) {
    const Index a = constraint.aIndex();
    const Index b = constraint.bIndex();
    const Index c = constraint.cIndex();
    const Index d = constraint.dIndex();
    // Constraint::isValid() rejects every out-of-plane constraint, so check
    // the atoms with a tuple, which also rejects repeated ones
    Core::AtomTuple atoms;
    Term term;
    switch (constraint.type()) {
      case Core::Constraint::DistanceConstraint:
        term.type = TermType::DistanceRestraint;
        atoms = Core::AtomTuple(a, b);
        break;
      case Core::Constraint::AngleConstraint:
        term.type = TermType::AngleRestraint;
        atoms = Core::AtomTuple(a, b, c);
        break;
      case Core::Constraint::TorsionConstraint:
        term.type = TermType::TorsionRestraint;
        atoms = Core::AtomTuple(a, b, c, d);
        break;
      case Core::Constraint::OutOfPlaneConstraint:
        term.type = TermType::OutOfPlaneRestraint;
        atoms = Core::AtomTuple::outOfPlane(a, b, c, d);
        break;
      default:
        continue;
    }

    const double k = constraint.k();
    if (!std::isfinite(k) || k <= 0.0 || !atoms.isValid() ||
        std::any_of(atoms.begin(), atoms.end(),
                    [this](Index i) { return i >= m_atomCount; }))
      continue;

    term.weight = 2.0 * k;
    for (Index i : atoms)
      term.atoms[term.size++] = static_cast<int>(i);

    added.clear();
    for (int p = 1; p < term.size; ++p) {
      for (int q = 0; q < p; ++q) {
        const std::uint64_t pair = key(term.atoms[p], term.atoms[q]);
        if (pattern.count(pair) == 0)
          added.push_back(pair);
      }
    }
    if (added.size() > budget)
      continue;

    budget -= added.size();
    pattern.insert(added.begin(), added.end());
    m_terms.push_back(term);
  }
}

bool InternalPreconditioner::Private::buildPattern()
{
  // A frozen atom couples to nothing, so it only has a diagonal block. Its
  // other blocks are sent there too, since update() resets it.
  auto blockOf = [this](int a, int b) {
    if (m_isFrozenAtom[a])
      return std::make_pair(a, a);
    if (m_isFrozenAtom[b])
      return std::make_pair(b, b);
    return std::make_pair(std::min(a, b), std::max(a, b));
  };

  // for each atom column, the atom rows >= it which have a 3x3 block
  std::vector<std::vector<int>> rows(m_atomCount);
  for (std::size_t i = 0; i < m_atomCount; ++i)
    rows[i].push_back(static_cast<int>(i));
  for (const Term& term : m_terms) {
    for (int p = 1; p < term.size; ++p) {
      for (int q = 0; q < p; ++q) {
        const auto [low, high] = blockOf(term.atoms[p], term.atoms[q]);
        rows[low].push_back(high);
      }
    }
  }

  std::vector<std::size_t> firstBlock(m_atomCount);
  std::size_t blockCount = 0;
  for (std::size_t j = 0; j < m_atomCount; ++j) {
    std::sort(rows[j].begin(), rows[j].end());
    rows[j].erase(std::unique(rows[j].begin(), rows[j].end()), rows[j].end());
    firstBlock[j] = blockCount;
    blockCount += rows[j].size();
  }

  // the number of stored values must fit the int StorageIndex
  if (blockCount >
      static_cast<std::size_t>(std::numeric_limits<int>::max() / 9))
    return false;

  const auto size = static_cast<Eigen::Index>(3 * m_atomCount);
  m_matrix.resize(size, size);
  m_matrix.resizeNonZeros(static_cast<Eigen::Index>(9 * blockCount));
  int* outer = m_matrix.outerIndexPtr();
  int* inner = m_matrix.innerIndexPtr();
  m_blockOffsets.resize(blockCount);

  // Diagonal blocks are stored whole, so that addRow() can treat every block
  // alike. The solver ignores their upper triangle.
  int offset = 0;
  for (std::size_t j = 0; j < m_atomCount; ++j) {
    for (std::size_t c = 0; c < 3; ++c) {
      outer[3 * j + c] = offset;
      for (std::size_t n = 0; n < rows[j].size(); ++n) {
        m_blockOffsets[firstBlock[j] + n][c] = offset;
        for (int r = 0; r < 3; ++r)
          inner[offset++] = 3 * rows[j][n] + r;
      }
    }
  }
  outer[3 * m_atomCount] = offset;
  m_matrix.coeffs().setZero();

  for (Term& term : m_terms) {
    int slot = 0;
    for (int p = 0; p < term.size; ++p) {
      for (int q = 0; q <= p; ++q) {
        const auto [low, high] = blockOf(term.atoms[p], term.atoms[q]);
        const auto& column = rows[low];
        const auto found = std::lower_bound(column.begin(), column.end(), high);
        term.blocks[slot++] =
          static_cast<int>(firstBlock[low] + (found - column.begin()));
      }
    }
  }

  if (!m_frozen.empty()) {
    std::vector<bool> isFrozen(3 * m_atomCount, false);
    for (int i : m_frozen)
      isFrozen[i] = true;
    for (int column = 0; column < static_cast<int>(size); ++column) {
      for (int n = outer[column]; n < outer[column + 1]; ++n) {
        if (isFrozen[column] || isFrozen[inner[n]])
          m_frozenOffsets.push_back(n);
      }
    }
  }

  return true;
}

// the diagonal block sorts first in its column
int InternalPreconditioner::Private::diagonalOffset(int i) const
{
  return m_matrix.outerIndexPtr()[i] + i % 3;
}

// The vector between two bonded atoms in bohr, through the shortest periodic
// image as in UFF, since they may sit on opposite sides of the cell.
Vector3 InternalPreconditioner::Private::bondVector(const Eigen::VectorXd& x,
                                                    int from, int to) const
{
  Vector3 v = x.segment<3>(3 * to) - x.segment<3>(3 * from);
  if (m_cell != nullptr)
    v = m_cell->minimumImage(v);
  return v * ANGSTROM_TO_BOHR_D;
}

void InternalPreconditioner::Private::addRow(const Term& term, const Rows& row,
                                             double weight)
{
  if (!std::isfinite(weight))
    return;
  for (int p = 0; p < term.size; ++p) {
    if (!row[p].allFinite())
      return;
  }

  double* values = m_matrix.valuePtr();
  int slot = 0;
  for (int p = 0; p < term.size; ++p) {
    for (int q = 0; q <= p; ++q) {
      const auto& offsets = m_blockOffsets[term.blocks[slot++]];
      // only the block with the larger atom index as its row is stored
      const bool pIsRow = term.atoms[p] >= term.atoms[q];
      const Vector3& left = pIsRow ? row[p] : row[q];
      const Vector3& right = pIsRow ? row[q] : row[p];
      for (int c = 0; c < 3; ++c) {
        for (int r = 0; r < 3; ++r)
          values[offsets[c] + r] += weight * left[r] * right[c];
      }
    }
  }
}

// A torsion or out-of-plane row grows without bound near a linear angle, and
// its huge stiffness would stop the atoms from leaving that geometry.
void InternalPreconditioner::Private::addRestraintRow(const Term& term,
                                                      const Rows& row)
{
  for (int p = 0; p < term.size; ++p) {
    if (row[p].squaredNorm() > maxRestraintRow2)
      return;
  }
  addRow(term, row, term.weight);
}

void InternalPreconditioner::Private::assembleTerm(const Term& term,
                                                   const Eigen::VectorXd& x)
{
  const auto& atom = term.atoms;
  auto position = [&x](int i) { return Vector3(x.segment<3>(3 * i)); };
  Rows row;
  row.fill(Vector3::Zero());

  switch (term.type) {
    case TermType::Bond: {
      const Vector3 ij = bondVector(x, atom[0], atom[1]);
      const double r = ij.norm();
      if (!isUsableLength(r))
        return;
      Real distance = 0.0;
      distanceGradient(Vector3::Zero(), ij, distance, row[0], row[1]);
      const double rcov = m_radii[atom[0]] + m_radii[atom[1]];
      const double k =
        std::clamp(0.3601 * std::exp(-1.944 * (r - rcov)), 0.02, 2.0);
      addRow(term, row, k * hessianUnits);
      break;
    }

    case TermType::Angle: {
      const Vector3 i = bondVector(x, atom[1], atom[0]);
      const Vector3 k = bondVector(x, atom[1], atom[2]);
      const double r1 = i.norm();
      const double r2 = k.norm();
      if (!isUsableLength(r1) || !isUsableLength(r2))
        return;
      const double r1cov = m_radii[atom[0]] + m_radii[atom[1]];
      const double r2cov = m_radii[atom[2]] + m_radii[atom[1]];
      const double force =
        std::clamp(0.089 + 0.11 * std::exp(-0.44 * (r1 + r2 - r1cov - r2cov)) *
                             std::pow(r1cov * r2cov, 0.42),
                   0.04, 1.0);

      const Vector3 u = i / r1;
      const Vector3 v = k / r2;
      if (u.cross(v).norm() >= linearSine) {
        angleGradient(i, Vector3::Zero(), k, row[0], row[1], row[2], 0.0);
        addRow(term, row, force * hessianUnits);
      } else {
        // Two perpendicular bends. Near 180 degrees the ends move together,
        // near 0 degrees they move oppositely.
        const double sign = u.dot(v) < 0.0 ? 1.0 : -1.0;
        const Vector3 e1 = u.unitOrthogonal();
        const std::array<Vector3, 2> directions = { { e1, u.cross(e1) } };
        for (const Vector3& e : directions) {
          row[0] = e / r1;
          row[2] = sign * e / r2;
          row[1] = -(row[0] + row[2]);
          addRow(term, row, force * hessianUnits);
        }
      }
      break;
    }

    case TermType::Torsion: {
      const Vector3 ji = bondVector(x, atom[1], atom[0]);
      const Vector3 jk = bondVector(x, atom[1], atom[2]);
      const Vector3 kl = bondVector(x, atom[2], atom[3]);
      const double rij = ji.norm();
      const double r = jk.norm();
      const double rkl = kl.norm();
      if (!isUsableLength(rij) || !isUsableLength(r) || !isUsableLength(rkl))
        return;
      const Vector3 axis = jk / r;
      if (!((ji / rij).cross(axis).squaredNorm() >= minTorsionSine2) ||
          !((kl / rkl).cross(axis).squaredNorm() >= minTorsionSine2))
        return;

      dihedralGradient(ji, Vector3::Zero(), jk, jk + kl, row[0], row[1], row[2],
                       row[3]);
      // elements without a radius must not divide by zero
      const double rcov =
        std::max(m_radii[atom[1]] + m_radii[atom[2]], minBondLength);
      const double neighbors =
        std::max(1, m_degree[atom[1]] + m_degree[atom[2]] - 2);
      const double force = std::clamp(
        0.0015 + 14.0 * std::pow(neighbors, 0.57) *
                   std::exp(-2.85 * (r - rcov)) / std::pow(r * rcov, 4),
        0.002, 0.5);
      addRow(term, row, force * hessianUnits);
      break;
    }

    // Restraints use raw vectors in Angstrom, matching
    // EnergyCalculator::constraintGradients()
    case TermType::DistanceRestraint: {
      Real distance = 0.0;
      distanceGradient(position(atom[0]), position(atom[1]), distance, row[0],
                       row[1]);
      addRestraintRow(term, row);
      break;
    }

    case TermType::AngleRestraint:
      angleGradient(position(atom[0]), position(atom[1]), position(atom[2]),
                    row[0], row[1], row[2]);
      addRestraintRow(term, row);
      break;

    case TermType::TorsionRestraint:
      dihedralGradient(position(atom[0]), position(atom[1]), position(atom[2]),
                       position(atom[3]), row[0], row[1], row[2], row[3]);
      addRestraintRow(term, row);
      break;

    case TermType::OutOfPlaneRestraint:
      outOfPlaneGradient(position(atom[0]), position(atom[1]),
                         position(atom[2]), position(atom[3]), row[0], row[1],
                         row[2], row[3]);
      addRestraintRow(term, row);
      break;
  }
}

bool InternalPreconditioner::Private::update(const Eigen::VectorXd& positions)
{
  m_valid = false;
  if (m_matrix.rows() == 0 || positions.size() != m_matrix.rows() ||
      !positions.allFinite())
    return false;

  m_matrix.coeffs().setZero();
  double* values = m_matrix.valuePtr();
  for (int i = 0; i < static_cast<int>(m_matrix.rows()); ++i)
    values[diagonalOffset(i)] = diagonalShift * hessianUnits;

  for (const Term& term : m_terms)
    assembleTerm(term, positions);

  for (int offset : m_frozenOffsets)
    values[offset] = 0.0;
  for (int i : m_frozen)
    values[diagonalOffset(i)] = 1.0;

  if (!m_matrix.coeffs().allFinite())
    return false;
  m_solver.factorize(m_matrix);
  // a NaN pivot is not reported as a failure, but ends up in the factor
  m_valid = m_solver.info() == Eigen::Success &&
            m_solver.matrixL().nestedExpression().coeffs().allFinite();
  return m_valid;
}

bool InternalPreconditioner::Private::applyInverse(
  Eigen::VectorXd& vector) const
{
  if (!m_valid || vector.size() != m_matrix.rows())
    return false;

  Eigen::VectorXd input = vector;
  for (int i : m_frozen)
    input[i] = 0.0;

  Eigen::VectorXd result = m_solver.solve(input);
  if (!result.allFinite())
    return false;

  for (int i : m_frozen)
    result[i] = 0.0;
  vector = std::move(result);
  return true;
}

} // namespace Avogadro::Calc

#else // Eigen < 5

namespace Avogadro::Calc {

// never valid
class InternalPreconditioner::Private
{
public:
  Private(const Core::Molecule&, const Eigen::VectorXd&,
          const std::vector<Core::Constraint>&)
  {
  }
  bool update(const Eigen::VectorXd&) { return false; }
  bool applyInverse(Eigen::VectorXd&) const { return false; }

  bool m_valid = false;
};

} // namespace Avogadro::Calc

#endif

namespace Avogadro::Calc {

InternalPreconditioner::InternalPreconditioner(
  const Core::Molecule& molecule, const Eigen::VectorXd& mask,
  const std::vector<Core::Constraint>& constraints)
  : m_d(std::make_unique<Private>(molecule, mask, constraints))
{
}

bool InternalPreconditioner::isAvailable()
{
  return EIGEN_VERSION_AT_LEAST(5, 0, 0);
}

bool InternalPreconditioner::update(const Eigen::VectorXd& positions)
{
  return m_d != nullptr && m_d->update(positions);
}

bool InternalPreconditioner::isValid() const
{
  return m_d != nullptr && m_d->m_valid;
}

bool InternalPreconditioner::applyInverse(Eigen::VectorXd& vector) const
{
  return m_d != nullptr && m_d->applyInverse(vector);
}

// defined here, where Private is complete
InternalPreconditioner::~InternalPreconditioner() = default;
InternalPreconditioner::InternalPreconditioner(
  InternalPreconditioner&& other) noexcept = default;
InternalPreconditioner& InternalPreconditioner::operator=(
  InternalPreconditioner&& other) noexcept = default;

} // namespace Avogadro::Calc
