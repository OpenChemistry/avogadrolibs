/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "crystaltools.h"

#include "elements.h"
#include "hiddenatoms.h"
#include "molecule.h"
#include "neighborperceiver.h"
#include "residue.h"
#include "spacegroups.h"
#include "unitcell.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace Avogadro::Core {

namespace {
struct WrapAtomsToCellFunctor
{
  const UnitCell& unitCell;

  WrapAtomsToCellFunctor(Molecule& molecule) : unitCell(*molecule.unitCell()) {}

  void operator()(Vector3& pos) { unitCell.wrapCartesian(pos, pos); }
};
} // namespace

bool CrystalTools::wrapAtomsToUnitCell(Molecule& molecule)
{
  if (!molecule.unitCell())
    return false;

  // remove any bonds first - otherwise they may wrap
  // across the unit cell strangely
  molecule.clearBonds();

  std::for_each(molecule.atomPositions3d().begin(),
                molecule.atomPositions3d().end(),
                WrapAtomsToCellFunctor(molecule));

  molecule.perceiveBondsSimple();
  molecule.perceiveBondOrders();
  return true;
}

bool CrystalTools::rotateToStandardOrientation(Molecule& molecule, Options opts)
{
  if (!molecule.unitCell())
    return false;

  const UnitCell& cell = *molecule.unitCell();

  const Matrix3& before = cell.cellMatrix();

  // Extract vector components:
  const Real& x1 = before(0, 0);
  const Real& y1 = before(1, 0);
  const Real& z1 = before(2, 0);

  const Real& x2 = before(0, 1);
  const Real& y2 = before(1, 1);
  const Real& z2 = before(2, 1);

  const Real& x3 = before(0, 2);
  const Real& y3 = before(1, 2);
  const Real& z3 = before(2, 2);

  // Cache some frequently used values:
  // Length of v1
  const Real L1 = std::hypot(x1, y1, z1);
  // Squared norm of v1's yz projection
  const Real sqrdnorm1yz = y1 * y1 + z1 * z1;
  // Squared norm of v2's yz projection
  const Real sqrdnorm2yz = y2 * y2 + z2 * z2;
  // Determinant of v1 and v2's projections in yz plane
  const Real detv1v2yz = y2 * z1 - y1 * z2;
  // Scalar product of v1 and v2's projections in yz plane
  const Real dotv1v2yz = y1 * y2 + z1 * z2;

  // Used for denominators, since we want to check that they are
  // sufficiently far from 0 to keep things reasonable:
  Real denom;
  const Real DENOM_TOL = 1e-5;

  // Create target matrix, fill with zeros
  Matrix3 newMat(Matrix3::Zero());

  // Set components of new v1:
  newMat(0, 0) = L1;

  // Set components of new v2:
  denom = L1;
  if (fabs(denom) < DENOM_TOL)
    return false;

  newMat(0, 1) = (x1 * x2 + y1 * y2 + z1 * z2) / denom;

  newMat(1, 1) = sqrt(x2 * x2 * sqrdnorm1yz + detv1v2yz * detv1v2yz -
                      2 * x1 * x2 * dotv1v2yz + x1 * x1 * sqrdnorm2yz) /
                 denom;

  // Set components of new v3
  newMat(0, 2) = (x1 * x3 + y1 * y3 + z1 * z3) / denom;

  denom = L1 * L1 * newMat(1, 1);
  if (fabs(denom) < DENOM_TOL)
    return false;

  newMat(1, 2) = (x1 * x1 * (y2 * y3 + z2 * z3) +
                  x2 * (x3 * sqrdnorm1yz - x1 * (y1 * y3 + z1 * z3)) +
                  detv1v2yz * (y3 * z1 - y1 * z3) - x1 * x3 * dotv1v2yz) /
                 denom;

  denom = L1 * newMat(1, 1);
  if (fabs(denom) < DENOM_TOL)
    return false;

  // Numerator is determinant of original cell:
  newMat(2, 2) = before.determinant() / denom;

  if (opts & RightHanded && newMat(2, 2) < 0.0)
    newMat(2, 2) *= -1.0;

  return setCellMatrix(molecule, newMat, opts & TransformAtoms);
}

bool CrystalTools::setVolume(Molecule& molecule, Real newVolume, Options opts)
{
  if (!molecule.unitCell())
    return false;

  const UnitCell& cell = *molecule.unitCell();

  // Reject non-positive (or NaN) volumes: they have no real scale factor.
  const Real oldVolume = cell.volume();
  if (!(newVolume > static_cast<Real>(0)) ||
      !(oldVolume > static_cast<Real>(0))) {
    return false;
  }

  const Real scaleFactor =
    std::pow(newVolume / oldVolume, static_cast<Real>(1.0 / 3.0));

  const Matrix3 newMatrix(cell.cellMatrix() * scaleFactor);

  return setCellMatrix(molecule, newMatrix, opts & TransformAtoms);
}

// A collection of fuzzy comparison operators used in the niggli reduction
// algorithm:
namespace {
const double FUZZY_TOL(1e-5);
template <typename T>
bool fuzzyLessThan(T v1, T v2, T prec = static_cast<T>(FUZZY_TOL))
{
  return (v1 < (v2 - prec));
}

template <typename T>
bool fuzzyGreaterThan(T v1, T v2, T prec = static_cast<T>(FUZZY_TOL))
{
  return (v2 < (v1 - prec));
}

template <typename T>
bool fuzzyEqual(T v1, T v2, T prec = static_cast<T>(FUZZY_TOL))
{
  return (!(fuzzyLessThan(v1, v2, prec) || fuzzyGreaterThan(v1, v2, prec)));
}

template <typename T>
bool fuzzyNotEqual(T v1, T v2, T prec = static_cast<T>(FUZZY_TOL))
{
  return (!(fuzzyEqual(v1, v2, prec)));
}

template <typename T>
bool fuzzyLessThanEq(T v1, T v2, T prec = static_cast<T>(FUZZY_TOL))
{
  return (!fuzzyGreaterThan(v1, v2, prec));
}

template <typename T>
bool fuzzyGreaterThanEq(T v1, T v2, T prec = static_cast<T>(FUZZY_TOL))
{
  return (!lt(v1, v2, prec));
}

template <typename T>
T niggliSign(T v)
{
  // consider 0 to be positive
  return (v >= static_cast<T>(0.)) ? static_cast<T>(1.0) : static_cast<T>(-1.0);
}

template <typename T>
T niggliRound(T v, T dec)
{
  const T shift = std::pow(10.0, dec);
  const T shifted = v * shift;
  return std::floor(shifted + 0.5) / shift;
}

// The distance in Angstrom within which filling from symmetry takes two atoms
// to be the same one, as Fill Unit Cell does.
constexpr double fillTolerance = 0.25;

// Add the atoms generated by the space group with this Hall number or, if it
// is 0, by the stored operations. False if the latter cannot be parsed.
bool applySymmetry(Molecule& molecule, unsigned short hallNumber)
{
  if (hallNumber != 0) {
    SpaceGroups::fillUnitCell(molecule, hallNumber, fillTolerance, true, false);
    return true;
  }
  return SpaceGroups::fillUnitCellFromOperations(
    molecule, SpaceGroups::storedOperations(molecule), fillTolerance, true,
    false);
}

// Replace a known space group with P1, after adding the atoms it generates. An
// international number alone does not say which operations to use, so it is
// left as it is.
void fillCellAsP1(Molecule& molecule)
{
  // P1 has nothing to add by itself, so only stored operations count then.
  const unsigned short hall =
    molecule.hallNumber() > 1 ? molecule.hallNumber() : 0;
  if (hall == 0 && SpaceGroups::storedOperations(molecule).empty())
    return;
  if (!applySymmetry(molecule, hall))
    return;
  molecule.setHallNumber(1);
}
} // namespace

bool CrystalTools::niggliReduce(Molecule& molecule, Options opts)
{
  if (!molecule.unitCell())
    return false;

  UnitCell& cell = *molecule.unitCell();

  // Maximum number of iterations
  const unsigned int maxIterations = 1000;

  // Get cell parameters in storage units, convert deg->rad
  Real a = cell.a();
  Real b = cell.b();
  Real c = cell.c();
  Real alpha = cell.alpha();
  Real beta = cell.beta();
  Real gamma = cell.gamma();

  // Compute characteristic (step 0)
  Real A = a * a;
  Real B = b * b;
  Real C = c * c;
  Real xi = 2 * b * c * std::cos(alpha);
  Real eta = 2 * a * c * std::cos(beta);
  Real zeta = 2 * a * b * std::cos(gamma);

  // Return value.
  bool ret = false;

  // Comparison tolerance.
  Real tol = FUZZY_TOL * std::pow(a * b * c, static_cast<Real>(1.0 / 3.0));

  // Initialize change of basis matrices:
  //
  // Although the reduction algorithm produces quantities directly
  // relatable to a,b,c,alpha,beta,gamma, we will calculate a change
  // of basis matrix to use instead, and discard A, B, C, xi, eta,
  // zeta. By multiplying the change of basis matrix against the
  // current cell matrix, we avoid the problem of handling the
  // orientation matrix already present in the cell. The inverse of
  // this matrix can also be used later to convert the atomic
  // positions.

  // tmpMat is used to build other matrices
  Matrix3 tmpMat;

  // Cache static matrices:

  // Swap x, y (Used in Step 1). Negatives ensure proper sign of final
  // determinant.
  tmpMat << 0, -1, 0, -1, 0, 0, 0, 0, -1;
  const Matrix3 C1(tmpMat);
  // Swap y, z (Used in Step 2). Negatives ensure proper sign of final
  // determinant
  tmpMat << -1, 0, 0, 0, 0, -1, 0, -1, 0;
  const Matrix3 C2(tmpMat);
  // For step 8:
  tmpMat << 1, 0, 1, 0, 1, 1, 0, 0, 1;
  const Matrix3 C8(tmpMat);

  // initial change of basis matrix
  tmpMat << 1, 0, 0, 0, 1, 0, 0, 0, 1;
  Matrix3 cob(tmpMat);

// Enable debugging output here:
/*
#define NIGGLI_DEBUG(step) \
 std::cout << iter << " " << step << " " << A << " " << B << " " << C \
           << " " << xi << " " << eta << " " << zeta << std::endl;
*/
#define NIGGLI_DEBUG(step)

  // Allow Argument Dependent Lookup for swap
  using std::swap;

  // Perform iterative reduction:
  unsigned int iter;
  for (iter = 0; iter < maxIterations; ++iter) {
    // Step 1:
    if (fuzzyGreaterThan(A, B, tol) ||
        (fuzzyEqual(A, B, tol) &&
         fuzzyGreaterThan(std::fabs(xi), std::fabs(eta), tol))) {
      cob *= C1;
      swap(A, B);
      swap(xi, eta);
      NIGGLI_DEBUG(1);
    }

    // Step 2:
    if (fuzzyGreaterThan(B, C, tol) ||
        (fuzzyEqual(B, C, tol) &&
         fuzzyGreaterThan(std::fabs(eta), std::fabs(zeta), tol))) {
      cob *= C2;
      swap(B, C);
      swap(eta, zeta);
      NIGGLI_DEBUG(2);
      continue;
    }

    // Step 3:
    // Use exact comparisons in steps 3 and 4.
    if (xi * eta * zeta > 0) {
      // Update change of basis matrix:
      tmpMat << niggliSign(xi), 0, 0, 0, niggliSign(eta), 0, 0, 0,
        niggliSign(zeta);
      cob *= tmpMat;

      // Update characteristic
      xi = std::fabs(xi);
      eta = std::fabs(eta);
      zeta = std::fabs(zeta);
      NIGGLI_DEBUG(3);
      ++iter;
    }

    // Step 4:
    // Use exact comparisons for steps 3 and 4
    else { // either step 3 or 4 should run
      // Update change of basis matrix:
      Real* p = nullptr;
      Real i = 1;
      Real j = 1;
      Real k = 1;
      if (xi > 0) {
        i = -1;
      } else if (!(xi < 0)) {
        p = &i;
      }
      if (eta > 0) {
        j = -1;
      } else if (!(eta < 0)) {
        p = &j;
      }
      if (zeta > 0) {
        k = -1;
      } else if (!(zeta < 0)) {
        p = &k;
      }
      if (i * j * k < 0) {
        if (!p) {
          // This was originally an error message displayed in a dialog:
          // Niggli-reduction failed. The input structure's lattice is confusing
          // the Niggli-reduction algorithm. Try making a small perturbation
          // (approx. 2 orders of magnitude smaller than the tolerance) to the
          // input lattices and try again.
          return false;
        }
        *p = -1;
      }
      tmpMat << i, 0, 0, 0, j, 0, 0, 0, k;
      cob *= tmpMat;

      // Update characteristic
      xi = -std::fabs(xi);
      eta = -std::fabs(eta);
      zeta = -std::fabs(zeta);
      NIGGLI_DEBUG(4);
      ++iter;
    }

    // Step 5:
    if (fuzzyGreaterThan(std::fabs(xi), B, tol) ||
        (fuzzyEqual(xi, B, tol) && fuzzyLessThan(2 * eta, zeta, tol)) ||
        (fuzzyEqual(xi, -B, tol) && fuzzyLessThan(zeta, Real(0), tol))) {
      Real signXi = niggliSign(xi);
      // Update change of basis matrix:
      tmpMat << 1, 0, 0, 0, 1, -signXi, 0, 0, 1;
      cob *= tmpMat;

      // Update characteristic
      C = B + C - xi * signXi;
      eta = eta - zeta * signXi;
      xi = xi - 2 * B * signXi;
      NIGGLI_DEBUG(5);
      continue;
    }

    // Step 6:
    if (fuzzyGreaterThan(std::fabs(eta), A, tol) ||
        (fuzzyEqual(eta, A, tol) && fuzzyLessThan(2 * xi, zeta, tol)) ||
        (fuzzyEqual(eta, -A, tol) && fuzzyLessThan(zeta, Real(0), tol))) {
      Real signEta = niggliSign(eta);
      // Update change of basis matrix:
      tmpMat << 1, 0, -signEta, 0, 1, 0, 0, 0, 1;
      cob *= tmpMat;

      // Update characteristic
      C = A + C - eta * signEta;
      xi = xi - zeta * signEta;
      eta = eta - 2 * A * signEta;
      NIGGLI_DEBUG(6);
      continue;
    }

    // Step 7:
    if (fuzzyGreaterThan(std::fabs(zeta), A, tol) ||
        (fuzzyEqual(zeta, A, tol) && fuzzyLessThan(2 * xi, eta, tol)) ||
        (fuzzyEqual(zeta, -A, tol) && fuzzyLessThan(eta, Real(0), tol))) {
      Real signZeta = niggliSign(zeta);
      // Update change of basis matrix:
      tmpMat << 1, -signZeta, 0, 0, 1, 0, 0, 0, 1;
      cob *= tmpMat;

      // Update characteristic
      B = A + B - zeta * signZeta;
      xi = xi - eta * signZeta;
      zeta = zeta - 2 * A * signZeta;
      NIGGLI_DEBUG(7);
      continue;
    }

    // Step 8:
    Real sumAllButC = A + B + xi + eta + zeta;
    if (fuzzyLessThan(sumAllButC, Real(0), tol) ||
        (fuzzyEqual(sumAllButC, Real(0), tol) &&
         fuzzyGreaterThan(2 * (A + eta) + zeta, Real(0), tol))) {
      // Update change of basis matrix:
      cob *= C8;

      // Update characteristic
      C = sumAllButC + C;
      xi = 2 * B + xi + zeta;
      eta = 2 * A + eta + zeta;
      NIGGLI_DEBUG(8);
      continue;
    }

    // Done!
    ret = true;
    break;
  }

  // No change
  if (iter == 0)
    return true;

  // Iteration limit exceeded:
  if (!ret)
    return false;

  // The symmetry operations are written for the old axes, so they cannot be
  // kept if the axes change. Use them first, or atoms that are still missing
  // from the cell could not be added any more.
  if (!cob.isIdentity())
    fillCellAsP1(molecule);

  // Update atoms if needed
  if (opts & TransformAtoms) {
    // Get fractional coordinates
    Array<Vector3> fcoords;
    if (!fractionalCoordinates(molecule, fcoords))
      return false;

    // fix coordinates with COB matrix:
    const Matrix3 invCob(cob.inverse());
    for (auto& fcoord : fcoords) {
      fcoord = invCob * fcoord;
    }

    // Update cell
    cell.setCellMatrix(cell.cellMatrix() * cob);

    // Reapply the fractional coordinates
    setFractionalCoordinates(molecule, fcoords);
  } else {
    // just update the matrix:
    cell.setCellMatrix(cell.cellMatrix() * cob);
  }
  return true;
}

bool CrystalTools::isNiggliReduced(const Molecule& molecule)
{
  if (!molecule.unitCell())
    return false;

  const UnitCell& cell = *molecule.unitCell();

  const Real a = cell.a();
  const Real b = cell.b();
  const Real c = cell.c();
  const Real alpha = cell.alpha();
  const Real beta = cell.beta();
  const Real gamma = cell.gamma();

  const Real A = a * a;
  const Real B = b * b;
  const Real C = c * c;
  const Real xi = static_cast<Real>(2) * b * c * std::cos(alpha);
  const Real eta = static_cast<Real>(2) * a * c * std::cos(beta);
  const Real zeta = static_cast<Real>(2) * a * b * std::cos(gamma);

  const Real tol = FUZZY_TOL * ((a + b + c) * static_cast<Real>(1. / 3.));

  // First check the Buerger conditions. Taken from: Gruber B.. Acta
  // Cryst. A. 1973;29(4):433-440. Available at:
  // http://scripts.iucr.org/cgi-bin/paper?S0567739473001063
  // [Accessed December 15, 2010].
  if (fuzzyGreaterThan(A, B, tol) || fuzzyGreaterThan(B, C, tol))
    return false;

  if (fuzzyEqual(A, B, tol) &&
      fuzzyGreaterThan(std::fabs(xi), std::fabs(eta), tol)) {
    return false;
  }

  if (fuzzyEqual(B, C, tol) &&
      fuzzyGreaterThan(std::fabs(eta), std::fabs(zeta), tol)) {
    return false;
  }

  if (!(fuzzyGreaterThan(xi, static_cast<Real>(0.0), tol) &&
        fuzzyGreaterThan(eta, static_cast<Real>(0.0), tol) &&
        fuzzyGreaterThan(zeta, static_cast<Real>(0.0), tol)) &&
      !(fuzzyLessThanEq(xi, static_cast<Real>(0.0), tol) &&
        fuzzyLessThanEq(eta, static_cast<Real>(0.0), tol) &&
        fuzzyLessThanEq(zeta, static_cast<Real>(0.0), tol))) {
    return false;
  }

  // Main conditions: |xi| <= B, |eta| <= A, |zeta| <= A.
  if (fuzzyGreaterThan(std::fabs(xi), B, tol) ||
      fuzzyGreaterThan(std::fabs(eta), A, tol) ||
      fuzzyGreaterThan(std::fabs(zeta), A, tol)) {
    return false;
  }

  // Check against Niggli conditions (taken from Gruber 1973). The
  // logic of the second comparison is reversed from the paper to
  // simplify the algorithm.
  if (fuzzyEqual(xi, B, tol) &&
      fuzzyGreaterThan(zeta, static_cast<Real>(2) * eta, tol)) {
    return false;
  }
  if (fuzzyEqual(eta, A, tol) &&
      fuzzyGreaterThan(zeta, static_cast<Real>(2) * xi, tol)) {
    return false;
  }
  if (fuzzyEqual(zeta, A, tol) &&
      fuzzyGreaterThan(eta, static_cast<Real>(2) * xi, tol)) {
    return false;
  }
  if (fuzzyEqual(xi, -B, tol) &&
      fuzzyNotEqual(zeta, static_cast<Real>(0), tol)) {
    return false;
  }
  if (fuzzyEqual(eta, -A, tol) &&
      fuzzyNotEqual(zeta, static_cast<Real>(0), tol)) {
    return false;
  }
  if (fuzzyEqual(zeta, -A, tol) &&
      fuzzyNotEqual(eta, static_cast<Real>(0), tol)) {
    return false;
  }
  if (fuzzyEqual(xi + eta + zeta + A + B, static_cast<Real>(0), tol) &&
      fuzzyGreaterThan(static_cast<Real>(2) * (A + eta) + zeta,
                       static_cast<Real>(0), tol)) {
    return false;
  }

  // all good!
  return true;
}

namespace {

// Added to the sum of two covalent radii, in Angstrom, to get the longest bond.
constexpr double bondTolerance = 0.45;

// Mirrors the elements that Molecule::perceiveBondsSimple() refuses to bond.
bool isNobleGas(unsigned char atomicNumber)
{
  switch (atomicNumber) {
    case 2:  // He
    case 10: // Ne
    case 18: // Ar
    case 36: // Kr
      return true;
    default:
      return false;
  }
}

using PeriodicBondKey = std::tuple<Index, Index, int, int, int>;

// Orders the two ends of a periodic bond so that it gets the same key whichever
// atom it was discovered from: (i, j, offset) and (j, i, -offset) are one bond.
PeriodicBondKey periodicBondKey(Index atom1, Index atom2,
                                const Vector3i& offset)
{
  const PeriodicBondKey forward(atom1, atom2, offset.x(), offset.y(),
                                offset.z());
  const PeriodicBondKey reverse(atom2, atom1, -offset.x(), -offset.y(),
                                -offset.z());
  return forward < reverse ? forward : reverse;
}

// The radius used to perceive bonds, matching Molecule::perceiveBondsSimple().
double bondingRadius(unsigned char atomicNumber)
{
  const double radius = Elements::radiusCovalent(atomicNumber);
  return radius > 0.0 ? radius : 2.0;
}

// The lattice offset for the second atom of a bond the molecule already has,
// @a delta being its fractional position from the first. Only a bond too long
// to be a bond at all is moved to another image: in a cell whose shortest axis
// is under twice a bond length (rutile's c axis) an ordinary bond can reach
// past the half-cell mark, to an image it was never bonded to.
Vector3i bondImageOffset(const UnitCell& cell, const Vector3& delta,
                         double cutoff)
{
  if (!(cell.toCartesian(delta).norm() > cutoff))
    return Vector3i(0, 0, 0);
  return Vector3i(-static_cast<int>(std::lround(delta.x())),
                  -static_cast<int>(std::lround(delta.y())),
                  -static_cast<int>(std::lround(delta.z())));
}

// Bonds shorter than this are coincident atoms, as for perceiveBondsSimple().
constexpr double minBondDistance = 0.45;

// Whether two atoms this far apart are bonded.
bool canBond(const Molecule& molecule, Index i, Index j, double distanceSq,
             double cutoff)
{
  const unsigned char element1 = molecule.atomicNumber(i);
  const unsigned char element2 = molecule.atomicNumber(j);
  if (isNobleGas(element1) || isNobleGas(element2) ||
      (element1 == 1 && element2 == 1))
    return false;
  // Alternative disorder sites are never bonded to each other.
  if (molecule.areDisorderAlternatives(i, j))
    return false;
  return !(distanceSq >= cutoff * cutoff ||
           distanceSq <= minBondDistance * minBondDistance);
}

} // namespace

Array<CrystalTools::PeriodicBond> CrystalTools::perceivePeriodicBonds(
  const Molecule& molecule, double tolerance, bool insideCell)
{
  Array<PeriodicBond> bonds;

  const Array<std::pair<Index, Index>>& bondPairs = molecule.bondPairs();
  const Array<unsigned char>& bondOrders = molecule.bondOrders();
  const Index numAtoms = molecule.atomCount();

  bonds.reserve(bondPairs.size());
  for (Index i = 0; i < bondPairs.size(); ++i) {
    bonds.push_back(PeriodicBond{ bondPairs[i].first, bondPairs[i].second,
                                  Vector3i(0, 0, 0), bondOrders[i], false });
  }

  // Nothing is periodic without a cell, and nothing can be perceived without
  // coordinates. Either way the molecule's own bonds are the whole answer.
  // A single atom still bonds to its own images.
  const UnitCell* cell = molecule.unitCell();
  if (!cell || numAtoms == 0 || molecule.atomPositions3d().size() != numAtoms)
    return bonds;

  const Array<Vector3>& positions = molecule.atomPositions3d();
  std::vector<Vector3> frac(numAtoms);
  for (Index i = 0; i < numAtoms; ++i)
    frac[i] = cell->toFractional(positions[i]);

  std::vector<double> radii(numAtoms);
  double maxRadius = 0.0;
  for (Index i = 0; i < numAtoms; ++i) {
    radii[i] = bondingRadius(molecule.atomicNumber(i));
    maxRadius = std::max(maxRadius, radii[i]);
  }
  const double maxDistance = 2.0 * maxRadius + tolerance;

  // Re-point the existing bonds that were stored stretched right across the
  // cell, so they become the short bonds they really are.
  std::set<PeriodicBondKey> seen;
  for (auto& bond : bonds) {
    const double cutoff = radii[bond.atom1] + radii[bond.atom2] + tolerance;
    bond.offset =
      bondImageOffset(*cell, frac[bond.atom2] - frac[bond.atom1], cutoff);
    seen.insert(periodicBondKey(bond.atom1, bond.atom2, bond.offset));
  }
  const Vector3 aVec = cell->aVector();
  const Vector3 bVec = cell->bVector();
  const Vector3 cVec = cell->cVector();
  const double volume = std::abs(aVec.dot(bVec.cross(cVec)));
  if (volume <= 0.0)
    return bonds; // A degenerate cell has no meaningful periodic neighbors.

  // Perpendicular width of the cell along each axis - the distance between the
  // two faces, which is what actually limits how far a bond can reach, not the
  // lattice vector lengths.
  const Vector3 widths(volume / bVec.cross(cVec).norm(),
                       volume / cVec.cross(aVec).norm(),
                       volume / aVec.cross(bVec).norm());

  // A cell thinner than the bonding cutoff needs images beyond its immediate
  // neighbors. The cap keeps a near-degenerate cell from generating an
  // unbounded number of images.
  constexpr int maxDepth = 5;
  std::array<int, 3> depth;
  for (int i = 0; i < 3; ++i) {
    depth[i] = static_cast<int>(std::ceil(maxDistance / widths[i]));
    depth[i] = std::max(1, std::min(depth[i], maxDepth));
  }

  // Files can place atoms outside the cell. Search with every atom moved into
  // it, or the neighbors of those atoms are missed, and correct the offsets.
  Array<Vector3> searchPositions(positions);
  std::vector<Vector3i> wraps(numAtoms, Vector3i(0, 0, 0));
  for (Index i = 0; i < numAtoms; ++i) {
    const Vector3 whole = frac[i].array().floor();
    // also false for NaN
    if (!(whole.cwiseAbs().maxCoeff() < 1.0e6) || whole.isZero(0.0))
      continue;
    wraps[i] = whole.cast<int>();
    frac[i] -= whole;
    searchPositions[i] = cell->toCartesian(frac[i]);
  }

  // Build the shell of periodic images surrounding the cell, keeping only those
  // close enough to bond with something inside it.
  std::vector<std::pair<Index, Vector3i>> images;
  for (int oa = -depth[0]; oa <= depth[0]; ++oa) {
    for (int ob = -depth[1]; ob <= depth[1]; ++ob) {
      for (int oc = -depth[2]; oc <= depth[2]; ++oc) {
        if (oa == 0 && ob == 0 && oc == 0)
          continue;
        const Vector3 shift = oa * aVec + ob * bVec + oc * cVec;
        const Vector3 offsetFrac(oa, ob, oc);
        for (Index j = 0; j < numAtoms; ++j) {
          const Vector3 imageFrac = frac[j] + offsetFrac;
          bool reachable = true;
          for (int k = 0; k < 3; ++k) {
            // How far the image sticks out past the cell along this axis.
            const double overshoot =
              std::max(0.0, std::max(-imageFrac[k], imageFrac[k] - 1.0));
            if (overshoot * widths[k] > maxDistance) {
              reachable = false;
              break;
            }
          }
          if (!reachable)
            continue;
          searchPositions.push_back(searchPositions[j] + shift);
          images.emplace_back(j, Vector3i(oa, ob, oc));
        }
      }
    }
  }

  const NeighborPerceiver perceiver(searchPositions,
                                    static_cast<float>(maxDistance));
  Array<Index> neighbors;
  for (Index i = 0; i < numAtoms; ++i) {
    if (isNobleGas(molecule.atomicNumber(i)))
      continue;
    perceiver.getNeighborsInclusiveInPlace(neighbors, searchPositions[i]);
    for (Index n : neighbors) {
      if (n == i)
        continue;
      const bool isImage = n >= numAtoms;
      const Index j = isImage ? images[n - numAtoms].first : n;
      Vector3i offset = wraps[i] - wraps[j];
      if (isImage)
        offset += images[n - numAtoms].second;
      // A pair with no offset is the molecule's own business unless the caller
      // asked for it.
      if (!insideCell && offset.isZero())
        continue;
      const double cutoff = radii[i] + radii[j] + tolerance;
      const double distanceSq =
        (searchPositions[n] - searchPositions[i]).squaredNorm();
      if (!canBond(molecule, i, j, distanceSq, cutoff))
        continue;

      // Each bond is found twice, once from either end.
      if (!seen.insert(periodicBondKey(i, j, offset)).second)
        continue;

      bonds.push_back(PeriodicBond{ i, j, offset, 1, true });
    }
  }

  return bonds;
}

bool CrystalTools::buildSupercell(Molecule& molecule, unsigned int a,
                                  unsigned int b, unsigned int c, Options opts)
{
  // Just a check. Hopefully this won't happen
  if (a == 0 || b == 0 || c == 0) {
    std::cerr << "Warning: in buildSupercell(), a, b, or c were set to zero."
              << "This function will not proceed. Returning false.";
    return false;
  }

  return buildSupercell(
    molecule, Vector3(0.0, 0.0, 0.0),
    Vector3(static_cast<Real>(a), static_cast<Real>(b), static_cast<Real>(c)),
    opts);
}

namespace {

// A fractional coordinate this close to a limit or a face counts as on it.
constexpr Real packingTolerance = 1e-5;

// True if every limit of a range is a whole number of cells.
bool hasIntegerLimits(const Vector3& rangeMin, const Vector3& rangeMax)
{
  for (int i = 0; i < 3; ++i) {
    // false for NaN
    if (!(std::abs(rangeMin[i] - std::round(rangeMin[i])) <= packingTolerance &&
          std::abs(rangeMax[i] - std::round(rangeMax[i])) <= packingTolerance))
      return false;
  }
  return true;
}

// Bins atom positions so that duplicate-position lookups stay linear in the
// number of atoms rather than quadratic. The bin size is twice the tolerance,
// so any duplicate is guaranteed to lie in one of the 27 neighboring bins.
class PositionGrid
{
public:
  PositionGrid(double tolerance) : m_tol(tolerance), m_invBin(0.5 / tolerance)
  {
  }

  void insert(const Vector3& pos, Index index)
  {
    m_bins[key(pos)].emplace_back(pos, index);
  }

  // Returns true and sets @a index if an atom within the tolerance of @a pos
  // satisfies @a accept (called with the atom's index). Every candidate in
  // range is examined, so an unacceptable atom does not hide a later one.
  template <typename Predicate>
  bool find(const Vector3& pos, Index& index, Predicate accept) const
  {
    const std::array<std::int64_t, 3> k = key(pos);
    for (std::int64_t i = -1; i <= 1; ++i) {
      for (std::int64_t j = -1; j <= 1; ++j) {
        for (std::int64_t l = -1; l <= 1; ++l) {
          auto bin = m_bins.find(
            std::array<std::int64_t, 3>{ k[0] + i, k[1] + j, k[2] + l });
          if (bin == m_bins.end())
            continue;
          for (const auto& entry : bin->second) {
            if ((entry.first - pos).norm() < m_tol && accept(entry.second)) {
              index = entry.second;
              return true;
            }
          }
        }
      }
    }
    return false;
  }

private:
  struct KeyHash
  {
    std::size_t operator()(const std::array<std::int64_t, 3>& k) const
    {
      // Mix the three bin coordinates; the constants are the usual odd
      // multipliers used to spread integer triples over the hash space.
      // Multiply as unsigned: binIndex() clamps to +/-1e15, and that times
      // these constants overflows a signed 64-bit integer (undefined
      // behavior). Unsigned arithmetic wraps, which is all a hash needs.
      return (static_cast<std::size_t>(k[0]) * 73856093u) ^
             (static_cast<std::size_t>(k[1]) * 19349663u) ^
             (static_cast<std::size_t>(k[2]) * 83492791u);
    }
  };

  // Bin index along one axis. Casting a NaN, or a double beyond the range of
  // the bin type, is undefined behavior, so map NaN to bin 0 and clamp the
  // rest. The bins are 64-bit because long is only 32 bits on Windows, where
  // the clamp would not keep the cast in range. This only merges absurdly
  // distant coordinates into the outermost bins; find() still compares the
  // real distances, so the results stay correct.
  std::int64_t binIndex(double x) const
  {
    double v = std::floor(x * m_invBin);
    if (!std::isfinite(v))
      v = 0.0;
    v = std::clamp(v, -1e15, 1e15);
    return static_cast<std::int64_t>(v);
  }

  std::array<std::int64_t, 3> key(const Vector3& pos) const
  {
    return std::array<std::int64_t, 3>{ binIndex(pos.x()), binIndex(pos.y()),
                                        binIndex(pos.z()) };
  }

  double m_tol;
  double m_invBin;
  std::unordered_map<std::array<std::int64_t, 3>,
                     std::vector<std::pair<Vector3, Index>>, KeyHash>
    m_bins;
};

// Turn the cell into a supercell of @a size cells along each axis.
void enlargeCell(Molecule& molecule, const Vector3& size)
{
  UnitCell& cell = *molecule.unitCell();
  cell.setAVector(cell.aVector() * size[0]);
  cell.setBVector(cell.bVector() * size[1]);
  cell.setCVector(cell.cVector() * size[2]);

  // The symmetry of one cell does not hold for a cell made of several.
  const bool enlarged = (size.array() > 1.5).any();
  const bool hasSymmetry =
    molecule.hallNumber() > 1 ||
    molecule.hasData(SpaceGroups::operationsKey()) ||
    molecule.hasData(SpaceGroups::internationalNumberKey());
  if (enlarged && hasSymmetry)
    molecule.setHallNumber(1);
}

} // namespace

bool CrystalTools::makesSupercell(const Vector3& rangeMin,
                                  const Vector3& rangeMax, PackingMode mode)
{
  return (mode == PackingMode::Atoms ||
          mode == PackingMode::MoleculesCentroid) &&
         hasIntegerLimits(rangeMin, rangeMax);
}

bool CrystalTools::buildSupercell(Molecule& molecule, const Vector3& rangeMin,
                                  const Vector3& rangeMax, Options opts)
{
  if (!molecule.unitCell())
    return false;

  // An empty (or inverted) range along any axis would produce no atoms at all.
  for (int i = 0; i < 3; ++i) {
    if (rangeMax[i] <= rangeMin[i]) {
      std::cerr << "Warning: in buildSupercell(), the range along axis " << i
                << " is empty. This function will not proceed. "
                << "Returning false.";
      return false;
    }
  }

  // Files can give fewer positions than atoms.
  if (molecule.atomPositions3d().size() != molecule.atomCount()) {
    std::cerr << "Warning: in buildSupercell(), some atoms have no position. "
              << "Returning false.";
    return false;
  }

  // A non-finite range, cell or atom position has no meaningful supercell,
  // and would feed NaN into the integer conversions below. Leave the molecule
  // alone.
  bool finite = rangeMin.allFinite() && rangeMax.allFinite() &&
                molecule.unitCell()->cellMatrix().allFinite();
  for (Index i = 0; finite && i < molecule.atomCount(); ++i)
    finite = molecule.atomPosition3d(i).allFinite();
  if (!finite) {
    std::cerr << "Warning: in buildSupercell(), the range, unit cell or an "
              << "atom position is not finite. Returning false.";
    return false;
  }

  // Tolerance used when deciding whether an atom sits on a range boundary.
  const Real fracTol = packingTolerance;

  // A range with non-integer limits cannot describe a lattice, so in that case
  // the unit cell is left alone and the copies simply extend beyond it - the
  // usual crystal packing view. Integer limits give a true supercell.
  const bool isSupercell = hasIntegerLimits(rangeMin, rangeMax);

  // Get the old vectors
  const Vector3 oldA = molecule.unitCell()->aVector();
  const Vector3 oldB = molecule.unitCell()->bVector();
  const Vector3 oldC = molecule.unitCell()->cVector();

  // archive the old bond pairs and orders
  const Array<std::pair<Index, Index>> bondPairs = molecule.bondPairs();
  const Array<unsigned char> bondOrders = molecule.bondOrders();

  // Work out the periodic connectivity now, while the molecule is still just
  // the one cell. Bonds crossing a boundary are missing from the molecule, so
  // without this the copies show every molecule cut at each subcell face.
  const bool usePeriodicBonds = (opts & PerceivePeriodicBonds) != 0;
  const Array<PeriodicBond> periodicBonds =
    usePeriodicBonds ? perceivePeriodicBonds(molecule) : Array<PeriodicBond>();

  const Index numAtoms = molecule.atomCount();
  const Array<Vector3> atoms = molecule.atomPositions3d();
  const Array<unsigned char> atomicNums = molecule.atomicNumbers();
  const bool hasDisorder = !molecule.disorderGroups().empty();
  // A copy joins the layer of the atom it copies, which only
  // matters once there are layers beyond the first (e.g. disorder groups)
  std::vector<size_t> sourceLayers;
  if (molecule.layer().maxLayer() > 0) {
    sourceLayers.reserve(numAtoms);
    for (Index i = 0; i < numAtoms; ++i)
      sourceLayers.push_back(molecule.layer().getLayerID(i));
  }

  // Fractional coordinates of the original atoms, used to decide which
  // translations of each atom land inside the requested range.
  std::vector<Vector3> fracCoords(numAtoms);
  for (Index i = 0; i < numAtoms; ++i)
    fracCoords[i] = molecule.unitCell()->toFractional(atoms.at(i));

  // The translations that could contribute anything at all. A supercell uses
  // the half-open range [min, max) so that 0 -> 2 gives exactly two cells,
  // matching the integer form of this function. A packing view uses the closed
  // range [min, max] so that the atoms on both bounding faces are shown.
  std::array<long, 3> tMin, tMax;
  for (int i = 0; i < 3; ++i) {
    if (isSupercell) {
      // rangeMin becomes the new origin, and it is a lattice vector, so a
      // supercell depends only on its size. Starting at zero keeps every
      // original atom where it is.
      tMin[i] = 0;
      tMax[i] = std::lround(rangeMax[i]) - std::lround(rangeMin[i]) - 1;
    } else {
      // An atom's fractional coordinate is f + n, and f may itself lie outside
      // [0, 1), so widen the translation window by the span of f.
      Real fMin = 0.0;
      Real fMax = 0.0;
      for (Index j = 0; j < numAtoms; ++j) {
        fMin = std::min(fMin, fracCoords[j][i]);
        fMax = std::max(fMax, fracCoords[j][i]);
      }
      tMin[i] = static_cast<long>(std::floor(rangeMin[i] - fMax - fracTol));
      tMax[i] = static_cast<long>(std::ceil(rangeMax[i] - fMin + fracTol));
    }
  }

  // True if a fractional coordinate lies inside the closed packing range.
  auto axisInRange = [&](int axis, Real frac) {
    return frac >= rangeMin[axis] - fracTol && frac <= rangeMax[axis] + fracTol;
  };
  auto inRange = [&](const Vector3& frac) {
    return axisInRange(0, frac[0]) && axisInRange(1, frac[1]) &&
           axisInRange(2, frac[2]);
  };

  // The original atoms are the copies at translation (0, 0, 0). A packing view
  // drops those outside the range.
  std::vector<bool> removeOriginal(numAtoms, false);
  if (!isSupercell) {
    for (Index i = 0; i < numAtoms; ++i)
      removeOriginal[i] = !inRange(fracCoords[i]);
  }
  const bool removeAny = std::find(removeOriginal.begin(), removeOriginal.end(),
                                   true) != removeOriginal.end();

  // Leave the molecule alone if no copy of any atom falls inside the range.
  // The axes are independent, so look for a translation along each in turn.
  if (removeAny) {
    auto hasCopy = [&](const Vector3& frac) {
      for (int k = 0; k < 3; ++k) {
        bool found = false;
        for (long t = tMin[k]; t <= tMax[k] && !found; ++t)
          found = axisInRange(k, frac[k] + static_cast<Real>(t));
        if (!found)
          return false;
      }
      return true;
    };
    if (std::none_of(fracCoords.begin(), fracCoords.end(), hasCopy)) {
      std::cerr << "Warning: in buildSupercell(), no atoms fall inside the "
                << "range. Returning false.";
      return false;
    }
  }

  // The molecule's own bonds come first in the periodic list, in molecule bond
  // order. Any of them that turned out to cross a boundary will be added again
  // pointing at the right image, so drop the stale stretched one first.
  // Descending order keeps the remaining bond indices valid.
  if (usePeriodicBonds) {
    for (Index i = bondPairs.size(); i > 0; --i) {
      if (!periodicBonds[i - 1].offset.isZero())
        molecule.removeBond(i - 1);
    }
  }

  // Remove atoms before adding the copies, while the molecule is small. The
  // copies are then made from the unmodified molecule.
  std::unique_ptr<const Molecule> unmodified;
  if (removeAny) {
    unmodified = std::make_unique<const Molecule>(molecule);
    removeAtomsKeepingOrder(molecule, removeOriginal);
  }
  const Molecule& source = unmodified ? *unmodified : molecule;

  // Duplicate positions are possible: translational copies at fractional ~1.0
  // overlap with the next subcell's ~0.0.
  const double dupTol = 0.01;
  PositionGrid grid(dupTol);
  for (Index i = 0; i < molecule.atomCount(); ++i)
    grid.insert(molecule.atomPosition3d(i), i);

  // For every translation, map each original atom onto the atom it became, so
  // the bonds can be copied even where duplicates were skipped. Absent atoms
  // (outside the range) are marked with the sentinel MaxIndex.
  std::vector<std::vector<Index>> indexMap;
  indexMap.reserve(
    static_cast<std::size_t>((tMax[0] - tMin[0] + 1) * (tMax[1] - tMin[1] + 1) *
                             (tMax[2] - tMin[2] + 1)));

  for (long ind_a = tMin[0]; ind_a <= tMax[0]; ++ind_a) {
    for (long ind_b = tMin[1]; ind_b <= tMax[1]; ++ind_b) {
      for (long ind_c = tMin[2]; ind_c <= tMax[2]; ++ind_c) {
        const Vector3 translation(static_cast<Real>(ind_a),
                                  static_cast<Real>(ind_b),
                                  static_cast<Real>(ind_c));
        const Vector3 displacement = ind_a * oldA + ind_b * oldB + ind_c * oldC;

        indexMap.emplace_back(numAtoms, MaxIndex);
        std::vector<Index>& copyMap = indexMap.back();

        for (Index i = 0; i < numAtoms; ++i) {
          if (!isSupercell && !inRange(fracCoords[i] + translation))
            continue;

          const Vector3 newPos = atoms.at(i) + displacement;
          Index existingIdx = MaxIndex;
          // Coincident atoms with different disorder labels are different
          // sites (substitutional disorder), so only merge matching labels.
          const std::string assembly = source.disorderAssembly(i);
          const std::string group = source.disorderGroup(i);
          auto sameLabels = [&](Index idx) {
            return !hasDisorder ||
                   (molecule.disorderAssembly(idx) == assembly &&
                    molecule.disorderGroup(idx) == group);
          };
          if (grid.find(newPos, existingIdx, sameLabels)) {
            copyMap[i] = existingIdx;
          } else {
            Atom newAtom = molecule.addAtom(atomicNums.at(i));
            newAtom.setPosition3d(newPos);
            molecule.copySiteProperties(newAtom.index(), source, i);
            if (i < sourceLayers.size() && sourceLayers[i] != MaxIndex)
              molecule.layer().addAtom(sourceLayers[i], newAtom.index());
            copyMap[i] = newAtom.index();
            grid.insert(newPos, newAtom.index());
          }
        }
      }
    }
  }

  // Now add the bonds using the index map
  if (usePeriodicBonds) {
    const long spanB = tMax[1] - tMin[1] + 1;
    const long spanC = tMax[2] - tMin[2] + 1;
    // The copy that a given translation produced, or null if that translation
    // lies outside the requested range.
    auto copyAt = [&](long ta, long tb, long tc) -> const std::vector<Index>* {
      if (ta < tMin[0] || ta > tMax[0] || tb < tMin[1] || tb > tMax[1] ||
          tc < tMin[2] || tc > tMax[2]) {
        return nullptr;
      }
      return &indexMap[static_cast<std::size_t>(
        ((ta - tMin[0]) * spanB + (tb - tMin[1])) * spanC + (tc - tMin[2]))];
    };

    for (long ta = tMin[0]; ta <= tMax[0]; ++ta) {
      for (long tb = tMin[1]; tb <= tMax[1]; ++tb) {
        for (long tc = tMin[2]; tc <= tMax[2]; ++tc) {
          const std::vector<Index>* from = copyAt(ta, tb, tc);
          for (const PeriodicBond& periodicBond : periodicBonds) {
            const Vector3i& offset = periodicBond.offset;
            const std::vector<Index>* to =
              copyAt(ta + offset.x(), tb + offset.y(), tc + offset.z());
            if (to == nullptr) {
              // The bond reaches past the edge of the range, so there is
              // nothing on the far side to join. A perceived bond is simply
              // left out - a packing view is meant to be cut at its boundary -
              // but a bond the molecule already had falls back to its own copy
              // rather than being lost.
              if (periodicBond.perceived)
                continue;
              to = from;
            }
            const Index a1 = (*from)[periodicBond.atom1];
            const Index a2 = (*to)[periodicBond.atom2];
            // Skip bonds where either atom fell outside the range, and bonds
            // whose ends were merged into a single atom
            if (a1 == MaxIndex || a2 == MaxIndex || a1 == a2)
              continue;
            // Avoid adding duplicate bonds (duplicated atoms may share bonds)
            if (!molecule.bond(a1, a2).isValid())
              molecule.addBond(a1, a2, periodicBond.order);
          }
        }
      }
    }
  } else {
    for (Index i = 0; i < bondPairs.size(); ++i) {
      const std::pair<Index, Index> bond = bondPairs.at(i);
      for (const auto& copyMap : indexMap) {
        const Index a1 = copyMap[bond.first];
        const Index a2 = copyMap[bond.second];
        // Skip bonds where either atom fell outside the range, and bonds whose
        // ends were merged into a single atom
        if (a1 == MaxIndex || a2 == MaxIndex || a1 == a2)
          continue;
        // Avoid adding duplicate bonds (duplicated atoms may share bonds)
        if (!molecule.bond(a1, a2).isValid())
          molecule.addBond(a1, a2, bondOrders.at(i));
      }
    }
  }

  // Grow the cell to span the range.
  if (isSupercell)
    enlargeCell(molecule, rangeMax - rangeMin);

  // We're done!
  return true;
}

namespace {

// Atoms this close (in Angstrom) once whole cells are taken out are one site.
constexpr Real siteTolerance = 0.01;

// Beyond this many cells, coordinates and ranges are nonsense, and could
// overflow the integer translations.
constexpr Real maxCells = 1.0e6;

// True if the cell and positions can be split into whole lattice vectors.
bool hasPackablePositions(const Molecule& molecule)
{
  const UnitCell* cell = molecule.unitCell();
  if (!cell || !cell->cellMatrix().allFinite() ||
      !UnitCell::isRegular(cell->cellMatrix()))
    return false;
  const Array<Vector3>& positions = molecule.atomPositions3d();
  if (positions.size() != molecule.atomCount())
    return false;
  for (const Vector3& position : positions) {
    // also false for NaN
    if (!(cell->toFractional(position).cwiseAbs().maxCoeff() < maxCells))
      return false;
  }
  return true;
}

// Add a copy of atom @a i of @a from to @a to at @a position, with its site
// properties, on @a layer unless that is MaxIndex.
Index appendSite(Molecule& to, const Molecule& from, Index i,
                 const Vector3& position, size_t layer = MaxIndex)
{
  const Index index = to.addAtom(from.atomicNumber(i)).index();
  to.setAtomPosition3d(index, position);
  to.copySiteProperties(index, from, i);
  if (layer != MaxIndex)
    to.layer().addAtom(layer, index);
  return index;
}

// Whether two atoms at one position would be the same site. Coincident atoms
// with different disorder labels are different sites.
bool sameSiteLabels(const Molecule& molecule, Index i, Index j)
{
  return molecule.atomicNumber(i) == molecule.atomicNumber(j) &&
         (molecule.disorderGroups().empty() ||
          (molecule.disorderAssembly(i) == molecule.disorderAssembly(j) &&
           molecule.disorderGroup(i) == molecule.disorderGroup(j)));
}

// Assigns each atom to the first atom of its site. Atoms are binned by their
// position within the cell, and the bins wrap around, so that copies on
// opposite faces meet.
std::vector<Index> findSites(const Molecule& molecule,
                             const std::vector<Vector3>& frac)
{
  const UnitCell& cell = *molecule.unitCell();
  const Vector3 a = cell.aVector();
  const Vector3 b = cell.bVector();
  const Vector3 c = cell.cVector();
  const Real volume = std::abs(a.dot(b.cross(c)));
  const std::array<Real, 3> area = { b.cross(c).norm(), c.cross(a).norm(),
                                     a.cross(b).norm() };
  // A bin is at least twice the tolerance wide, so a match is never more than
  // one bin away.
  std::array<std::int64_t, 3> bins;
  for (int k = 0; k < 3; ++k) {
    const Real count =
      area[k] > 0.0 ? volume / area[k] / (2.0 * siteTolerance) : 1.0;
    bins[k] = count > 1.0
                ? static_cast<std::int64_t>(std::min<Real>(count, 1 << 20))
                : 1;
  }

  std::unordered_map<std::int64_t, std::vector<Index>> grid;
  std::vector<Index> site(frac.size());
  for (Index i = 0; i < frac.size(); ++i) {
    std::array<std::int64_t, 3> bin;
    for (int k = 0; k < 3; ++k) {
      const Real within = frac[i][k] - std::floor(frac[i][k]);
      bin[k] = static_cast<std::int64_t>(within * bins[k]) % bins[k];
    }
    auto key = [&bins](std::int64_t x, std::int64_t y, std::int64_t z) {
      return ((x + bins[0]) % bins[0]) +
             bins[0] * (((y + bins[1]) % bins[1]) +
                        bins[1] * ((z + bins[2]) % bins[2]));
    };

    // Take the earliest match, whatever order the bins are searched in.
    Index match = MaxIndex;
    for (std::int64_t x = -1; x <= 1; ++x) {
      for (std::int64_t y = -1; y <= 1; ++y) {
        for (std::int64_t z = -1; z <= 1; ++z) {
          auto found = grid.find(key(bin[0] + x, bin[1] + y, bin[2] + z));
          if (found == grid.end())
            continue;
          for (Index j : found->second) {
            if (j >= match || !sameSiteLabels(molecule, i, j))
              continue;
            const Vector3 delta = frac[i] - frac[j];
            const Vector3 nearest = UnitCell::minimumImageFractional(delta);
            if (cell.toCartesian(nearest).norm() < siteTolerance)
              match = j;
          }
        }
      }
    }

    // Only the first atom of a site is compared with, so sites do not chain.
    if (match == MaxIndex) {
      site[i] = i;
      grid[key(bin[0], bin[1], bin[2])].push_back(i);
    } else {
      site[i] = match;
    }
  }
  return site;
}

// The whole cells to subtract to bring @a value into [0, 1).
int cellOf(Real value)
{
  Real whole = std::floor(value);
  if (value - whole > 1.0 - packingTolerance)
    whole += 1.0;
  return static_cast<int>(whole);
}

struct SiteBond
{
  Index atom1;
  Index atom2;
  Vector3i offset; // of atom2, relative to its position in the molecule
  unsigned char order;
};

std::vector<Vector3> fractionalPositions(const Molecule& molecule)
{
  std::vector<Vector3> frac(molecule.atomCount());
  for (Index i = 0; i < frac.size(); ++i) {
    frac[i] = molecule.unitCell()->toFractional(molecule.atomPositions3d()[i]);
  }
  return frac;
}

// The bonds between the sites of @a molecule, each one once: its own, then
// those perceived between the sites.
std::vector<SiteBond> findSiteBonds(const Molecule& molecule,
                                    const std::vector<Vector3>& frac,
                                    const std::vector<Index>& site,
                                    double tolerance)
{
  const Index numAtoms = molecule.atomCount();
  const UnitCell& cell = *molecule.unitCell();

  // Whole cells between an atom and the first atom of its site.
  auto wrap = [&](Index i) -> Vector3i {
    return (frac[i] - frac[site[i]]).array().round().matrix().cast<int>();
  };

  // Move the bonds onto the sites. The molecule's own bonds come first in the
  // periodic list, so they win over perceived ones and keep their order.
  std::vector<SiteBond> bonds;
  std::set<std::tuple<Index, Index, int, int, int>> seen;
  auto addSiteBond = [&](Index i, Index j, Vector3i offset,
                         unsigned char order) {
    // One direction for each undirected bond.
    const bool negative =
      offset.x() < 0 ||
      (offset.x() == 0 &&
       (offset.y() < 0 || (offset.y() == 0 && offset.z() < 0)));
    if (i > j || (i == j && negative)) {
      std::swap(i, j);
      offset = -offset;
    }
    // A bond between two copies of one atom is no bond.
    if (i == j && offset.isZero())
      return;
    if (!seen.emplace(i, j, offset.x(), offset.y(), offset.z()).second)
      return;
    bonds.push_back(SiteBond{ i, j, offset, order });
  };

  const Array<std::pair<Index, Index>>& pairs = molecule.bondPairs();
  const Array<unsigned char>& orders = molecule.bondOrders();
  for (Index b = 0; b < pairs.size() && b < orders.size(); ++b) {
    const Index u = pairs[b].first;
    const Index v = pairs[b].second;
    const double cutoff = bondingRadius(molecule.atomicNumber(u)) +
                          bondingRadius(molecule.atomicNumber(v)) + tolerance;
    const Vector3i offset = bondImageOffset(cell, frac[v] - frac[u], cutoff);
    addSiteBond(site[u], site[v], offset + wrap(v) - wrap(u), orders[b]);
  }

  // Perceive bonds between the sites alone. Among all the copies that a packing
  // view holds, the number of bonded pairs would grow as its square.
  Molecule unbonded;
  unbonded.setUnitCell(new UnitCell(cell));
  std::vector<Index> source;
  for (Index i = 0; i < numAtoms; ++i) {
    if (site[i] != i)
      continue;
    appendSite(unbonded, molecule, i, molecule.atomPositions3d()[i]);
    source.push_back(i);
  }
  for (const auto& bond :
       CrystalTools::perceivePeriodicBonds(unbonded, tolerance, true)) {
    addSiteBond(source[bond.atom1], source[bond.atom2], bond.offset,
                bond.order);
  }
  return bonds;
}

// periodicComponents(), also returning the site of every atom. The molecule
// must satisfy hasPackablePositions(). With @a atomByAtom every component is
// treated as infinite.
Array<CrystalTools::PeriodicComponent> findComponents(const Molecule& molecule,
                                                      double tolerance,
                                                      std::vector<Index>& site,
                                                      bool atomByAtom = false)
{
  Array<CrystalTools::PeriodicComponent> components;
  const Index numAtoms = molecule.atomCount();

  const std::vector<Vector3> frac = fractionalPositions(molecule);
  site = findSites(molecule, frac);

  const std::vector<SiteBond> bonds =
    findSiteBonds(molecule, frac, site, tolerance);
  std::vector<std::vector<std::pair<Index, Vector3i>>> neighbors(numAtoms);
  for (const SiteBond& bond : bonds) {
    neighbors[bond.atom1].emplace_back(bond.atom2, bond.offset);
    neighbors[bond.atom2].emplace_back(bond.atom1, Vector3i(-bond.offset));
  }

  const std::vector<bool> hidden = hiddenAtomMask(molecule);
  std::vector<Vector3i> shift(numAtoms, Vector3i::Zero());
  std::vector<Index> componentOf(numAtoms, MaxIndex);
  std::vector<Index> localIndex(numAtoms, MaxIndex);
  std::vector<Index> members;
  for (Index seed = 0; seed < numAtoms; ++seed) {
    if (site[seed] != seed || componentOf[seed] != MaxIndex)
      continue;

    // Breadth-first, placing each atom next to the one it was reached from.
    // Reaching an atom again somewhere else means the component never ends.
    const Index id = components.size();
    CrystalTools::PeriodicComponent component;
    component.isPeriodic = atomByAtom;
    members.assign(1, seed);
    componentOf[seed] = id;
    for (std::size_t next = 0; next < members.size(); ++next) {
      const Index u = members[next];
      for (const auto& neighbor : neighbors[u]) {
        const Index v = neighbor.first;
        const Vector3i reached = shift[u] + neighbor.second;
        if (componentOf[v] == MaxIndex) {
          componentOf[v] = id;
          shift[v] = reached;
          members.push_back(v);
        } else if (shift[v] != reached) {
          component.isPeriodic = true;
        }
      }
    }
    std::sort(members.begin(), members.end());

    Index visible = 0;
    for (Index i : members) {
      if (component.isPeriodic) {
        for (int k = 0; k < 3; ++k)
          shift[i][k] = -cellOf(frac[i][k]);
      }
      if (!hidden[i])
        ++visible;
    }
    // The centroid and the box cover the visible atoms, or all atoms if none
    // is visible.
    auto counts = [&](Index i) { return visible == 0 || !hidden[i]; };

    Vector3 sum = Vector3::Zero();
    for (Index i : members) {
      if (counts(i))
        sum += frac[i] + shift[i].cast<Real>();
    }
    // members is never empty
    Vector3 centroid =
      sum / static_cast<Real>(visible > 0 ? visible : members.size());
    if (!component.isPeriodic) {
      const Vector3i move(-cellOf(centroid.x()), -cellOf(centroid.y()),
                          -cellOf(centroid.z()));
      for (Index i : members)
        shift[i] += move;
      centroid += move.cast<Real>();
    }

    component.fractionalCentroid = centroid;
    constexpr Real infinity = std::numeric_limits<Real>::infinity();
    component.fractionalMin.setConstant(infinity);
    component.fractionalMax.setConstant(-infinity);
    component.atoms.reserve(members.size());
    component.shifts.reserve(members.size());
    for (Index i : members) {
      if (counts(i)) {
        const Vector3 position = frac[i] + shift[i].cast<Real>();
        component.fractionalMin = component.fractionalMin.cwiseMin(position);
        component.fractionalMax = component.fractionalMax.cwiseMax(position);
      }
      localIndex[i] = component.atoms.size();
      component.atoms.push_back(i);
      component.shifts.push_back(shift[i]);
    }
    components.push_back(component);
  }

  for (const SiteBond& bond : bonds) {
    CrystalTools::PeriodicComponent& component =
      components[componentOf[bond.atom1]];
    component.bonds.push_back(std::make_tuple(
      localIndex[bond.atom1], localIndex[bond.atom2], bond.order));
    component.bondOffsets.push_back(
      Vector3i(bond.offset + shift[bond.atom1] - shift[bond.atom2]));
  }

  return components;
}

// The translations along each axis that place something.
struct TranslationBox
{
  std::array<int, 3> first = { 0, 0, 0 };
  std::array<int, 3> count = { 0, 0, 0 };

  double size() const
  {
    return static_cast<double>(count[0]) * count[1] * count[2];
  }

  // Calls @a function with every translation in the box.
  template <typename Function>
  void forEach(Function function) const
  {
    for (int a = 0; a < count[0]; ++a) {
      for (int b = 0; b < count[1]; ++b) {
        for (int c = 0; c < count[2]; ++c)
          function(Vector3i(first[0] + a, first[1] + b, first[2] + c));
      }
    }
  }
};

// The translations t with low + t >= rangeMin and high + t <= rangeMax. The
// same point twice tests that point, the corners of a box test that all of it
// is in the range, and the corners swapped test that it overlaps the range.
TranslationBox translationsInRange(const Vector3& low, const Vector3& high,
                                   const Vector3& rangeMin,
                                   const Vector3& rangeMax)
{
  TranslationBox box;
  for (int k = 0; k < 3; ++k) {
    const Real first = std::ceil(rangeMin[k] - packingTolerance - low[k]);
    const Real last = std::floor(rangeMax[k] + packingTolerance - high[k]);
    box.first[k] = static_cast<int>(first);
    box.count[k] = last < first ? 0 : static_cast<int>(last - first) + 1;
  }
  return box;
}

// Where the copies of one component go.
struct ComponentPlacement
{
  // finite components: whole copies
  std::vector<Vector3i> copies;
  // periodic components: copies of each atom
  std::vector<TranslationBox> boxes;
};

// Decide what packCrystal() places, without building anything. Returns the
// number of atoms, or a number over the cap as soon as it is passed.
double planPlacements(const Molecule& molecule,
                      const Array<CrystalTools::PeriodicComponent>& components,
                      const Vector3& rangeMin, const Vector3& rangeMax,
                      CrystalTools::PackingMode mode,
                      const TranslationBox* supercell,
                      std::vector<ComponentPlacement>& placements)
{
  constexpr double cap = static_cast<double>(CrystalTools::maxPackedAtoms);
  const std::vector<Vector3> frac = fractionalPositions(molecule);
  double total = 0.0;

  const std::vector<bool> hidden = hiddenAtomMask(molecule);
  placements.assign(components.size(), ComponentPlacement());
  std::vector<Vector3> positions;
  for (std::size_t n = 0; n < components.size(); ++n) {
    const auto& component = components[n];
    ComponentPlacement& placement = placements[n];
    const Index size = component.atoms.size();
    positions.resize(size);
    for (Index i = 0; i < size; ++i) {
      positions[i] =
        frac[component.atoms[i]] + component.shifts[i].cast<Real>();
    }

    if (component.isPeriodic) {
      placement.boxes.resize(size);
      for (Index i = 0; i < size; ++i) {
        placement.boxes[i] = supercell
                               ? *supercell
                               : translationsInRange(positions[i], positions[i],
                                                     rangeMin, rangeMax);
        total += placement.boxes[i].size();
        if (total > cap)
          return total;
      }
      continue;
    }

    const bool anyAtom = mode == CrystalTools::PackingMode::MoleculesAnyAtom;
    TranslationBox box;
    if (supercell) {
      box = *supercell;
    } else if (mode == CrystalTools::PackingMode::MoleculesCentroid) {
      box =
        translationsInRange(component.fractionalCentroid,
                            component.fractionalCentroid, rangeMin, rangeMax);
    } else if (anyAtom) {
      box = translationsInRange(component.fractionalMax,
                                component.fractionalMin, rangeMin, rangeMax);
    } else {
      box = translationsInRange(component.fractionalMin,
                                component.fractionalMax, rangeMin, rangeMax);
    }

    if (box.size() == 0.0)
      continue;
    // "Any atom" means any visible atom, unless the whole molecule is hidden.
    std::vector<Vector3> judged;
    if (anyAtom) {
      for (Index i = 0; i < size; ++i) {
        if (!hidden[component.atoms[i]])
          judged.push_back(positions[i]);
      }
      if (judged.empty())
        judged = positions;
    }
    // Every copy in an "any atom" box has to be tested, so limit the box too.
    const double expected = anyAtom ? box.size() : box.size() * size;
    if (expected > cap)
      return expected;

    box.forEach([&](const Vector3i& t) {
      if (total > cap)
        return;
      if (anyAtom) {
        const Vector3 offset = t.cast<Real>();
        const bool inside = std::any_of(
          judged.begin(), judged.end(), [&](const Vector3& position) {
            const Vector3 p = position + offset;
            return (p.array() >= rangeMin.array() - packingTolerance).all() &&
                   (p.array() <= rangeMax.array() + packingTolerance).all();
          });
        if (!inside)
          return;
      }
      placement.copies.push_back(t);
      total += static_cast<double>(size);
    });
    if (total > cap)
      return total;
  }
  return total;
}

// Replace the atoms of @a molecule with the planned copies. Everything is
// edited through virtual functions, so that a subclass keeps its own tables in
// step.
void buildPlacements(Molecule& molecule,
                     const Array<CrystalTools::PeriodicComponent>& components,
                     const std::vector<ComponentPlacement>& placements,
                     const std::vector<Index>& site, bool bondAcross)
{
  const Molecule source(molecule);
  const Index numAtoms = source.atomCount();
  const Matrix3 cellMatrix = source.unitCell()->cellMatrix();

  // The copy constructor can change the layers, so read the original's.
  std::vector<size_t> sourceLayers(numAtoms);
  for (Index i = 0; i < numAtoms; ++i)
    sourceLayers[i] = molecule.layer().getLayerID(i);

  // Drop what names atoms first, so removing them does not have to update it.
  molecule.clearConstraints();
  if (!molecule.scanCoordinates().empty())
    molecule.setScanCoordinates({});
  molecule.residues().clear();
  molecule.setResidueLabels(Array<std::string>());
  molecule.residueProperties().clear();
  molecule.conformerProperties().clear();
  molecule.clearCoordinate3d();
  molecule.setBasisSet(nullptr);

  // Not clearAtoms(), which would also forget the layers and leave a
  // subclass's atom and bond tables stale. Removing the last atom moves no
  // others, and takes its bonds with it.
  for (Index i = numAtoms; i > 0; --i)
    molecule.removeAtom(i - 1);

  std::vector<Index> firstCopy(numAtoms, MaxIndex);
  auto addCopy = [&](Index from, const Vector3i& translation) {
    const Vector3 position =
      source.atomPositions3d()[from] + cellMatrix * translation.cast<Real>();
    const Index index =
      appendSite(molecule, source, from, position, sourceLayers[from]);
    if (firstCopy[from] == MaxIndex)
      firstCopy[from] = index;
    return index;
  };

  for (std::size_t n = 0; n < components.size(); ++n) {
    const auto& component = components[n];
    const ComponentPlacement& placement = placements[n];
    const Index size = component.atoms.size();

    if (!component.isPeriodic) {
      std::vector<Index> indices(size);
      for (const Vector3i& t : placement.copies) {
        for (Index i = 0; i < size; ++i) {
          indices[i] = addCopy(component.atoms[i], component.shifts[i] + t);
        }
        for (const auto& bond : component.bonds) {
          molecule.addBond(indices[std::get<0>(bond)],
                           indices[std::get<1>(bond)], std::get<2>(bond));
        }
      }
      continue;
    }

    // The copies of each atom fill a box, so their indices are consecutive.
    std::vector<Index> start(size, 0);
    for (Index i = 0; i < size; ++i) {
      start[i] = molecule.atomCount();
      placement.boxes[i].forEach([&](const Vector3i& t) {
        addCopy(component.atoms[i], component.shifts[i] + t);
      });
    }
    for (Index b = 0; b < component.bonds.size(); ++b) {
      const Index i = std::get<0>(component.bonds[b]);
      const Index j = std::get<1>(component.bonds[b]);
      if (!bondAcross && !component.bondOffsets[b].isZero())
        continue;
      const TranslationBox& from = placement.boxes[i];
      const TranslationBox& to = placement.boxes[j];
      Index first = start[i];
      from.forEach([&](const Vector3i& t) {
        const Vector3i target = t + component.bondOffsets[b];
        const Index atom1 = first++;
        std::array<int, 3> at;
        for (int k = 0; k < 3; ++k) {
          at[k] = target[k] - to.first[k];
          if (at[k] < 0 || at[k] >= to.count[k])
            return; // the other end is outside the range
        }
        const Index atom2 =
          start[j] +
          (static_cast<Index>(at[0]) * to.count[1] + at[1]) * to.count[2] +
          at[2];
        molecule.addBond(atom1, atom2, std::get<2>(component.bonds[b]));
      });
    }
  }

  // A residue goes to the first copy of its atoms, if they were all placed.
  Array<std::string> residueLabels;
  const auto sourceLabels = source.residueLabels();
  for (Index r = 0; r < source.residueCount(); ++r) {
    const Residue& old = source.residue(r);
    std::string name = old.residueName();
    Index id = old.residueId();
    char chain = old.chainId();
    Residue residue(name, id, chain);
    residue.setHeterogen(old.isHeterogen());
    residue.setSecondaryStructure(old.secondaryStructure());
    if (old.color() != residue.color())
      residue.setColor(old.color());

    bool complete = true;
    for (const auto& entry : old.atomIndexMap()) {
      if (entry.second >= numAtoms ||
          firstCopy[site[entry.second]] == MaxIndex) {
        complete = false;
        break;
      }
      residue.addResidueAtom(entry.first,
                             molecule.atom(firstCopy[site[entry.second]]));
    }
    if (!complete)
      continue;
    molecule.addResidue(residue);
    residueLabels.push_back(r < sourceLabels.size() ? sourceLabels[r]
                                                    : std::string());
  }
  if (!sourceLabels.empty())
    molecule.setResidueLabels(residueLabels);
}

// The position moved into the cell. Anything just below a far face goes just
// below the near one, so that filling leaves these atoms where they are.
Vector3 wrappedPosition(const UnitCell& cell, const Vector3& position)
{
  Vector3 frac = cell.toFractional(position);
  for (int k = 0; k < 3; ++k) {
    frac[k] -= std::floor(frac[k]);
    if (frac[k] > 0.998)
      frac[k] -= 1.0;
  }
  return cell.toCartesian(frac);
}

// The number of sites in the result of findSites().
Index countSites(const std::vector<Index>& site)
{
  Index count = 0;
  for (Index i = 0; i < site.size(); ++i) {
    if (site[i] == i)
      ++count;
  }
  return count;
}

// An empty molecule with the cell and space group of @a molecule, which must
// have a unit cell.
Molecule emptyCellLike(const Molecule& molecule)
{
  Molecule result;
  result.setUnitCell(new UnitCell(*molecule.unitCell()));
  result.setHallNumber(molecule.hallNumber());
  const char* key = SpaceGroups::operationsKey();
  if (molecule.hasData(key))
    result.setData(key, molecule.data(key));
  return result;
}

// A copy of the cell holding one atom per site of @a molecule, with the site
// properties, layers, space group and, @a withBonds, the bonds. @a site is the
// result of findSites().
Molecule oneAtomPerSite(const Molecule& molecule,
                        const std::vector<Index>& site, bool withBonds)
{
  const UnitCell& cell = *molecule.unitCell();
  Molecule sites = emptyCellLike(molecule);

  const bool hasLayers = molecule.layer().maxLayer() > 0;
  std::vector<Index> local(site.size(), MaxIndex);
  for (Index i = 0; i < site.size(); ++i) {
    if (site[i] != i)
      continue;
    local[i] = appendSite(
      sites, molecule, i, wrappedPosition(cell, molecule.atomPositions3d()[i]),
      hasLayers ? molecule.layer().getLayerID(i) : MaxIndex);
  }
  if (!withBonds)
    return sites;

  const Array<std::pair<Index, Index>>& pairs = molecule.bondPairs();
  const Array<unsigned char>& orders = molecule.bondOrders();
  for (Index i = 0; i < pairs.size(); ++i) {
    const Index a = local[site[pairs[i].first]];
    const Index b = local[site[pairs[i].second]];
    if (a != b && !sites.bond(a, b).isValid())
      sites.addBond(a, b, orders[i]);
  }
  return sites;
}

// The number of symmetry operations, an upper bound on the atoms per site.
Index operationCount(const Molecule& molecule)
{
  if (molecule.hallNumber() != 0)
    return SpaceGroups::transformsCount(molecule.hallNumber());
  return SpaceGroups::storedOperations(molecule).size();
}

// Bond every atom from @a first on to the atoms within bonding distance of it.
// Bonds across the faces of the cell are left to packing. Perceiving periodic
// bonds instead would be quadratic in the copies of a packing view.
void bondNewAtoms(Molecule& molecule, Index first)
{
  double maxRadius = 0.0;
  for (Index i = 0; i < molecule.atomCount(); ++i)
    maxRadius = std::max(maxRadius, bondingRadius(molecule.atomicNumber(i)));

  const Array<Vector3> positions = molecule.atomPositions3d();
  const NeighborPerceiver perceiver(
    positions, static_cast<float>(2.0 * maxRadius + bondTolerance));
  Array<Index> neighbors;
  for (Index i = first; i < molecule.atomCount(); ++i) {
    const unsigned char element = molecule.atomicNumber(i);
    if (isNobleGas(element))
      continue;
    perceiver.getNeighborsInclusiveInPlace(neighbors, positions[i]);
    for (Index j : neighbors) {
      if (j == i)
        continue;
      const double cutoff = bondingRadius(element) +
                            bondingRadius(molecule.atomicNumber(j)) +
                            bondTolerance;
      const double distanceSq = (positions[j] - positions[i]).squaredNorm();
      if (canBond(molecule, i, j, distanceSq, cutoff) &&
          !molecule.bond(i, j).isValid())
        molecule.addBond(i, j, 1);
    }
  }
}

// The atoms in the filled cell, counting no further than just past @a limit.
// Only one atom is filled at a time, so this is cheap next to filling.
Index filledAtomCount(const Molecule& sites, Index limit)
{
  const UnitCell& cell = *sites.unitCell();
  PositionGrid grid(fillTolerance);
  Index count = 0;
  for (Index i = 0; i < sites.atomCount() && count <= limit; ++i) {
    auto sameSite = [&](Index j) { return sameSiteLabels(sites, i, j); };
    Index found = 0;
    if (grid.find(sites.atomPosition3d(i), found, sameSite))
      continue;

    Molecule orbit = emptyCellLike(sites);
    orbit.addAtom(sites.atomicNumber(i)).setPosition3d(sites.atomPosition3d(i));
    applySymmetry(orbit, orbit.hallNumber());
    for (Index k = 0; k < orbit.atomCount(); ++k) {
      const Vector3 position = wrappedPosition(cell, orbit.atomPosition3d(k));
      if (!grid.find(position, found, sameSite)) {
        grid.insert(position, i);
        ++count;
      }
    }
  }
  return count;
}

// packCrystal() in Atoms mode for a molecule with one atom per site, which is
// buildSupercell(). @a supercell is null unless the limits are integers.
CrystalTools::PackingResult packAtoms(Molecule& molecule,
                                      const Vector3& rangeMin,
                                      const Vector3& rangeMax,
                                      const TranslationBox* supercell,
                                      CrystalTools::Options opts)
{
  CrystalTools::PackingResult result;
  constexpr double cap = static_cast<double>(CrystalTools::maxPackedAtoms);

  // Count what buildSupercell() would make, and how far it would search.
  const Index numAtoms = molecule.atomCount();
  double total = 0.0;
  Vector3 low = Vector3::Zero();
  Vector3 high = Vector3::Zero();
  if (supercell) {
    total = supercell->size() * static_cast<double>(numAtoms);
  } else {
    for (const Vector3& frac : fractionalPositions(molecule)) {
      low = low.cwiseMin(frac);
      high = high.cwiseMax(frac);
      total += translationsInRange(frac, frac, rangeMin, rangeMax).size();
    }
  }
  if (total == 0.0) {
    result.nothingFits = true;
    return result;
  }
  // buildSupercell() visits every atom and bond at every translation that
  // any atom might need, which a stray atom far from the cell can make very
  // large.
  const double visited =
    supercell ? total
              : translationsInRange(high, low, rangeMin, rangeMax).size() *
                  (numAtoms + molecule.bondCount());
  if (total > cap || visited > 32.0 * cap) {
    result.tooManyAtoms = true;
    return result;
  }
  result.success =
    CrystalTools::buildSupercell(molecule, rangeMin, rangeMax, opts);
  return result;
}

} // namespace

Index CrystalTools::uniqueSiteCount(const Molecule& molecule)
{
  if (!hasPackablePositions(molecule))
    return 0;
  return countSites(findSites(molecule, fractionalPositions(molecule)));
}

CrystalTools::FillStatus CrystalTools::symmetryFillStatus(
  const Molecule& molecule)
{
  const UnitCell* cell = molecule.unitCell();
  const unsigned short hall = molecule.hallNumber();
  if (!cell || hall > SpaceGroups::lastHallNumber)
    return FillStatus::UnknownSpaceGroup;
  if (hall == 1)
    return FillStatus::NothingToFill;
  if (hall == 0) {
    return SpaceGroups::operationsAreValid(
             SpaceGroups::storedOperations(molecule))
             ? FillStatus::Available
             : FillStatus::UnknownSpaceGroup;
  }
  return SpaceGroups::cellLooksPrimitive(hall, *cell)
           ? FillStatus::PrimitiveCell
           : FillStatus::Available;
}

CrystalTools::PackingResult CrystalTools::fillFromSymmetry(Molecule& molecule)
{
  PackingResult result;
  if (symmetryFillStatus(molecule) != FillStatus::Available ||
      !hasPackablePositions(molecule))
    return result;

  // Filling reads no bonds.
  Molecule sites = oneAtomPerSite(
    molecule, findSites(molecule, fractionalPositions(molecule)), false);
  const Index numSites = sites.atomCount();
  if (static_cast<double>(numSites) * operationCount(sites) >
        static_cast<double>(maxPackedAtoms) &&
      filledAtomCount(sites, maxPackedAtoms) > maxPackedAtoms) {
    result.tooManyAtoms = true;
    return result;
  }
  applySymmetry(sites, sites.hallNumber());
  result.success = true;

  // Only the atoms the symmetry added go into the molecule.
  const Index oldCount = molecule.atomCount();
  const bool hasLayers = molecule.layer().maxLayer() > 0;
  for (Index i = numSites; i < sites.atomCount(); ++i) {
    appendSite(molecule, sites, i, sites.atomPosition3d(i),
               hasLayers ? sites.layer().getLayerID(i) : MaxIndex);
  }
  if (molecule.atomCount() == oldCount)
    return result;

  bondNewAtoms(molecule, oldCount);
  return result;
}

CrystalTools::PackingMode CrystalTools::suggestedPackingMode(
  const Molecule& molecule, bool fill, Index maxAtoms)
{
  if (!hasPackablePositions(molecule))
    return PackingMode::Atoms;

  const std::vector<Index> site =
    findSites(molecule, fractionalPositions(molecule));
  if (countSites(site) > maxAtoms)
    return PackingMode::Atoms;
  Molecule sites = oneAtomPerSite(molecule, site, true);
  if (fill && symmetryFillStatus(sites) == FillStatus::Available) {
    if (filledAtomCount(sites, maxAtoms) > maxAtoms)
      return PackingMode::Atoms;
    fillFromSymmetry(sites);
  }

  bool molecular = false;
  for (const PeriodicComponent& component : periodicComponents(sites)) {
    if (component.isPeriodic)
      return PackingMode::Atoms;
    molecular = molecular || component.atoms.size() > 1;
  }
  return molecular ? PackingMode::MoleculesCentroid : PackingMode::Atoms;
}

Array<CrystalTools::PeriodicComponent> CrystalTools::periodicComponents(
  const Molecule& molecule, double tolerance)
{
  if (!std::isfinite(tolerance) || !hasPackablePositions(molecule))
    return Array<PeriodicComponent>();
  std::vector<Index> site;
  return findComponents(molecule, tolerance, site);
}

CrystalTools::PackingResult CrystalTools::packCrystal(Molecule& molecule,
                                                      const Vector3& rangeMin,
                                                      const Vector3& rangeMax,
                                                      PackingMode mode,
                                                      Options opts)
{
  PackingResult result;
  // also false for NaN
  if (!(rangeMin.cwiseAbs().maxCoeff() <= maxCells &&
        rangeMax.cwiseAbs().maxCoeff() <= maxCells) ||
      !rangeMin.allFinite() || !rangeMax.allFinite() ||
      (rangeMax.array() <= rangeMin.array()).any() ||
      !hasPackablePositions(molecule))
    return result;

  const bool integerLimits = hasIntegerLimits(rangeMin, rangeMax);
  TranslationBox cells; // the copies in a supercell
  for (int k = 0; k < 3; ++k) {
    cells.count[k] =
      static_cast<int>(std::lround(rangeMax[k]) - std::lround(rangeMin[k]));
  }
  constexpr double cap = static_cast<double>(maxPackedAtoms);

  // More than one atom per site, such as an earlier packing view, would be
  // copied on top of each other, so such input is packed from its sites.
  if (mode == PackingMode::Atoms &&
      uniqueSiteCount(molecule) == molecule.atomCount()) {
    return packAtoms(molecule, rangeMin, rangeMax,
                     integerLimits ? &cells : nullptr, opts);
  }

  const bool atomByAtom = mode == PackingMode::Atoms;
  std::vector<Index> site;
  const Array<PeriodicComponent> components =
    findComponents(molecule, bondTolerance, site, atomByAtom);

  const bool trueCell = makesSupercell(rangeMin, rangeMax, mode);
  std::vector<ComponentPlacement> placements;
  const double total =
    planPlacements(molecule, components, rangeMin, rangeMax, mode,
                   trueCell ? &cells : nullptr, placements);
  if (total > cap) {
    result.tooManyAtoms = true;
    return result;
  }
  if (total == 0.0) {
    result.nothingFits = true;
    return result;
  }
  for (std::size_t n = 0; !atomByAtom && n < components.size(); ++n) {
    for (const TranslationBox& box : placements[n].boxes)
      result.hadPeriodicComponent =
        result.hadPeriodicComponent || box.size() > 0.0;
  }

  const bool bondAcross = !atomByAtom || (opts & PerceivePeriodicBonds) != 0;
  buildPlacements(molecule, components, placements, site, bondAcross);
  if (trueCell)
    enlargeCell(molecule, rangeMax - rangeMin);

  result.success = true;
  return result;
}

namespace {
struct TransformAtomsFunctor
{
  TransformAtomsFunctor(const Matrix3& t) : transform(t) {}
  const Matrix3& transform;

  void operator()(Vector3& pos) { pos = transform * pos; }
};
} // namespace

bool CrystalTools::setCellMatrix(Molecule& molecule,
                                 const Matrix3& newCellColMatrix, Options opt)
{
  // Validate before touching any coordinates.
  if (!UnitCell::isRegular(newCellColMatrix)) {
    std::cerr << __FUNCTION__ << " cell matrix is singular\n";
    return false;
  }

  if (opt & TransformAtoms && molecule.unitCell()) {
    // The transform needs the inverse of the current cell.
    if (!UnitCell::isRegular(molecule.unitCell()->cellMatrix())) {
      std::cerr << __FUNCTION__ << " current cell matrix is singular\n";
      return false;
    }
    const Matrix3 xform(newCellColMatrix *
                        molecule.unitCell()->cellMatrix().inverse());
    std::for_each(molecule.atomPositions3d().begin(),
                  molecule.atomPositions3d().end(),
                  TransformAtomsFunctor(xform));
  }

  // only create a new unit cell if it doesn't exist
  if (!molecule.unitCell())
    molecule.setUnitCell(new UnitCell);

  molecule.unitCell()->setCellMatrix(newCellColMatrix);

  return true;
}

namespace {
struct FractionalCoordinatesFunctor
{
  const UnitCell& unitCell;

  FractionalCoordinatesFunctor(const UnitCell& uc) : unitCell(uc) {}

  void operator()(Vector3& pos) { unitCell.toFractional(pos, pos); }
};
} // namespace

bool CrystalTools::fractionalCoordinates(const UnitCell& unitCell,
                                         const Array<Vector3>& cart,
                                         Array<Vector3>& frac)
{
  if (&frac != &cart) // avoid self-copy...
    frac = cart;

  std::for_each(frac.begin(), frac.end(),
                FractionalCoordinatesFunctor(unitCell));

  return true;
}

bool CrystalTools::fractionalCoordinates(const Molecule& molecule,
                                         Array<Vector3>& coords)
{
  if (!molecule.unitCell())
    return false;

  coords = molecule.atomPositions3d();
  coords.resize(molecule.atomCount());

  return fractionalCoordinates(*molecule.unitCell(), coords, coords);
}

namespace {
struct SetFractionalCoordinatesFunctor
{
  const UnitCell& unitCell;

  SetFractionalCoordinatesFunctor(const Molecule& molecule)
    : unitCell(*molecule.unitCell())
  {
  }

  Vector3 operator()(const Vector3& pos) { return unitCell.toCartesian(pos); }
};
} // namespace

bool CrystalTools::setFractionalCoordinates(Molecule& molecule,
                                            const Array<Vector3>& coords)
{
  if (!molecule.unitCell())
    return false;

  if (coords.size() != molecule.atomCount())
    return false;

  Array<Vector3>& output = molecule.atomPositions3d();
  output.resize(coords.size());

  std::transform(coords.begin(), coords.end(), output.begin(),
                 SetFractionalCoordinatesFunctor(molecule));

  return true;
}

} // namespace Avogadro::Core
