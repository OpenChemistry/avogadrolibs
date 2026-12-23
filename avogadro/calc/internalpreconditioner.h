/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_CALC_INTERNALPRECONDITIONER_H
#define AVOGADRO_CALC_INTERNALPRECONDITIONER_H

#include "avogadrocalcexport.h"

#include <avogadro/core/constraint.h>

#include <Eigen/Core>

#include <memory>
#include <vector>

namespace Avogadro::Core {
class Molecule;
}

namespace Avogadro::Calc {

/**
 * @class InternalPreconditioner internalpreconditioner.h
 * <avogadro/calc/internalpreconditioner.h>
 * @brief A sparse model Hessian in internal coordinates, used to precondition
 * geometry optimization.
 *
 * The model is H0 = B^T D B + shift, where the rows of B are the bonds, angles,
 * torsions and restraints of a molecule, and D holds approximate force
 * constants (Fischer and Almlof, J. Phys. Chem. 1992, 96, 9768). Positions are
 * Cartesian, in Angstrom, and H0 is in kJ/(mol*Angstrom^2).
 *
 * The model only affects how quickly an optimization converges. It never
 * changes the energy or gradient, and so never the minima.
 *
 * Factorizing H0 needs Eigen 5 or later (see isAvailable()).
 */
class AVOGADROCALC_EXPORT InternalPreconditioner
{
public:
  /**
   * Everything needed is copied, so no reference to @p molecule is kept.
   * @param molecule Provides the bonds, elements and unit cell
   * @param mask One entry per coordinate, where 0 marks a frozen coordinate.
   * An empty (or wrongly sized) mask freezes nothing.
   * @param constraints Restraints to include in the model
   */
  InternalPreconditioner(const Core::Molecule& molecule,
                         const Eigen::VectorXd& mask,
                         const std::vector<Core::Constraint>& constraints);
  ~InternalPreconditioner();

  InternalPreconditioner(const InternalPreconditioner&) = delete;
  InternalPreconditioner& operator=(const InternalPreconditioner&) = delete;
  InternalPreconditioner(InternalPreconditioner&& other) noexcept;
  InternalPreconditioner& operator=(InternalPreconditioner&& other) noexcept;

  /** @return true if this build can factorize the model (Eigen >= 5) */
  static bool isAvailable();

  /**
   * Assemble and factorize H0 at a new geometry.
   * @param positions Atomic positions in Angstrom, 3N values
   * @return isValid()
   */
  bool update(const Eigen::VectorXd& positions);

  /** @return true if the last update() produced a usable factorization */
  bool isValid() const;

  /**
   * Replace @p vector with H0^-1 @p vector. Frozen coordinates come back as 0.
   * @return false, leaving @p vector unchanged, if the model is invalid, the
   * size is wrong, or the result is not finite
   */
  bool applyInverse(Eigen::VectorXd& vector) const;

private:
  class Private;
  std::unique_ptr<Private> m_d;
};

} // namespace Avogadro::Calc

#endif // AVOGADRO_CALC_INTERNALPRECONDITIONER_H
