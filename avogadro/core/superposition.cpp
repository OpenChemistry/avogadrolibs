/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "superposition.h"

#include <Eigen/Dense>

namespace Avogadro::Core {

Superposition superpose(const std::vector<Vector3>& mobile,
                        const std::vector<Vector3>& target)
{
  const size_t count = mobile.size();
  if (count == 0 || target.size() != count)
    return Superposition();

  Vector3 mobileCenter = Vector3::Zero();
  Vector3 targetCenter = Vector3::Zero();
  for (size_t i = 0; i < count; ++i) {
    mobileCenter += mobile[i];
    targetCenter += target[i];
  }
  mobileCenter /= static_cast<double>(count);
  targetCenter /= static_cast<double>(count);

  Matrix3 covariance = Matrix3::Zero();
  for (size_t i = 0; i < count; ++i) {
    covariance +=
      (mobile[i] - mobileCenter) * (target[i] - targetCenter).transpose();
  }
  if (!covariance.allFinite())
    return Superposition();

  const Eigen::JacobiSVD<Matrix3> svd(covariance, Eigen::ComputeFullU |
                                                    Eigen::ComputeFullV);
  const Matrix3 u = svd.matrixU();
  const Matrix3 v = svd.matrixV();

  // The singular values are in decreasing order, so flipping the last axis is
  // the cheapest way to turn a reflection back into a rotation.
  Vector3 handedness = Vector3::Ones();
  if ((v * u.transpose()).determinant() < 0.0)
    handedness.z() = -1.0;

  Superposition result;
  result.rotation = v * handedness.asDiagonal() * u.transpose();
  result.translation = targetCenter - result.rotation * mobileCenter;
  if (!result.rotation.allFinite() || !result.translation.allFinite())
    return Superposition();

  return result;
}

} // namespace Avogadro::Core
