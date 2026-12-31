/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "conformerquantity.h"

#include "molecule.h"
#include "superposition.h"
#include "unitcell.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace Avogadro::Core {

namespace {

// Trajectories rarely say how far apart their frames are, and everything
// measured against time needs an answer, so one picosecond stands in.
constexpr double DefaultFrameInterval = 1.0;
const char* const FrameIntervalKey = "frameInterval";
const char* const EnergyUnitKey = "energyUnit";
const char* const SelectionOnlyKey = "conformerSelectionOnly";
// What the stored velocities were last differenced at, so that a changed
// frame interval is noticed without re-deriving the whole trajectory to find
// out that nothing moved.
const char* const VelocityIntervalKey = "velocityInterval";
// Stamped instead of an interval when the velocities were differenced across
// the times the file recorded rather than at one fixed spacing. No real
// interval is ever zero, so the two cannot be confused.
constexpr double RecordedTimesUsed = 0.0;

// Read a per-coordinate-set list out of the property map. Empty when the
// molecule does not carry that key, which is how an unavailable quantity is
// reported all the way up.
std::vector<double> storedList(const Molecule& molecule, const char* key)
{
  if (!molecule.hasData(key))
    return {};
  return molecule.data(key).toList();
}

std::vector<double> frameSeries(const Molecule& molecule)
{
  std::vector<double> values(molecule.coordinate3dCount());
  for (size_t i = 0; i < values.size(); ++i)
    values[i] = static_cast<double>(i);
  return values;
}

// True when the user has named the interval themselves. That answer is about
// this trajectory and overrides whatever the file recorded -- which is the
// whole point for a LAMMPS dump, whose "times" are step numbers.
bool hasFrameIntervalOverride(const Molecule& molecule)
{
  return molecule.hasData(FrameIntervalKey) &&
         molecule.data(FrameIntervalKey).toDouble() > 0.0;
}

// The time recorded for each coordinate set, when the file recorded one for
// every one of them; empty otherwise. These need not be evenly spaced: a
// trajectory written every n steps of a variable-timestep integrator is not.
std::vector<double> recordedTimes(const Molecule& molecule)
{
  const size_t count = molecule.coordinate3dCount();
  std::vector<double> times;
  times.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    bool recorded = false;
    const double time = molecule.timeStep(static_cast<int>(i), recorded);
    if (!recorded)
      return {};
    times.push_back(time);
  }
  return times;
}

std::vector<double> timeSeries(const Molecule& molecule)
{
  // What the file recorded beats a spacing worked out from its ends: those
  // are the times the frames were actually written at, and flattening them to
  // an average would put every point in the middle of a gap on the wrong side
  // of it.
  if (!hasFrameIntervalOverride(molecule)) {
    std::vector<double> recorded = recordedTimes(molecule);
    if (!recorded.empty())
      return recorded;
  }

  const size_t count = molecule.coordinate3dCount();
  const double interval = frameInterval(molecule);

  std::vector<double> values(count);
  for (size_t i = 0; i < count; ++i)
    values[i] = static_cast<double>(i) * interval;
  return values;
}

// One atom to place when making a molecule whole: next to @c parent, or where
// it is when it starts a fragment (parent == MaxIndex).
struct WalkStep
{
  Index atom;
  Index parent;
};

// Breadth-first over the full bond graph from the counted atoms, so that two
// selected groups joined through unselected atoms keep their relation. Each
// connected fragment is a contiguous run starting at its root.
std::vector<WalkStep> bondWalk(const Molecule& molecule,
                               const std::vector<Index>& counted)
{
  const Graph& graph = molecule.graph();
  const Index atoms = std::min<Index>(molecule.atomCount(), graph.size());

  std::vector<WalkStep> walk;
  std::vector<bool> visited(atoms, false);
  for (Index root : counted) {
    if (root >= atoms || visited[root])
      continue;
    visited[root] = true;
    size_t head = walk.size();
    walk.push_back({ root, MaxIndex });
    for (; head < walk.size(); ++head) {
      const Index atom = walk[head].atom;
      for (size_t neighbor : graph.neighbors(atom)) {
        if (neighbor < atoms && !visited[neighbor]) {
          visited[neighbor] = true;
          walk.push_back({ neighbor, atom });
        }
      }
    }
  }
  return walk;
}

// Fill @p whole with the atoms of @p frame moved to the periodic images that
// keep bonded atoms together, and every later fragment next to the first.
// @p whole must already hold a copy of the frame.
void makeWhole(const UnitCell& cell, const std::vector<WalkStep>& walk,
               const std::vector<bool>& counted, const Array<Vector3>& frame,
               std::vector<Vector3>& whole)
{
  const size_t size = std::min(frame.size(), whole.size());
  Vector3 anchor = Vector3::Zero();
  bool haveAnchor = false;

  for (size_t begin = 0; begin < walk.size();) {
    size_t end = begin + 1;
    while (end < walk.size() && walk[end].parent != MaxIndex)
      ++end;

    Vector3 center = Vector3::Zero();
    size_t centerAtoms = 0;
    Index first = MaxIndex;
    for (size_t i = begin; i < end; ++i) {
      const Index atom = walk[i].atom;
      if (atom >= size)
        continue;

      // A short frame can be missing the parent; fall back on the fragment.
      const Index parent = walk[i].parent;
      const Index reference = parent < size ? parent : first;
      if (reference != MaxIndex) {
        whole[atom] =
          whole[reference] + cell.minimumImage(frame[atom] - whole[reference]);
      }
      if (first == MaxIndex)
        first = atom;

      if (counted[atom]) {
        center += whole[atom];
        ++centerAtoms;
      }
    }

    if (centerAtoms > 0) {
      center /= static_cast<double>(centerAtoms);
      if (!haveAnchor) {
        anchor = center;
        haveAnchor = true;
      } else {
        const Vector3 shift =
          anchor + cell.minimumImage(center - anchor) - center;
        for (size_t i = begin; i < end; ++i) {
          if (walk[i].atom < size)
            whole[walk[i].atom] += shift;
        }
      }
    }

    begin = end;
  }
}

// The positions of the counted atoms, one coordinate set at a time, with the
// periodic images sorted out so that sets can be compared. Holding one set at
// a time keeps long trajectories from being copied.
class CountedFrames
{
public:
  enum class Periodic
  {
    // Keep bonded atoms together within each set.
    MakeWhole,
    // Follow each atom from the set read before, as in a crystal or a liquid.
    Follow
  };

  CountedFrames(const Molecule& molecule, const std::vector<Index>& counted,
                Periodic periodic)
    : m_molecule(molecule), m_periodic(periodic)
  {
    for (Index atom : counted) {
      if (atom < molecule.atomCount())
        m_atoms.push_back(atom);
    }
    std::sort(m_atoms.begin(), m_atoms.end());

    m_cell = molecule.unitCell();
    if (m_cell != nullptr && !(std::abs(m_cell->volume()) > 1.0e-8))
      m_cell = nullptr;

    // The connectivity is the same for every set, so walk it only once.
    if (m_cell != nullptr && m_periodic == Periodic::MakeWhole) {
      m_walk = bondWalk(molecule, m_atoms);
      m_counted.assign(molecule.atomCount(), false);
      for (Index atom : m_atoms)
        m_counted[atom] = true;
    }
  }

  // The counted atoms, in ascending order.
  const std::vector<Index>& atoms() const { return m_atoms; }

  // Fill @p positions with the counted atoms of coordinate set @p set. A short
  // set yields only as many as it holds: a prefix of atoms().
  void read(size_t set, std::vector<Vector3>& positions)
  {
    const Array<Vector3>& frame = m_molecule.coordinate3dRef(set);
    size_t present = 0;
    while (present < m_atoms.size() && m_atoms[present] < frame.size())
      ++present;
    positions.resize(present);

    if (m_cell != nullptr && m_periodic == Periodic::MakeWhole) {
      m_whole.assign(frame.begin(), frame.end());
      makeWhole(*m_cell, m_walk, m_counted, frame, m_whole);
      for (size_t j = 0; j < present; ++j)
        positions[j] = m_whole[m_atoms[j]];
      return;
    }

    for (size_t j = 0; j < present; ++j)
      positions[j] = frame[m_atoms[j]];

    if (m_cell != nullptr) {
      const size_t followed = std::min(present, m_previous.size());
      for (size_t j = 0; j < followed; ++j) {
        positions[j] =
          m_previous[j] + m_cell->minimumImage(positions[j] - m_previous[j]);
        m_previous[j] = positions[j];
      }
      for (size_t j = followed; j < present; ++j)
        m_previous.push_back(positions[j]);
    }
  }

private:
  const Molecule& m_molecule;
  Periodic m_periodic;
  const UnitCell* m_cell = nullptr;
  std::vector<Index> m_atoms;
  std::vector<WalkStep> m_walk;
  std::vector<bool> m_counted;
  std::vector<Vector3> m_whole;
  std::vector<Vector3> m_previous;
};

std::vector<double> gyrationSeries(const Molecule& molecule)
{
  const size_t count = molecule.coordinate3dCount();
  std::vector<double> values(count, 0.0);

  CountedFrames frames(molecule, conformerAtoms(molecule).indices,
                       CountedFrames::Periodic::MakeWhole);
  if (frames.atoms().empty())
    return values;

  std::vector<double> masses;
  masses.reserve(frames.atoms().size());
  for (Index atom : frames.atoms())
    masses.push_back(molecule.atomMass(atom));

  std::vector<Vector3> positions;
  for (size_t i = 0; i < count; ++i) {
    frames.read(i, positions);
    if (positions.empty())
      continue;

    double totalMass = 0.0;
    for (size_t j = 0; j < positions.size(); ++j)
      totalMass += masses[j];

    // Dummy and custom atoms (e.g., a DCD file on its own) weigh nothing, so
    // count them equally instead.
    const bool equalWeights = !(totalMass > 0.0);
    if (equalWeights)
      totalMass = static_cast<double>(positions.size());

    Vector3 center = Vector3::Zero();
    for (size_t j = 0; j < positions.size(); ++j)
      center += (equalWeights ? 1.0 : masses[j]) * positions[j];
    center /= totalMass;

    double sum = 0.0;
    for (size_t j = 0; j < positions.size(); ++j) {
      sum += (equalWeights ? 1.0 : masses[j]) *
             (positions[j] - center).squaredNorm();
    }
    values[i] = std::sqrt(sum / totalMass);
  }

  return values;
}

// A periodic system with nothing set apart from its surroundings has no overall
// orientation to fit: rotating it would tear it from its cell.
bool followsAtoms(const Molecule& molecule, ConformerAtomScope scope)
{
  return molecule.unitCell() != nullptr && scope == ConformerAtomScope::All;
}

// Remove the rigid-body motion of @p positions relative to @p reference, which
// pairs the same atoms. With @p driftOnly only the mean displacement goes.
void removeRigidMotion(std::vector<Vector3>& positions,
                       const std::vector<Vector3>& reference, bool driftOnly)
{
  if (driftOnly) {
    Vector3 drift = Vector3::Zero();
    for (size_t j = 0; j < positions.size(); ++j)
      drift += positions[j] - reference[j];
    drift /= static_cast<double>(positions.size());
    for (Vector3& position : positions)
      position -= drift;
    return;
  }

  const Superposition fit = superpose(positions, reference);
  for (Vector3& position : positions)
    position = fit.apply(position);
}

std::vector<double> rmsdSeries(const Molecule& molecule)
{
  const size_t count = molecule.coordinate3dCount();
  if (count == 0 || molecule.coordinate3dRef(0).empty())
    return {};

  std::vector<double> values(count, 0.0);
  const ConformerAtoms counted = conformerAtoms(molecule);
  const bool follow = followsAtoms(molecule, counted.scope);
  CountedFrames frames(molecule, counted.indices,
                       follow ? CountedFrames::Periodic::Follow
                              : CountedFrames::Periodic::MakeWhole);

  std::vector<Vector3> first;
  std::vector<Vector3> reference;
  std::vector<Vector3> positions;
  frames.read(0, first);
  for (size_t i = 1; i < count; ++i) {
    frames.read(i, positions);
    // Sets can differ in length, so compare the atoms both of them have.
    const size_t atoms = std::min(positions.size(), first.size());
    if (atoms == 0)
      continue;

    positions.resize(atoms);
    reference.assign(first.begin(), first.begin() + atoms);
    removeRigidMotion(positions, reference, follow);

    double sum = 0.0;
    for (size_t j = 0; j < atoms; ++j)
      sum += (positions[j] - reference[j]).squaredNorm();
    values[i] = std::sqrt(sum / static_cast<double>(atoms));
  }

  return values;
}

std::vector<double> energySeries(const Molecule& molecule)
{
  std::vector<double> energies = storedList(molecule, "energies");
  if (energies.empty())
    return {};

  // Relative to the lowest set: the absolute value of a total energy says
  // nothing a reader wants, and differs by hundreds of Hartree between methods.
  const double minimum = *std::min_element(energies.begin(), energies.end());
  for (double& energy : energies)
    energy -= minimum;

  return energies;
}

std::vector<double> coordinateSeries(const Molecule& molecule,
                                     const Constraint& coordinate)
{
  const size_t count = molecule.coordinate3dCount();
  std::vector<double> values;
  values.reserve(count);

  // coordinate3dRef() hands back the stored set rather than a copy of it, so
  // reading four atoms out of every frame does not copy the whole molecule
  // once per frame. It does not change the displayed set either, so this reads
  // the trajectory without disturbing the active conformer.
  for (size_t i = 0; i < count; ++i) {
    Real value = 0.0;
    if (!coordinate.evaluate(molecule.coordinate3dRef(i), value))
      return {};
    values.push_back(static_cast<double>(value));
  }

  return values;
}

} // namespace

std::string ConformerQuantity::identifier() const
{
  switch (m_type) {
    case Type::Frame:
      return "frame";
    case Type::Time:
      return "time";
    case Type::Rmsd:
      return "rmsd";
    case Type::RadiusOfGyration:
      return "radiusOfGyration";
    case Type::Energy:
      return "energy";
    case Type::Forces:
      return "forces";
    case Type::MeanSpeed:
      return "meanSpeed";
    case Type::Temperature:
      return "temperature";
    case Type::Coordinate:
      return "coordinate:" + std::to_string(m_coordinate.aIndex()) + ":" +
             std::to_string(m_coordinate.bIndex()) + ":" +
             std::to_string(m_coordinate.cIndex()) + ":" +
             std::to_string(m_coordinate.dIndex());
  }
  return "frame";
}

std::string ConformerQuantity::unit() const
{
  switch (m_type) {
    case Type::Time:
      return "ps";
    case Type::Rmsd:
    case Type::RadiusOfGyration:
      return "Å";
    case Type::MeanSpeed:
      return "Å/ps";
    case Type::Temperature:
      return "K";
    case Type::Coordinate:
      switch (m_coordinate.type()) {
        case Constraint::DistanceConstraint:
          return "Å";
        case Constraint::AngleConstraint:
        case Constraint::TorsionConstraint:
          return "°";
        default:
          return std::string();
      }
    // Frame counts rather than measures. Energies and gradients arrive in
    // whatever unit the file used, which only the reader knows.
    case Type::Frame:
    case Type::Energy:
    case Type::Forces:
      break;
  }
  return std::string();
}

std::vector<double> atomFluctuations(const Molecule& molecule,
                                     const ConformerAtoms& atoms)
{
  const size_t count = molecule.coordinate3dCount();
  if (count < 2)
    return {};

  const bool follow = followsAtoms(molecule, atoms.scope);
  CountedFrames frames(molecule, atoms.indices,
                       follow ? CountedFrames::Periodic::Follow
                              : CountedFrames::Periodic::MakeWhole);
  const size_t size = frames.atoms().size();
  if (size == 0)
    return {};

  // The average is refined until it moves by less than this, in Angstrom RMS.
  constexpr double Converged = 1.0e-6;
  constexpr int MaximumRounds = 50;

  std::vector<Vector3> reference;
  std::vector<Vector3> positions;
  std::vector<Vector3> mean;
  std::vector<double> squares;
  size_t usable = 0;
  for (int round = 0; round < MaximumRounds; ++round) {
    mean.assign(size, Vector3::Zero());
    squares.assign(size, 0.0);
    usable = 0;

    for (size_t i = 0; i < count; ++i) {
      frames.read(i, positions);
      if (positions.size() != size)
        continue;
      if (reference.empty())
        reference = positions;

      removeRigidMotion(positions, reference, follow);

      // Welford's running mean and sum of squared deviations.
      ++usable;
      for (size_t j = 0; j < size; ++j) {
        const Vector3 delta = positions[j] - mean[j];
        mean[j] += delta / static_cast<double>(usable);
        squares[j] += delta.dot(positions[j] - mean[j]);
      }
    }

    if (usable < 2)
      return {};

    // Removing drift does not depend on the reference, so once is enough.
    if (follow)
      break;

    double moved = 0.0;
    for (size_t j = 0; j < size; ++j)
      moved += (mean[j] - reference[j]).squaredNorm();
    if (std::sqrt(moved / static_cast<double>(size)) < Converged)
      break;
    reference = mean;
  }

  std::vector<double> values(molecule.atomCount(),
                             std::numeric_limits<double>::quiet_NaN());
  for (size_t j = 0; j < size; ++j) {
    values[frames.atoms()[j]] =
      std::sqrt(squares[j] / static_cast<double>(usable));
  }
  return values;
}

ConformerAtoms conformerAtoms(const Molecule& molecule)
{
  std::vector<Index> selected;
  if (conformerSelectionOnly(molecule)) {
    for (Index i = 0; i < molecule.atomCount(); ++i) {
      if (molecule.atomSelected(i))
        selected.push_back(i);
    }
  }
  return conformerAtoms(molecule, selected);
}

ConformerAtoms conformerAtoms(const Molecule& molecule,
                              const std::vector<Index>& selected)
{
  ConformerAtoms result;
  const Index count = molecule.atomCount();

  if (conformerSelectionOnly(molecule)) {
    for (Index atom : selected) {
      if (atom < count)
        result.indices.push_back(atom);
    }
    if (!result.indices.empty()) {
      result.scope = ConformerAtomScope::Selection;
      return result;
    }
  }

  if (molecule.unitCell() != nullptr) {
    const Graph& graph = molecule.graph();
    const Index atoms = std::min<Index>(count, graph.size());
    std::vector<bool> solvent(count, false);
    bool haveWater = false;
    for (Index i = 0; i < atoms; ++i) {
      if (molecule.isWaterOxygen(i)) {
        haveWater = true;
        solvent[i] = true;
        for (size_t hydrogen : graph.neighbors(i))
          solvent[hydrogen] = true;
      } else if (graph.degree(i) == 0) {
        solvent[i] = true;
      }
    }

    if (haveWater) {
      for (Index i = 0; i < count; ++i) {
        if (!solvent[i])
          result.indices.push_back(i);
      }
      if (!result.indices.empty()) {
        result.scope = ConformerAtomScope::Solute;
        return result;
      }
    }
  }

  result.indices.resize(count);
  for (Index i = 0; i < count; ++i)
    result.indices[i] = i;
  return result;
}

bool conformerSelectionOnly(const Molecule& molecule)
{
  return molecule.hasData(SelectionOnlyKey) &&
         molecule.data(SelectionOnlyKey).toBool();
}

void setConformerSelectionOnly(Molecule& molecule, bool selectionOnly)
{
  molecule.setData(SelectionOnlyKey, selectionOnly);
}

std::vector<ConformerQuantity> conformerQuantities(const Molecule& molecule)
{
  using Type = ConformerQuantity::Type;

  std::vector<ConformerQuantity> quantities;

  // Velocities are differenced between neighboring sets, so a single
  // geometry has none -- and the frame interval supplies what the file leaves
  // out, which puts these on offer for any trajectory rather than only one
  // that stored velocities.
  const bool isTrajectory = molecule.coordinate3dCount() > 1;

  quantities.emplace_back(Type::Frame);
  if (isTrajectory)
    quantities.emplace_back(Type::Time);
  quantities.emplace_back(Type::Rmsd);
  const ConformerAtoms counted = conformerAtoms(molecule);
  // With nothing to set apart from its periodic surroundings, the radius of
  // gyration only measures the cell.
  if (counted.indices.size() >= 2 &&
      !(molecule.unitCell() != nullptr &&
        counted.scope == ConformerAtomScope::All)) {
    quantities.emplace_back(Type::RadiusOfGyration);
  }
  if (molecule.hasData("energies"))
    quantities.emplace_back(Type::Energy);
  if (molecule.hasData("forces"))
    quantities.emplace_back(Type::Forces);
  if (isTrajectory)
    quantities.emplace_back(Type::MeanSpeed);
  // Temperature comes out of the kinetic energy once the drift of the whole
  // molecule is removed, and a single atom has nothing left after that.
  if (isTrajectory && molecule.atomCount() > 1)
    quantities.emplace_back(Type::Temperature);

  const Index atoms = molecule.atomCount();

  // Constraints first: they are what an optimizer was told to hold, so they
  // are the likeliest thing a relaxed scan stepped through.
  for (const auto& constraint : molecule.constraints()) {
    // An out-of-plane constraint has no single value, and one left over from
    // deleted atoms would measure to the origin.
    if (constraint.isValid(atoms))
      quantities.emplace_back(constraint);
  }

  // Then coordinates the user asked to follow, which a file may also carry.
  for (const auto& coordinate : molecule.scanCoordinates()) {
    if (!coordinate.isValid(atoms))
      continue;

    const ConformerQuantity candidate(coordinate);
    const bool duplicate =
      std::any_of(quantities.begin(), quantities.end(),
                  [&candidate](const ConformerQuantity& existing) {
                    return existing == candidate;
                  });
    if (!duplicate)
      quantities.push_back(candidate);
  }

  return quantities;
}

std::vector<double> evaluateConformerQuantity(const Molecule& molecule,
                                              const ConformerQuantity& quantity)
{
  using Type = ConformerQuantity::Type;

  if (molecule.coordinate3dCount() == 0)
    return {};

  switch (quantity.type()) {
    case Type::Frame:
      return frameSeries(molecule);
    case Type::Time:
      return timeSeries(molecule);
    case Type::Rmsd:
      return rmsdSeries(molecule);
    case Type::RadiusOfGyration:
      return gyrationSeries(molecule);
    case Type::Energy:
      return energySeries(molecule);
    case Type::Forces:
      return storedList(molecule, "forces");
    case Type::MeanSpeed:
      return storedList(molecule, "velocities");
    case Type::Temperature:
      return storedList(molecule, "temperatures");
    case Type::Coordinate:
      return coordinateSeries(molecule, quantity.coordinate());
  }

  return {};
}

std::vector<double> conformerQuantitySpread(const Molecule& molecule,
                                            const ConformerQuantity& quantity)
{
  if (quantity.type() != ConformerQuantity::Type::MeanSpeed)
    return {};

  return storedList(molecule, "velocityDeviations");
}

std::string energyUnit(const Molecule& molecule)
{
  if (!molecule.hasData(EnergyUnitKey))
    return std::string();
  return molecule.data(EnergyUnitKey).toString();
}

void setEnergyUnit(Molecule& molecule, const std::string& unit)
{
  molecule.setData(EnergyUnitKey, unit);
}

double frameInterval(const Molecule& molecule)
{
  if (molecule.hasData(FrameIntervalKey)) {
    const double stored = molecule.data(FrameIntervalKey).toDouble();
    if (stored > 0.0)
      return stored;
  }

  // Nothing set, so fall back to what the file recorded. DCD gives a real
  // interval in picoseconds; a LAMMPS dump records the step number instead and
  // carries no timestep anywhere to turn that into a time, so what comes back
  // there is a step count for the user to correct.
  const size_t count = molecule.coordinate3dCount();
  if (count > 1) {
    bool haveFirst = false;
    bool haveLast = false;
    const double first = molecule.timeStep(0, haveFirst);
    const double last =
      molecule.timeStep(static_cast<int>(count) - 1, haveLast);
    if (haveFirst && haveLast) {
      const double spacing = (last - first) / static_cast<double>(count - 1);
      if (spacing > 0.0)
        return spacing;
    }
  }

  return DefaultFrameInterval;
}

void setFrameInterval(Molecule& molecule, double interval)
{
  if (interval > 0.0)
    molecule.setData(FrameIntervalKey, interval);
}

bool ensureConformerVelocities(Molecule& molecule, bool force)
{
  const size_t count = molecule.coordinate3dCount();
  if (count < 2)
    return false;

  const std::vector<double> speeds = storedList(molecule, "velocities");

  // Velocities that arrived with the file are the real thing, and must not be
  // differenced over. The stamp is what tells them apart: it is written only
  // where these velocities were worked out here, so velocities of our own
  // that have gone stale are not mistaken for a reader's and patched up from
  // where the atoms used to be.
  const bool ours = molecule.hasData(VelocityIntervalKey);
  if (!ours && !molecule.velocities(0).empty()) {
    // They may have come in without the derived properties, if whoever called
    // setVelocities() did not ask for them.
    if (speeds.size() != count)
      molecule.updateVelocityProperties();
    return !storedList(molecule, "velocities").empty();
  }

  // Difference across the times the file recorded where it recorded them, and
  // at one fixed spacing otherwise -- the same rule the time axis follows, so
  // a speed read off the plot matches its own x coordinate.
  const bool useRecordedTimes =
    !hasFrameIntervalOverride(molecule) && !recordedTimes(molecule).empty();
  const double interval = frameInterval(molecule);
  const double stamp = useRecordedTimes ? RecordedTimesUsed : interval;

  // Still current: one value per coordinate set, worked out on the time base
  // still in force. Re-differencing a long trajectory for nothing is the
  // thing worth avoiding here -- both axes of a plot ask for this.
  const bool sameTimeBase =
    ours &&
    std::abs(molecule.data(VelocityIntervalKey).toDouble() - stamp) < 1e-12;
  if (!force && speeds.size() == count && sameTimeBase)
    return true;

  if (useRecordedTimes)
    molecule.estimateVelocities();
  else
    molecule.estimateVelocities(interval);
  molecule.setData(VelocityIntervalKey, stamp);

  return !storedList(molecule, "velocities").empty();
}

} // namespace Avogadro::Core
