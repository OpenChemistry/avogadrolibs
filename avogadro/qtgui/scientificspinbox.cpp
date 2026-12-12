/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "scientificspinbox.h"

#include <QtCore/QLocale>
#include <QtCore/QRegularExpression>

#include <algorithm>
#include <cmath>

namespace Avogadro::QtGui {

namespace {

// QDoubleSpinBox refuses more decimals than this.
constexpr int maxDecimals = 323;

double pow10(int exponent)
{
  return std::pow(10.0, static_cast<double>(exponent));
}

double roundDigits(double value, int digits)
{
  const double scale = pow10(digits);
  return std::round(value * scale) / scale;
}

} // namespace

ScientificSpinBox::ScientificSpinBox(QWidget* parent) : QDoubleSpinBox(parent)
{
  setStepType(QAbstractSpinBox::AdaptiveDecimalStepType);
  updateDecimals();
}

void ScientificSpinBox::setPrecision(int digits)
{
  m_precision = std::clamp(digits, 0, 15);
  updateDecimals();
}

void ScientificSpinBox::setMinimumExponent(int exponent)
{
  m_minimumExponent = std::clamp(exponent, -300, 300);
  updateDecimals();
}

void ScientificSpinBox::updateDecimals()
{
  // The internal rounding must keep every displayed digit of the smallest
  // value that is shown.
  setDecimals(std::clamp(m_precision - m_minimumExponent, 0, maxDecimals));
}

ScientificSpinBox::Parts ScientificSpinBox::split(double value) const
{
  Parts parts;
  if (!std::isfinite(value) || value == 0.0)
    return parts;

  const double magnitude = std::fabs(value);
  if (magnitude < pow10(m_minimumExponent)) {
    parts.exponent = m_minimumExponent;
    parts.mantissa = roundDigits(value / pow10(m_minimumExponent), m_precision);
    return parts;
  }

  // The range bounds every value, so only the lower exponent needs a limit.
  int exponent = std::max(static_cast<int>(std::floor(std::log10(magnitude))),
                          m_minimumExponent);
  double mantissa = value / pow10(exponent);
  // Guard against log10 landing on the wrong side of a power of ten.
  if (std::fabs(mantissa) >= 10.0) {
    ++exponent;
    mantissa = value / pow10(exponent);
  } else if (std::fabs(mantissa) < 1.0 && exponent > m_minimumExponent) {
    --exponent;
    mantissa = value / pow10(exponent);
  }
  mantissa = roundDigits(mantissa, m_precision);
  // Rounding can carry (9.996 -> 10.00), so renormalize.
  if (std::fabs(mantissa) >= 10.0) {
    ++exponent;
    mantissa = roundDigits(value / pow10(exponent), m_precision);
  }

  parts.mantissa = mantissa;
  parts.exponent = exponent;
  return parts;
}

double ScientificSpinBox::roundToDisplay(double value) const
{
  const Parts parts = split(value);
  if (parts.mantissa == 0.0)
    return 0.0;
  // Going through text gives the double nearest to the displayed number.
  const QString text = QString::number(parts.mantissa, 'f', m_precision) +
                       QLatin1Char('e') + QString::number(parts.exponent);
  bool ok = false;
  const double result = text.toDouble(&ok);
  return ok && std::isfinite(result) ? result : 0.0;
}

QString ScientificSpinBox::format(double value, const QLocale& locale) const
{
  Parts parts = split(value);
  if (parts.mantissa == 0.0) {
    parts.mantissa = 0.0; // no "-0.00"
    if (value == 0.0 || !std::isfinite(value))
      parts.exponent = 0;
  }
  return locale.toString(parts.mantissa, 'f', m_precision) + QLatin1Char('e') +
         QString::number(parts.exponent);
}

QString ScientificSpinBox::valueString() const
{
  return format(value(), QLocale::c());
}

QLocale ScientificSpinBox::numberLocale() const
{
  QLocale result = locale();
  result.setNumberOptions(result.numberOptions() | QLocale::OmitGroupSeparator |
                          QLocale::RejectGroupSeparator);
  return result;
}

QString ScientificSpinBox::textFromValue(double value) const
{
  return format(value, numberLocale());
}

QString ScientificSpinBox::stripAffixes(const QString& text) const
{
  QString result = text;
  if (!prefix().isEmpty() && result.startsWith(prefix()))
    result.remove(0, prefix().size());
  if (!suffix().isEmpty() && result.endsWith(suffix()))
    result.chop(suffix().size());
  return result.trimmed();
}

QValidator::State ScientificSpinBox::parse(const QString& text,
                                           double& value) const
{
  const QLocale loc = numberLocale();
  // These are strings in Qt 6; only single-character ones are supported.
  const QChar point = loc.decimalPoint().front();
  const QChar minus = loc.negativeSign().front();
  const QChar plus = loc.positiveSign().front();

  // Translate to a plain ASCII form, rejecting anything else (digit
  // separators, "inf", "nan", ...).
  QString plain;
  for (const QChar ch : stripAffixes(text)) {
    if (ch >= QLatin1Char('0') && ch <= QLatin1Char('9'))
      plain += ch;
    else if (ch == point)
      plain += QLatin1Char('.');
    else if (ch == QLatin1Char('e') || ch == QLatin1Char('E'))
      plain += QLatin1Char('e');
    else if (ch == QLatin1Char('-') || ch == minus)
      plain += QLatin1Char('-');
    else if (ch == QLatin1Char('+') || ch == plus)
      plain += QLatin1Char('+');
    else
      return QValidator::Invalid;
  }

  static const QRegularExpression complete(
    QStringLiteral("\\A[+-]?(\\d+\\.?\\d*|\\.\\d+)(e[+-]?\\d+)?\\z"));
  static const QRegularExpression partial(QStringLiteral(
    "\\A[+-]?(\\d*\\.?\\d*|(\\d+\\.?\\d*|\\.\\d+)e[+-]?\\d*)\\z"));

  if (complete.match(plain).hasMatch()) {
    bool ok = false;
    const double parsed = plain.toDouble(&ok);
    if (!ok || !std::isfinite(parsed))
      return QValidator::Intermediate; // overflow
    value = parsed;
    return QValidator::Acceptable;
  }
  return partial.match(plain).hasMatch() ? QValidator::Intermediate
                                         : QValidator::Invalid;
}

double ScientificSpinBox::valueFromText(const QString& text) const
{
  double parsed = 0.0;
  if (parse(text, parsed) != QValidator::Acceptable)
    return value();
  return roundToDisplay(parsed);
}

QValidator::State ScientificSpinBox::validate(QString& input, int& pos) const
{
  Q_UNUSED(pos)
  double parsed = 0.0;
  const QValidator::State state = parse(input, parsed);
  if (state != QValidator::Acceptable)
    return state;
  const double rounded = roundToDisplay(parsed);
  return rounded >= minimum() && rounded <= maximum()
           ? QValidator::Acceptable
           : QValidator::Intermediate;
}

void ScientificSpinBox::fixup(QString& input) const
{
  double parsed = 0.0;
  if (parse(input, parsed) != QValidator::Acceptable)
    return;
  const double bounded =
    std::clamp(roundToDisplay(parsed), minimum(), maximum());
  input = prefix() + textFromValue(bounded) + suffix();
}

void ScientificSpinBox::stepBy(int steps)
{
  interpretText(); // commit anything typed but not yet applied

  const double current = value();
  const double floorValue = pow10(m_minimumExponent);
  const double magnitude = std::fabs(current);
  // Stepping toward zero from exactly the floor (1.00e-12 down) also uses the
  // floor step, so it gives 0.90e-12 rather than 0.99e-12.
  const bool towardZero = (current > 0.0) != (steps > 0);
  const bool atFloor = std::fabs(magnitude - floorValue) <= 1e-9 * floorValue;
  if (current == 0.0 || magnitude < floorValue || (atFloor && towardZero)) {
    // One tenth of a mantissa unit at the floor (or one unit if the
    // mantissa has no more than a single digit after the point).
    const double step = pow10(m_minimumExponent - std::min(m_precision, 1));
    setValue(roundToDisplay(current + steps * step));
    return;
  }

  QDoubleSpinBox::stepBy(steps);
  setValue(roundToDisplay(value()));
}

} // namespace Avogadro::QtGui
