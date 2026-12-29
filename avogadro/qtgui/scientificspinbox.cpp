/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "scientificspinbox.h"

#include <QtCore/QLocale>
#include <QtCore/QRegularExpression>
#include <QtWidgets/QStyle>

#include <algorithm>
#include <cmath>
#include <limits>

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
  // Keep the bounds and the value on displayed numbers at the new precision.
  setRange(minimum(), maximum());
  setValue(roundToDisplay(value()));
}

void ScientificSpinBox::setMinimum(double minimum)
{
  QDoubleSpinBox::setMinimum(displayedBound(minimum, false));
}

void ScientificSpinBox::setMaximum(double maximum)
{
  QDoubleSpinBox::setMaximum(displayedBound(maximum, true));
}

void ScientificSpinBox::setRange(double minimum, double maximum)
{
  QDoubleSpinBox::setRange(displayedBound(minimum, false),
                           displayedBound(maximum, true));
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

double ScientificSpinBox::compose(Parts parts) const
{
  if (parts.mantissa == 0.0)
    return 0.0;
  // Going through text gives the double nearest to the displayed number.
  for (int attempt = 0; attempt < 2; ++attempt) {
    const QString text = QString::number(parts.mantissa, 'f', m_precision) +
                         QLatin1Char('e') + QString::number(parts.exponent);
    bool ok = false;
    const double result = text.toDouble(&ok);
    if (ok && std::isfinite(result))
      return result;
    // The text is well formed, and its smallest magnitude (1e-315) parses, so
    // only overflow gets here: a value near the largest double rounded up
    // past it. Use the displayed number one unit closer to zero instead.
    parts.mantissa -= std::copysign(pow10(-m_precision), parts.mantissa);
  }
  return std::copysign(std::numeric_limits<double>::max(), parts.mantissa);
}

double ScientificSpinBox::roundToDisplay(double value) const
{
  if (!std::isfinite(value))
    return 0.0;
  return compose(split(value));
}

double ScientificSpinBox::displayedBound(double value, bool below) const
{
  if (std::isnan(value))
    return 0.0;
  if (std::isinf(value))
    value = std::copysign(std::numeric_limits<double>::max(), value);

  Parts parts = split(value);
  const double nearest = compose(parts);
  if (below ? nearest <= value : nearest >= value)
    return nearest;

  // The nearest displayed number is on the wrong side: take its neighbor.
  const double unit = pow10(-m_precision);
  const double edge = below ? 1.0 : -1.0;
  if (parts.mantissa == 0.0) {
    parts.exponent = m_minimumExponent;
    parts.mantissa = below ? -unit : unit;
  } else if (parts.mantissa == edge && parts.exponent > m_minimumExponent) {
    // 1.00e-3 steps down to 9.99e-4, not 0.99e-3.
    --parts.exponent;
    parts.mantissa = below ? 10.0 - unit : unit - 10.0;
  } else {
    parts.mantissa += below ? -unit : unit;
  }
  return compose(parts);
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

bool ScientificSpinBox::toAscii(const QString& text, QString& plain) const
{
  const QLocale loc = numberLocale();
  // Whole locale tokens first: signs can carry a direction mark (U+061C "-"
  // in Arabic, U+200E U+2212 in Persian).
  const QString tokens[] = { loc.negativeSign(), loc.positiveSign(),
                             loc.decimalPoint() };
  const QLatin1Char ascii[] = { QLatin1Char('-'), QLatin1Char('+'),
                                QLatin1Char('.') };
  const QList<uint> zeroDigit = loc.zeroDigit().toUcs4();
  const char32_t zero = zeroDigit.isEmpty() ? U'0' : zeroDigit.front();

  const QString input = stripAffixes(text);
  plain.clear();
  qsizetype i = 0;
  while (i < input.size()) {
    bool matched = false;
    for (int t = 0; t < 3; ++t) {
      if (!tokens[t].isEmpty() &&
          QStringView(input).sliced(i).startsWith(tokens[t])) {
        plain += ascii[t];
        i += tokens[t].size();
        matched = true;
        break;
      }
    }
    if (matched)
      continue;

    char32_t code = input.at(i).unicode();
    qsizetype length = 1;
    if (input.at(i).isHighSurrogate() && i + 1 < input.size() &&
        input.at(i + 1).isLowSurrogate()) {
      code = QChar::surrogateToUcs4(input.at(i), input.at(i + 1));
      length = 2;
    }
    if (code >= U'0' && code <= U'9')
      plain += QChar(static_cast<char16_t>(code));
    else if (code >= zero && code <= zero + 9)
      plain += QLatin1Char(static_cast<char>('0' + (code - zero)));
    else if (code == U'e' || code == U'E')
      plain += QLatin1Char('e');
    else if (code == U'-' || code == U'+')
      plain += QChar(static_cast<char16_t>(code));
    else
      return false; // group separators, "inf", "nan", ...
    i += length;
  }
  return true;
}

QValidator::State ScientificSpinBox::parse(const QString& text,
                                           double& value) const
{
  QString plain;
  if (!toAscii(text, plain))
    return QValidator::Invalid;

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
  const Parts parts = split(current);
  int exponent = parts.exponent;
  if (parts.mantissa == 0.0) {
    exponent = m_minimumExponent; // zero, or rounds to it, below the floor
  } else if (std::fabs(parts.mantissa) == 1.0 && exponent > m_minimumExponent &&
             (current > 0.0) != (steps > 0)) {
    // Toward zero from a power of ten: 1.00e-3 down gives 9.90e-4.
    --exponent;
  }
  // Change the first digit after the point, or the leading digit when no
  // decimals are shown, so every step changes the displayed text.
  const double step = pow10(exponent - std::min(m_precision, 1));
  // Qt clamps to the range, whose bounds are displayed numbers.
  setValue(roundToDisplay(current + steps * step));
  if (style()->styleHint(QStyle::SH_SpinBox_SelectOnStep, nullptr, this))
    selectAll();
}

} // namespace Avogadro::QtGui
