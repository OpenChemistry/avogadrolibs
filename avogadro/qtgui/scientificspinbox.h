/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#ifndef AVOGADRO_QTGUI_SCIENTIFICSPINBOX_H
#define AVOGADRO_QTGUI_SCIENTIFICSPINBOX_H

#include "avogadroqtguiexport.h"

#include <QtWidgets/QDoubleSpinBox>

namespace Avogadro::QtGui {

/**
 * @class ScientificSpinBox scientificspinbox.h
 * <avogadro/qtgui/scientificspinbox.h>
 * @brief A double spin box that shows values in scientific notation.
 *
 * Values are always shown with one nonzero digit before the decimal point and
 * precision() digits after it (for example 1.23e-5). The exponent is a pure
 * function of the value, so no state is kept between edits. Nonzero values
 * smaller than 10^minimumExponent() are shown against that exponent instead
 * (0.12e-6 for minimumExponent() == -6), and zero is shown as 0.00e0.
 *
 * The stored value always matches what is displayed: it is rounded to the
 * displayed significant figures.
 *
 * Stepping is adaptive (a step is one unit of the last displayed digit,
 * crossing decades smoothly). Near zero the step is a tenth of the mantissa
 * unit at minimumExponent().
 *
 * Do not call setDecimals(): it is managed from precision() and
 * minimumExponent(). Set those two before setting the range or value.
 */
class AVOGADROQTGUI_EXPORT ScientificSpinBox : public QDoubleSpinBox
{
  Q_OBJECT

public:
  explicit ScientificSpinBox(QWidget* parent = nullptr);

  /** Number of digits after the decimal point in the mantissa (0 to 15). */
  int precision() const { return m_precision; }
  void setPrecision(int digits);

  /** Smallest exponent shown in normalized form (-300 to 300). */
  int minimumExponent() const { return m_minimumExponent; }
  void setMinimumExponent(int exponent);

  /** @return @p value rounded to the significant figures that are displayed.
   * Non-finite values give zero. */
  double roundToDisplay(double value) const;

  /** Set the value after rounding it to what is displayed. */
  void setScientificValue(double value) { setValue(roundToDisplay(value)); }

  /** @return the current value as text in the C locale, with the displayed
   * precision (for example "1.00e-6"), suitable for input files. */
  QString valueString() const;

  QString textFromValue(double value) const override;
  double valueFromText(const QString& text) const override;
  QValidator::State validate(QString& input, int& pos) const override;
  void fixup(QString& input) const override;
  void stepBy(int steps) override;

private:
  struct Parts
  {
    double mantissa = 0.0;
    int exponent = 0;
  };

  void updateDecimals();
  Parts split(double value) const;
  QString format(double value, const QLocale& locale) const;
  QLocale numberLocale() const;
  QString stripAffixes(const QString& text) const;
  /** Parse text; Acceptable means a complete finite number in @p value. */
  QValidator::State parse(const QString& text, double& value) const;

  int m_precision = 2;
  int m_minimumExponent = -12;
};

} // namespace Avogadro::QtGui

#endif // AVOGADRO_QTGUI_SCIENTIFICSPINBOX_H
