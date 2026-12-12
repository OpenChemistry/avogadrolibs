/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include <avogadro/qtgui/scientificspinbox.h>

#include <QtCore/QLocale>
#include <QtGui/QFontMetrics>
#include <QtWidgets/QApplication>

#include <cmath>
#include <limits>

using Avogadro::QtGui::ScientificSpinBox;

namespace {

/// A box with 2 digits, the given floor, and the given range.
void configure(ScientificSpinBox& box, int minExp = -12, double lo = -1.0e9,
               double hi = 1.0e9)
{
  box.setPrecision(2);
  box.setMinimumExponent(minExp);
  box.setRange(lo, hi);
}

std::string text(const ScientificSpinBox& box, double value)
{
  return box.textFromValue(value).toStdString();
}

QValidator::State state(const ScientificSpinBox& box, const char* input)
{
  QString copy = QString::fromUtf8(input);
  int pos = 0;
  return box.validate(copy, pos);
}

} // namespace

class ScientificSpinBoxTest : public ::testing::Test
{
protected:
  void SetUp() override
  {
    if (QApplication::instance() == nullptr)
      GTEST_SKIP() << "No QApplication available.";
    // Widgets take the default locale when built: pin it so the expected
    // text does not depend on the machine running the tests.
    m_savedLocale = QLocale();
    QLocale::setDefault(QLocale::c());
  }

  void TearDown() override { QLocale::setDefault(m_savedLocale); }

  QLocale m_savedLocale;
};

TEST_F(ScientificSpinBoxTest, DisplayNormalized)
{
  ScientificSpinBox box;
  configure(box);
  EXPECT_EQ("1.23e-5", text(box, 1.234e-5));
  EXPECT_EQ("1.00e6", text(box, 1.0e6));
  EXPECT_EQ("-9.90e-4", text(box, -9.9e-4));
  EXPECT_EQ("1.50e0", text(box, 1.5));
  EXPECT_EQ("0.00e0", text(box, 0.0));
}

TEST_F(ScientificSpinBoxTest, RoundingRenormalizes)
{
  ScientificSpinBox box;
  configure(box);
  EXPECT_EQ("1.00e-3", text(box, 9.996e-4));
  EXPECT_EQ("-1.00e-3", text(box, -9.996e-4));
  EXPECT_EQ("9.99e-4", text(box, 9.994e-4));
}

TEST_F(ScientificSpinBoxTest, BelowFloor)
{
  ScientificSpinBox box;
  configure(box, -6);
  EXPECT_EQ("0.12e-6", text(box, 1.23e-7));
  EXPECT_EQ("1.00e-6", text(box, 1.0e-6));
  EXPECT_EQ("-0.50e-6", text(box, -5.0e-7));
  EXPECT_EQ("0.00e0", text(box, 0.0));
}

TEST_F(ScientificSpinBoxTest, NeverShowsNonFinite)
{
  ScientificSpinBox box;
  configure(box);
  const double nan = std::numeric_limits<double>::quiet_NaN();
  const double inf = std::numeric_limits<double>::infinity();
  EXPECT_EQ("0.00e0", text(box, nan));
  EXPECT_EQ("0.00e0", text(box, inf));
  EXPECT_EQ(0.0, box.roundToDisplay(nan));
  EXPECT_EQ(0.0, box.roundToDisplay(-inf));
  // A denormal is far below the floor and rounds to zero.
  EXPECT_EQ("0.00e-12", text(box, std::numeric_limits<double>::denorm_min()));
}

TEST_F(ScientificSpinBoxTest, ValueFromTextRoundTrip)
{
  ScientificSpinBox box;
  configure(box);
  EXPECT_DOUBLE_EQ(2.5e-5, box.valueFromText(QStringLiteral("2.5e-5")));
  EXPECT_DOUBLE_EQ(2.5e-5, box.valueFromText(QStringLiteral("2.5E-5")));
  EXPECT_DOUBLE_EQ(2.5e-5, box.valueFromText(QStringLiteral("0.000025")));
  EXPECT_DOUBLE_EQ(2.5e-5, box.valueFromText(QStringLiteral("25e-6")));
  EXPECT_DOUBLE_EQ(-3.0, box.valueFromText(QStringLiteral("-3")));
  // Rounded to the displayed digits.
  EXPECT_DOUBLE_EQ(1.23e-5, box.valueFromText(QStringLiteral("1.2345e-5")));

  box.setValue(4.56e-7);
  EXPECT_DOUBLE_EQ(4.56e-7, box.value());
  EXPECT_EQ("4.56e-7", text(box, box.value()));
}

TEST_F(ScientificSpinBoxTest, PrefixAndSuffix)
{
  ScientificSpinBox box;
  configure(box);
  box.setPrefix(QStringLiteral("k = "));
  box.setSuffix(QStringLiteral(" eV"));
  EXPECT_DOUBLE_EQ(2.5e-5, box.valueFromText(QStringLiteral("k = 2.5E-5 eV")));
  EXPECT_EQ(QValidator::Acceptable, state(box, "k = 1e-3 eV"));
  EXPECT_EQ(QValidator::Intermediate, state(box, "k = 1e- eV"));
}

TEST_F(ScientificSpinBoxTest, ValidateStates)
{
  ScientificSpinBox box;
  configure(box, -12, -10.0, 100.0);
  for (const char* partial : { "", "-", "+", "1e", "1e-", "1.5e+", "." })
    EXPECT_EQ(QValidator::Intermediate, state(box, partial)) << partial;
  for (const char* ok :
       { "1", "1.", "1.e-5", "-3", "2.5e-5", "2.5E-5", ".5", "25e-6" })
    EXPECT_EQ(QValidator::Acceptable, state(box, ok)) << ok;
  // Complete but out of range, or overflowing.
  for (const char* range : { "1e3", "-11", "1e999" })
    EXPECT_EQ(QValidator::Intermediate, state(box, range)) << range;
  for (const char* bad : { "abc", "inf", "nan", "1,000", "1 2", "1e5e", "--1" })
    EXPECT_EQ(QValidator::Invalid, state(box, bad)) << bad;
}

TEST_F(ScientificSpinBoxTest, FixupClamps)
{
  ScientificSpinBox box;
  configure(box, -12, 0.0, 100.0);
  QString input = QStringLiteral("1e5");
  box.fixup(input);
  EXPECT_EQ("1.00e2", input.toStdString());
}

TEST_F(ScientificSpinBoxTest, SteppingCrossesDecades)
{
  ScientificSpinBox box;
  configure(box, -12, -1.0, 1.0);
  box.setValue(9.9e-4);
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(1.0e-3, box.value());
  box.stepBy(-1);
  EXPECT_DOUBLE_EQ(9.9e-4, box.value());
  box.setValue(-9.9e-4);
  box.stepBy(-1);
  EXPECT_DOUBLE_EQ(-1.0e-3, box.value());
  box.setValue(2.5e-4);
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(2.6e-4, box.value());
}

TEST_F(ScientificSpinBoxTest, SteppingFromZero)
{
  ScientificSpinBox box;
  configure(box, -4, -1.0, 1.0);
  box.setValue(0.0);
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(1.0e-5, box.value());
  EXPECT_EQ("0.10e-4", text(box, box.value()));
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(2.0e-5, box.value());
  box.stepBy(-2);
  EXPECT_DOUBLE_EQ(0.0, box.value());
  box.stepBy(-1);
  EXPECT_DOUBLE_EQ(-1.0e-5, box.value());

  // Down from exactly the floor steps by the floor step too.
  box.setValue(1.0e-4);
  box.stepBy(-1);
  EXPECT_DOUBLE_EQ(9.0e-5, box.value());
  EXPECT_EQ("0.90e-4", text(box, box.value()));
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(1.0e-4, box.value());
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(1.1e-4, box.value());
}

TEST_F(ScientificSpinBoxTest, SteppingRespectsRange)
{
  ScientificSpinBox box;
  configure(box, -4, 0.0, 0.5);
  box.setValue(0.0);
  box.stepBy(-1);
  EXPECT_DOUBLE_EQ(0.0, box.value());
  box.setValue(0.5);
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(0.5, box.value());

  // A limit just under a power of ten never shows a two-digit mantissa.
  configure(box, -4, 0.0, 9999.0);
  EXPECT_EQ("1.00e4", text(box, 9999.0));
}

TEST_F(ScientificSpinBoxTest, DecimalCommaLocale)
{
  ScientificSpinBox box;
  configure(box);
  box.setLocale(QLocale(QLocale::German));
  EXPECT_EQ("1,23e-5", text(box, 1.234e-5));
  EXPECT_EQ("1,00e6", text(box, 1.0e6));
  EXPECT_DOUBLE_EQ(2.5e-5, box.valueFromText(QStringLiteral("2,5e-5")));
  EXPECT_EQ(QValidator::Acceptable, state(box, "2,5e-5"));
  // A period is a digit separator in this locale.
  EXPECT_EQ(QValidator::Invalid, state(box, "2.5e-5"));
  // The C-locale string for input files never uses a comma.
  box.setValue(1.5e-3);
  EXPECT_EQ("1.50e-3", box.valueString().toStdString());
}

TEST_F(ScientificSpinBoxTest, SizeHintFitsWidestText)
{
  ScientificSpinBox box;
  configure(box, -12, -1.0e20, 1.0e20);
  const QFontMetrics fm(box.font());
  EXPECT_GE(box.sizeHint().width(),
            fm.horizontalAdvance(box.textFromValue(-9.99e19)));
}

TEST_F(ScientificSpinBoxTest, SteppingWithoutDecimals)
{
  ScientificSpinBox box;
  box.setPrecision(0);
  box.setMinimumExponent(-12);
  box.setRange(-1.0, 1.0);
  box.setValue(3.0e-5);
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(4.0e-5, box.value());
  box.setValue(9.0e-4);
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(1.0e-3, box.value());
  box.stepBy(-1);
  EXPECT_DOUBLE_EQ(9.0e-4, box.value());
  box.setValue(0.0);
  box.stepBy(1);
  EXPECT_DOUBLE_EQ(1.0e-12, box.value());
  EXPECT_EQ("1e-12", text(box, box.value()));
}

TEST_F(ScientificSpinBoxTest, RoundingNeverOverflows)
{
  ScientificSpinBox box;
  configure(box);
  const double largest = std::numeric_limits<double>::max();
  // 1.797...e308 rounds to 1.80e308, past the largest double.
  EXPECT_DOUBLE_EQ(1.79e308, box.roundToDisplay(largest));
  EXPECT_DOUBLE_EQ(-1.79e308, box.roundToDisplay(-largest));
  EXPECT_EQ("1.79e308", text(box, box.roundToDisplay(largest)));
}

TEST_F(ScientificSpinBoxTest, NativeDigitLocales)
{
  for (const QLocale& locale :
       { QLocale(QLocale::Arabic, QLocale::Egypt),
         QLocale(QLocale::Persian, QLocale::Iran),
         QLocale(QLocale::Bengali, QLocale::Bangladesh) }) {
    ScientificSpinBox box;
    configure(box);
    box.setLocale(locale);
    // The box must accept its own text, digits and signs included.
    for (double value : { -1.23e-5, 4.56e7 }) {
      QString shown = box.textFromValue(value);
      int pos = 0;
      EXPECT_EQ(QValidator::Acceptable, box.validate(shown, pos))
        << locale.name().toStdString() << " " << shown.toStdString();
      EXPECT_DOUBLE_EQ(value, box.valueFromText(shown))
        << locale.name().toStdString();
    }
    // ASCII digits still work (the decimal point stays the locale's own).
    EXPECT_DOUBLE_EQ(2.5e-5, box.valueFromText(QStringLiteral("25e-6")))
      << locale.name().toStdString();
  }
}

TEST_F(ScientificSpinBoxTest, RangeBoundsAreDisplayed)
{
  ScientificSpinBox box;
  configure(box, -12, 0.0, 0.12345);
  EXPECT_DOUBLE_EQ(0.123, box.maximum());
  // Clamping lands on the displayed bound, so text and value agree.
  box.setScientificValue(0.1235);
  EXPECT_DOUBLE_EQ(0.123, box.value());
  EXPECT_EQ("1.23e-1", text(box, box.value()));
  box.setValue(0.12);
  box.stepBy(5);
  EXPECT_DOUBLE_EQ(0.123, box.value());

  // Rounded inward on both sides, across a decade, and kept when exact.
  box.setMinimum(-0.12345);
  EXPECT_DOUBLE_EQ(-0.123, box.minimum());
  box.setMaximum(0.9999e-3);
  EXPECT_DOUBLE_EQ(9.99e-4, box.maximum());
  box.setMaximum(0.123);
  EXPECT_DOUBLE_EQ(0.123, box.maximum());

  // A coarser precision re-rounds the bounds.
  box.setPrecision(4);
  box.setRange(0.0, 0.12345);
  EXPECT_DOUBLE_EQ(0.12345, box.maximum());
  box.setPrecision(2);
  EXPECT_DOUBLE_EQ(0.123, box.maximum());
}
