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
  }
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
