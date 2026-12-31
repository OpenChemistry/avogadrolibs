/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include <gtest/gtest.h>

#include "scriptchargemodel.h"

#include <QtCore/QVariantMap>

using Avogadro::QtPlugins::ScriptChargeModel;

namespace {

QVariantMap metadataWithElements(const QString& elements)
{
  QVariantMap metadata;
  metadata["identifier"] = "test";
  metadata["model-name"] = "Test";
  metadata["input-format"] = "cjson";
  QVariantMap support;
  support["charges"] = true;
  support["elements"] = elements;
  metadata["support"] = support;
  return metadata;
}

} // namespace

// Entries after the first range used to be dropped.
TEST(ScriptChargesCommandTest, elementsAfterRange)
{
  ScriptChargeModel model;
  model.readMetaData(metadataWithElements("1, 5-9, 14-17, 53"));
  ASSERT_TRUE(model.isValid());

  const auto elements = model.elements();
  for (int element : { 1, 5, 9, 14, 17, 53 })
    EXPECT_TRUE(elements.test(element)) << "element " << element;
  for (int element : { 2, 4, 10, 13, 18, 52, 54 })
    EXPECT_FALSE(elements.test(element)) << "element " << element;
}
