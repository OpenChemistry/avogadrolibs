/******************************************************************************
  This source file is part of the Avogadro project.
  This source code is released under the 3-Clause BSD License, (see "LICENSE").
******************************************************************************/

#include "selectiontoolwidget.h"
#include "ui_selectiontoolwidget.h"

#include <QtWidgets/QColorDialog>

namespace Avogadro::QtPlugins {

SelectionToolWidget::SelectionToolWidget(QWidget* parent)
  : QWidget(parent), m_ui(new Ui::SelectionToolWidget)
{
  m_ui->setupUi(this);
  setDropDown(0, 1);
  connect(m_ui->applyColorButton, &QPushButton::clicked, this,
          &SelectionToolWidget::userClickedColor);
}

SelectionToolWidget::~SelectionToolWidget()
{
  delete m_ui;
}

void SelectionToolWidget::setDropDown(size_t current, size_t max)
{
  // disconnect the signal so we don't send it accidentally
  disconnect(m_ui->changeLayerDropDown, nullptr, nullptr, nullptr);
  m_ui->changeLayerDropDown->clear();
  for (size_t i = 0; i < max; ++i) {
    m_ui->changeLayerDropDown->addItem(QString::number(i + 1));
  }
  m_ui->changeLayerDropDown->addItem(tr("New Layer"));
  if (current != static_cast<size_t>(m_ui->changeLayerDropDown->currentIndex()))
    m_ui->changeLayerDropDown->setCurrentIndex(static_cast<int>(current));

  // reconnect the signal
  connect(m_ui->changeLayerDropDown, &QComboBox::currentIndexChanged, this,
          &SelectionToolWidget::changeLayer);
}

void SelectionToolWidget::userClickedColor()
{
  QColorDialog dlg(this);

  QPalette pal = m_ui->applyColorButton->palette();
  dlg.setCurrentColor(pal.color(QPalette::Button));

  if (dlg.exec()) {
    QColor new_color = dlg.currentColor();
    pal.setColor(QPalette::Button, new_color);
    m_ui->applyColorButton->setPalette(pal);
    m_ui->applyColorButton->update();

    Vector3ub color;
    color[0] = static_cast<unsigned char>(new_color.red());
    color[1] = static_cast<unsigned char>(new_color.green());
    color[2] = static_cast<unsigned char>(new_color.blue());

    emit colorApplied(color);
  }
}

} // namespace Avogadro::QtPlugins
