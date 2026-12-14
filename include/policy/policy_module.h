#pragma once

#include <QWidget>

using CreatePolicyWidget = QWidget* (*)(QWidget*);
extern "C" Q_DECL_EXPORT QWidget* create_policy_widget(QWidget* parent);
