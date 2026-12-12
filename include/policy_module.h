#pragma once

#include "policy_check.h"

#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QSaveFile>
#include <QTableWidget>
#include <QThread>
#include <QVBoxLayout>
#include <memory>

using CreatePolicyWidget = QWidget* (*)(QWidget*);
extern "C" Q_DECL_EXPORT QWidget* create_policy_widget(QWidget* parent);
