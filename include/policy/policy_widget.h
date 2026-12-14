#pragma once

#include "policy/policy_check.h"
#include "policy/policy_module.h"
#include "ui/table_factory.h"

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

class PolicyWidget : public QWidget
{
public:
    explicit PolicyWidget(QWidget* parent);

private:
    QLineEdit *management, *internal;
    QComboBox* point;
    QTableWidget* table;
    QLabel* summary;
    QPushButton *start, *save;
    Evidence admin, guest;
    Target service;
    void buildForm(QVBoxLayout* layout);
    void buildTable(QVBoxLayout* layout);
    void resetEvidence();
    void runCheck();
    void updateTable();
    void saveReport();
    void compareReport();
};
