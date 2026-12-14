#pragma once
#include "reports/report.h"
#include <QApplication>
#include <QFileDialog>
#include <QInputDialog>
#include <QJsonDocument>
#include <QMessageBox>

class CatalogDialog
{
public:
    explicit CatalogDialog(QWidget* parent) : parent_(parent) {}
    void checkCveCatalog();

private:
    QWidget* parent_;
    QString promptCpe();
    bool readCveCatalog(QJsonArray& catalog);
    void showCveMatches(const QJsonArray& catalog, const QString& cpe);
};
