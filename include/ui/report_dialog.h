#pragma once

#include "reports/report.h"
#include "results/result_tabs.h"
#include <QFileDialog>
#include <QJsonDocument>
#include <QMainWindow>
#include <QMessageBox>
#include <QPushButton>
#include <QStatusBar>

class ReportDialog : public QObject
{
public:
    ReportDialog(QMainWindow* window, ResultTabs* tabs, const AuditEngine& engine);
    void addActions(QHBoxLayout* actions);

private:
    void saveAuditReport();
    void writeAuditReport(const AuditSnapshot& snapshot, const QString& path);
    void compareAuditReports();
    bool readPreviousReport(QJsonObject& report);

    QMainWindow* window_;
    ResultTabs* tabs_;
    const AuditEngine& engine_;
};
