#pragma once

#include "ui/audit_form.h"
#include "ui/audit_status.h"
#include "ui/catalog_dialog.h"
#include "ui/policy_tab.h"
#include "ui/report_dialog.h"
#include "ui/snmp_query.h"

#include <QMainWindow>
#include <QTimer>

class MainWindow : public QMainWindow
{
public:
    explicit MainWindow(const QStringList& arguments);

private:
    void addTools(QHBoxLayout* actions);
    void refreshUi();

    AuditEngine engine_;
    QTimer refreshTimer_;
    AuditForm* form_;
    AuditStatus* status_;
    ResultTabs* tabs_;
};
