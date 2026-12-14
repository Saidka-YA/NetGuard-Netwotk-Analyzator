#pragma once

#include "audit/audit.h"
#include "ui/application_helpers.h"
#include "ui/table_factory.h"
#include <QPlainTextEdit>
#include <QVBoxLayout>

class DeviceInventory : public QWidget
{
public:
    DeviceInventory(QWidget* parent, const AuditEngine& engine);
    void refresh(const AuditSnapshot& snapshot);
    QString selectedAddress() const;

private:
    void refreshDeviceTable(const AuditSnapshot& snapshot);
    void updateDeviceCard(const AuditSnapshot& snapshot);
    QTableWidget* devicesTable_;
    QPlainTextEdit* deviceCard_;
};
