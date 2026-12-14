#pragma once

#include "results/device_inventory.h"
#include <QColor>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QTabWidget>

class ResultTabs : public QTabWidget
{
public:
    ResultTabs(QWidget* parent, const AuditEngine& engine);
    void refresh(const AuditSnapshot& snapshot);
    void showAuditChanges(const QJsonArray& changes);
    QString selectedAddress() const;

private:
    void buildNeighborTab();
    void refreshPortTable(const AuditSnapshot& snapshot);
    void refreshNeighborTable(const AuditSnapshot& snapshot);
    void refreshFindingTable(const AuditSnapshot& snapshot);
    void colorFindingSeverity(int row, const string& severity);

    DeviceInventory* inventory_;
    QTableWidget* portsTable_ = nullptr;
    QTableWidget* neighborsTable_ = nullptr;
    QTableWidget* findingsTable_ = nullptr;
    QTableWidget* changesTable_ = nullptr;
};
