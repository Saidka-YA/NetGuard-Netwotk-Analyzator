#include "results/result_tabs.h"

void ResultTabs::refresh(const AuditSnapshot& snapshot)
{
    inventory_->refresh(snapshot);
    refreshPortTable(snapshot);
    refreshNeighborTable(snapshot);
    refreshFindingTable(snapshot);
}

void ResultTabs::refreshPortTable(const AuditSnapshot& snapshot)
{
    int rows = 0;
    for (const Device& device : snapshot.devices)
        rows += int(device.ports.size());
    portsTable_->setRowCount(rows);

    int row = 0;
    for (const Device& device : snapshot.devices)
    {
        for (const pair<const int, PortResult>& port : device.ports)
        {
            cell(portsTable_, row, 0, qs(device.ip));
            cell(portsTable_, row, 1, QString::number(port.first));
            cell(portsTable_, row, 2, qs(port.second.state));
            cell(portsTable_, row, 3, qs(port.second.banner));
            ++row;
        }
    }
}

void ResultTabs::refreshNeighborTable(const AuditSnapshot& snapshot)
{
    neighborsTable_->setRowCount(int(snapshot.neighbors.size()));
    for (int row = 0; row < int(snapshot.neighbors.size()); ++row)
    {
        const Neighbor& neighbor = snapshot.neighbors[size_t(row)];
        cell(neighborsTable_, row, 0, qs(neighbor.protocol));
        cell(neighborsTable_, row, 1, qs(neighbor.name.empty() ? neighbor.chassis : neighbor.name));
        cell(neighborsTable_, row, 2, qs(neighbor.port));
        cell(neighborsTable_, row, 3, qs(neighbor.platform));
        cell(neighborsTable_, row, 4, qs(neighbor.management_ip));
        cell(neighborsTable_, row, 5, qs(neighbor.software));
        cell(neighborsTable_, row, 6, qs(neighbor.source_mac));
    }
}

void ResultTabs::refreshFindingTable(const AuditSnapshot& snapshot)
{
    findingsTable_->setRowCount(int(snapshot.findings.size()));
    for (int row = 0; row < int(snapshot.findings.size()); ++row)
    {
        const Finding& finding = snapshot.findings[size_t(row)];
        cell(findingsTable_, row, 0, qs(finding.ip));
        cell(findingsTable_, row, 1, qs(finding.severity));
        cell(findingsTable_, row, 2, qs(finding.title));
        cell(findingsTable_, row, 3, qs(finding.evidence));
        colorFindingSeverity(row, finding.severity);
    }
}

void ResultTabs::colorFindingSeverity(int row, const string& severity)
{
    QTableWidgetItem* item = findingsTable_->item(row, 1);
    if (!item)
        return;
    if (severity == "Высокий")
        item->setBackground(QColor("#603139"));
    else if (severity == "Средний")
        item->setBackground(QColor("#574323"));
}
