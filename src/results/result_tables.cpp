#include "results/result_tabs.h"

using namespace std;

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
            setTableRow(
                portsTable_,
                row,
                {qs(device.ip),
                 QString::number(port.first),
                 port.second.state == "закрыт" ? QString("Соединение отклонено") : qs(port.second.state),
                 qs(port.second.banner)});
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
        setTableRow(neighborsTable_,
                    row,
                    {qs(neighbor.protocol),
                     qs(neighbor.name.empty() ? neighbor.chassis : neighbor.name),
                     qs(neighbor.port),
                     qs(neighbor.platform),
                     qs(neighbor.management_ip),
                     qs(neighbor.software),
                     qs(neighbor.source_mac)});
    }
}

void ResultTabs::refreshFindingTable(const AuditSnapshot& snapshot)
{
    findingsTable_->setRowCount(int(snapshot.findings.size()));
    for (int row = 0; row < int(snapshot.findings.size()); ++row)
    {
        const Finding& finding = snapshot.findings[size_t(row)];
        setTableRow(findingsTable_,
                    row,
                    {qs(finding.ip), qs(finding.severity), qs(finding.title), qs(finding.evidence)});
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
