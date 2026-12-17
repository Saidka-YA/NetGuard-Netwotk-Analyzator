#include "results/device_inventory.h"
#include <QSplitter>

using namespace std;

DeviceInventory::DeviceInventory(QWidget* parent, const AuditEngine& engine) : QWidget(parent)
{
    devicesTable_ =
        TableFactory::create(this,
                             {"IP", "MAC", "Имя", "ARP", "TCP-ответ", "LLDP/CDP", "Открытые порты"},
                             {150, 178, 130, 145, 114, 110, 178});
    QVBoxLayout* layout = new QVBoxLayout(this);
    deviceCard_ = new QPlainTextEdit(this);
    deviceCard_->setReadOnly(true);

    deviceCard_->setPlaceholderText("Выберите устройство, чтобы увидеть источники данных и находки.");
    auto* splitter = new QSplitter(Qt::Vertical);
    splitter->addWidget(devicesTable_);
    splitter->addWidget(deviceCard_);
    splitter->setSizes({450, 135});
    splitter->setCollapsible(0, false);
    layout->addWidget(splitter);
    connect(devicesTable_,
            &QTableWidget::currentCellChanged,
            this,
            [this, &engine] { updateDeviceCard(engine.snapshot()); });
}

void DeviceInventory::refresh(const AuditSnapshot& snapshot)
{
    refreshDeviceTable(snapshot);
    updateDeviceCard(snapshot);
}

QString DeviceInventory::selectedAddress() const
{
    const QTableWidgetItem* selected = devicesTable_->item(devicesTable_->currentRow(), 0);
    return selected ? selected->text() : QString();
}

static QString arpSources(const Device& device)
{
    QStringList sources;
    if (device.arp_probe_reply)
        sources << "Ответ на запрос";
    if (device.passive_arp_seen)
        sources << "Фоновый ARP";
    if (device.arp_seen && sources.isEmpty())
        sources << "Наблюдался";
    return sources.isEmpty() ? "—" : sources.join("; ");
}

static QString openPorts(const Device& device)
{
    QStringList ports;
    for (const pair<const int, PortResult>& port : device.ports)
        if (port.second.state == "открыт")
            ports << QString::number(port.first);
    return ports.isEmpty() ? "—" : ports.join("; ");
}

void DeviceInventory::refreshDeviceTable(const AuditSnapshot& snapshot)
{
    devicesTable_->setRowCount(int(snapshot.devices.size()));
    for (int row = 0; row < int(snapshot.devices.size()); ++row)
    {
        const Device& device = snapshot.devices[size_t(row)];
        setTableRow(devicesTable_,
                    row,
                    {qs(device.ip),
                     qs(device.mac),
                     qs(device.name),
                     arpSources(device),
                     device.active_reply ? "Да" : "Нет",
                     device.lldp_seen  ? "LLDP"
                     : device.cdp_seen ? "CDP"
                                       : "—",
                     openPorts(device)});
    }
}
