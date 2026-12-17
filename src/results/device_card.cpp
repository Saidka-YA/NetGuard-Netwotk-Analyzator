#include "results/device_inventory.h"

using namespace std;

static void appendDeviceSources(QStringList& lines, const Device& device)
{
    if (!device.mac.empty())
        lines << "MAC из ARP: " + qs(device.mac);
    if (device.arp_probe_reply)
        lines << "Получен ответ ARP на адрес аудитора.";
    if (device.passive_arp_seen)
        lines << "Замечен фоновый ARP.";
    if (device.active_reply)
        lines << "Получен ответ на TCP-проверку.";
    if (device.icmp_reply)
        lines << "Получен ответ ICMP Echo.";
    if (device.lldp_seen)
        lines << "Получено объявление LLDP.";
    if (device.cdp_seen)
        lines << "Получено объявление CDP.";
    for (const pair<const string, string>& entry : device.observed_names)
        lines << qs(entry.first) + " → " + qs(entry.second);
}

static void appendDeviceFindings(QStringList& lines, const AuditSnapshot& snapshot, const Device& device)
{
    for (const Finding& finding : snapshot.findings)
        if (finding.ip == device.ip)
            lines << qs(finding.title) + "\n" + qs(finding.evidence);
}

static QString deviceDetails(const AuditSnapshot& snapshot, const Device& device)
{
    QStringList lines{qs(device.ip)};
    appendDeviceSources(lines, device);
    appendDeviceFindings(lines, snapshot, device);
    return lines.join('\n');
}

void DeviceInventory::updateDeviceCard(const AuditSnapshot& snapshot)
{
    const QString selected = selectedAddress();
    QString content;
    if (!selected.isEmpty())
    {
        for (const Device& device : snapshot.devices)
        {
            if (qs(device.ip) != selected)
                continue;
            content = deviceDetails(snapshot, device);
            break;
        }
    }
    if (deviceCard_->toPlainText() != content)
        deviceCard_->setPlainText(content);
}
