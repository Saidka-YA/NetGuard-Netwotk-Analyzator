#include "main_window.h"

void MainWindow::updateDeviceCard(const AuditSnapshot& snapshot)
{
    const auto* selected = devicesTable_->item(devicesTable_->currentRow(), 0);
    QString content;
    if (selected)
    {
        for (const Device& device : snapshot.devices)
        {
            if (qs(device.ip) != selected->text())
                continue;
            content = deviceDetails(snapshot, device);
            break;
        }
    }
    if (deviceCard_->toPlainText() != content)
        deviceCard_->setPlainText(content);
}

QString MainWindow::deviceDetails(const AuditSnapshot& snapshot, const Device& device) const
{
    QStringList lines{qs(device.ip)};
    appendDeviceSources(lines, device);
    appendDeviceFindings(lines, snapshot, device);
    return lines.join('\n');
}

void MainWindow::appendDeviceSources(QStringList& lines, const Device& device) const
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
    for (const auto& [source, name] : device.observed_names)
        lines << qs(source) + " → " + qs(name);
}

void MainWindow::appendDeviceFindings(QStringList& lines,
                                      const AuditSnapshot& snapshot,
                                      const Device& device) const
{
    for (const Finding& finding : snapshot.findings)
        if (finding.ip == device.ip)
            lines << qs(finding.title) + "\n" + qs(finding.evidence);
}
