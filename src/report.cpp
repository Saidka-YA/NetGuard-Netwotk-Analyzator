#include "report.h"

using namespace std;

QJsonObject report_object(const AuditSnapshot& s)
{
    QJsonObject root;
    root["schema_version"] = 1;
    root["created_at"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    root["status"] = qs(s.status);
    root["passive_enabled"] = s.passive_enabled;
    root["arp_probe_enabled"] = s.arp_probe_enabled;
    root["capture_message"] = qs(s.capture_message);
    root["scanned"] = qint64(s.scanned);
    root["total"] = qint64(s.total);
    QJsonObject config;
    config["interface"] = qs(s.config.interface_name);
    config["cidr"] = qs(s.config.cidr);
    config["effective_cidr"] = qs(s.effective_cidr);
    config["capture_seconds"] = s.config.capture_seconds;
    config["icmp_requested"] = s.config.icmp;
    config["pcap_requested"] = !s.config.pcap_path.empty();
    QJsonArray selected_ports;
    for (int port : s.config.ports)
        selected_ports.append(port);
    config["ports"] = selected_ports;
    root["config"] = config;
    QJsonArray devices;
    for (const Device& d : s.devices)
    {
        QJsonObject item;
        item["ip"] = qs(d.ip);
        item["mac"] = qs(d.mac);
        item["name"] = qs(d.name);
        item["arp_seen"] = d.arp_seen;
        item["arp_probe_reply"] = d.arp_probe_reply;
        item["passive_arp_seen"] = d.passive_arp_seen;
        item["active_tcp_reply"] = d.active_reply;
        item["icmp_reply"] = d.icmp_reply;
        item["lldp_seen"] = d.lldp_seen;
        item["cdp_seen"] = d.cdp_seen;
        QJsonArray observed_services;
        for (int port : d.observed_tcp_services)
            observed_services.append(port);
        item["observed_tcp_services"] = observed_services;
        QJsonObject observed_names;
        for (const auto& [protocol, name] : d.observed_names)
            observed_names[qs(protocol)] = qs(name);
        item["observed_names"] = observed_names;
        QJsonArray ports;
        for (const auto& [number, p] : d.ports)
        {
            QJsonObject service;
            service["port"] = number;
            service["state"] = qs(p.state);
            service["banner"] = qs(p.banner);
            ports.append(service);
        }
        item["ports"] = ports;
        devices.append(item);
    }
    root["devices"] = devices;
    QJsonArray neighbors;
    for (const Neighbor& n : s.neighbors)
    {
        QJsonObject item;
        item["protocol"] = qs(n.protocol);
        item["chassis"] = qs(n.chassis);
        item["port"] = qs(n.port);
        item["name"] = qs(n.name);
        item["platform"] = qs(n.platform);
        item["management_ip"] = qs(n.management_ip);
        item["software"] = qs(n.software);
        item["source_mac"] = qs(n.source_mac);
        neighbors.append(item);
    }
    root["neighbors"] = neighbors;
    QJsonArray findings;
    for (const Finding& f : s.findings)
    {
        QJsonObject item;
        item["ip"] = qs(f.ip);
        item["severity"] = qs(f.severity);
        item["title"] = qs(f.title);
        item["evidence"] = qs(f.evidence);
        findings.append(item);
    }
    root["findings"] = findings;
    return root;
}

QJsonArray compare_reports(const QJsonObject& previous, const QJsonObject& current)
{
    QJsonArray changes;
    auto index_devices = [](const QJsonObject& report)
    {
        QMap<QString, QJsonObject> result;
        const auto config = report.value("config").toObject();
        const auto scope = config.value("effective_cidr").toString(config.value("cidr").toString());
        uint32_t network = 0, mask = 0;
        const bool scoped = parse_cidr(scope.toStdString(), network, mask);
        for (const auto& value : report.value("devices").toArray())
        {
            QJsonObject d = value.toObject();
            QString ip = d.value("ip").toString();
            in_addr parsed{};
            if (scoped && (inet_pton(AF_INET, ip.toLatin1().constData(), &parsed) != 1 ||
                           (ntohl(parsed.s_addr) & mask) != network))
                continue;
            if (!ip.isEmpty())
                result[ip] = d;
        }
        return result;
    };
    auto open_ports = [](const QJsonObject& device)
    {
        QSet<int> result;
        for (const auto& value : device.value("ports").toArray())
        {
            QJsonObject p = value.toObject();
            if (p.value("state").toString() == "открыт")
                result.insert(p.value("port").toInt());
        }
        return result;
    };
    auto add = [&](const QString& ip, const QString& event, const QString& detail)
    { changes.append(QJsonObject{{"ip", ip}, {"event", event}, {"detail", detail}}); };
    auto old_devices = index_devices(previous), new_devices = index_devices(current);
    for (auto it = new_devices.cbegin(); it != new_devices.cend(); ++it)
    {
        const QString& ip = it.key();
        if (!old_devices.contains(ip))
        {
            add(ip, "Новый в наблюдении", "Адрес есть в текущем отчёте и отсутствует в предыдущем");
            continue;
        }
        QSet<int> old_ports = open_ports(old_devices[ip]), new_ports = open_ports(it.value());
        for (int port : new_ports - old_ports)
            add(ip, "Новый открытый порт", "TCP/" + QString::number(port) + " открыт в текущем отчёте");
        for (int port : old_ports - new_ports)
            add(ip,
                "Порт не подтверждён",
                "TCP/" + QString::number(port) + " был открыт раньше; сейчас открытие не подтверждено");
        QString old_name = old_devices[ip].value("name").toString();
        QString new_name = it.value().value("name").toString();
        if (!old_name.isEmpty() && !new_name.isEmpty() && old_name != new_name)
            add(ip, "Изменилось имя", old_name + " → " + new_name);
    }
    for (auto it = old_devices.cbegin(); it != old_devices.cend(); ++it)
        if (!new_devices.contains(it.key()))
            add(it.key(),
                "Не наблюдался повторно",
                "Адрес был в предыдущем отчёте; текущая проверка его не подтвердила");
    return changes;
}

QStringList advisory_matches(const QJsonArray& database, const QString& cpe)
{
    static const QRegularExpression id_pattern("^CVE-[0-9]{4}-[0-9]{4,}$");
    QStringList results;
    for (const auto& entry : database)
    {
        const auto item = entry.toObject();
        const auto id = item.value("cve").toString();
        if (item.value("cpe").toString() != cpe || !id_pattern.match(id).hasMatch())
            continue;
        const double score = item.value("cvss").toDouble(-1);
        QString line = id;
        if (score >= 0 && score <= 10)
            line += " · CVSS " + QString::number(score, 'f', 1);
        line += "\n" + item.value("source").toString();
        results << line;
    }
    return results;
}