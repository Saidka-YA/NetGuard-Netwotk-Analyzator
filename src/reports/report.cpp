#include "reports/report.h"

using namespace std;

static QJsonObject serializeConfig(const AuditSnapshot& s)
{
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
    return config;
}

static QJsonArray serializeDevices(const AuditSnapshot& s)
{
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
        for (const pair<const string, string>& entry : d.observed_names)
            observed_names[qs(entry.first)] = qs(entry.second);
        item["observed_names"] = observed_names;
        QJsonArray ports;
        for (const pair<const int, PortResult>& port : d.ports)
        {
            QJsonObject service;
            service["port"] = port.first;
            service["state"] = qs(port.second.state);
            service["banner"] = qs(port.second.banner);
            ports.append(service);
        }
        item["ports"] = ports;
        devices.append(item);
    }
    return devices;
}

static QJsonArray serializeNeighbors(const AuditSnapshot& s)
{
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
    return neighbors;
}

static QJsonArray serializeFindings(const AuditSnapshot& s)
{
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
    return findings;
}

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
    root["config"] = serializeConfig(s);
    root["devices"] = serializeDevices(s);
    root["neighbors"] = serializeNeighbors(s);
    root["findings"] = serializeFindings(s);
    return root;
}

bool validCveId(const QString& id)
{
    static const QRegularExpression id_pattern("^CVE-[0-9]{4}-[0-9]{4,}$");
    return id_pattern.match(id).hasMatch();
}

QList<Advisory> advisory_matches(const QJsonArray& database, const QString& cpe)
{

    QList<Advisory> results;
    for (const QJsonValue& entry : database)
    {
        const QJsonObject item = entry.toObject();
        const QString id = item.value("cve").toString();
        if (item.value("cpe").toString() != cpe || !validCveId(id))
            continue;
        const double score = item.value("cvss").toDouble(-1);
        results.append(Advisory{id,
                                score >= 0 && score <= 10 ? QString::number(score, 'f', 1) : QString("—"),
                                item.value("source").toString("Не указан")});
    }
    return results;
}
