#include "reports/report.h"

using DeviceIndex = QMap<QString, QJsonObject>;

static void appendChange(QJsonArray& changes, const QString& ip, const QString& event, const QString& detail)
{
    changes.append(QJsonObject{{"ip", ip}, {"event", event}, {"detail", detail}});
}

static QString reportRange(const QJsonObject& report)
{
    const QJsonObject config = report.value("config").toObject();
    return config.value("effective_cidr").toString(config.value("cidr").toString());
}

bool sameAuditScope(const QJsonObject& previous, const QJsonObject& current)
{
    uint32_t oldNetwork = 0;
    uint32_t oldMask = 0;
    uint32_t newNetwork = 0;
    uint32_t newMask = 0;
    return parse_cidr(reportRange(previous).toStdString(), oldNetwork, oldMask) &&
           parse_cidr(reportRange(current).toStdString(), newNetwork, newMask) && oldNetwork == newNetwork &&
           oldMask == newMask;
}

static DeviceIndex index_devices(const QJsonObject& report)
{
    QMap<QString, QJsonObject> result;
    const QString scope = reportRange(report);
    uint32_t network = 0, mask = 0;
    const bool scoped = parse_cidr(scope.toStdString(), network, mask);
    for (const QJsonValue& value : report.value("devices").toArray())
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
}

static QSet<int> open_ports(const QJsonObject& device)
{
    QSet<int> result;
    for (const QJsonValue& value : device.value("ports").toArray())
    {
        QJsonObject p = value.toObject();
        if (p.value("state").toString() == "открыт")
            result.insert(p.value("port").toInt());
    }
    return result;
}

QJsonArray compare_reports(const QJsonObject& previous, const QJsonObject& current)
{
    QJsonArray changes;

    DeviceIndex old_devices = index_devices(previous), new_devices = index_devices(current);
    for (DeviceIndex::const_iterator it = new_devices.cbegin(); it != new_devices.cend(); ++it)
    {
        const QString& ip = it.key();
        if (!old_devices.contains(ip))
        {
            appendChange(
                changes, ip, "Новый в наблюдении", "Адрес есть в текущем отчёте и отсутствует в предыдущем");
            continue;
        }
        QSet<int> old_ports = open_ports(old_devices[ip]), new_ports = open_ports(it.value());
        for (int port : new_ports - old_ports)
            appendChange(changes,
                         ip,
                         "Новый открытый порт",
                         "TCP/" + QString::number(port) + " открыт в текущем отчёте");
        for (int port : old_ports - new_ports)
            appendChange(changes,
                         ip,
                         "Порт не подтверждён",
                         "TCP/" + QString::number(port) +
                             " был открыт раньше; сейчас открытие не подтверждено");
        QString old_name = old_devices[ip].value("name").toString();
        QString new_name = it.value().value("name").toString();
        if (!old_name.isEmpty() && !new_name.isEmpty() && old_name != new_name)
            appendChange(changes, ip, "Изменилось имя", old_name + " → " + new_name);
    }
    for (DeviceIndex::const_iterator it = old_devices.cbegin(); it != old_devices.cend(); ++it)
        if (!new_devices.contains(it.key()))
            appendChange(changes,
                         it.key(),
                         "Не наблюдался повторно",
                         "Адрес был в предыдущем отчёте; текущая проверка его не подтвердила");
    return changes;
}
