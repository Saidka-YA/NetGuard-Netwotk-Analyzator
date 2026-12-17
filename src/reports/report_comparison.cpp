#include "reports/report.h"
#include <algorithm>

using namespace std;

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

static QMap<int, QString> portStates(const QJsonObject& device)
{
    QMap<int, QString> result;
    for (const auto& item : device["ports"].toArray())
    {
        const auto port = item.toObject();
        const auto state = port["state"].toString();
        result[port["port"].toInt()] = state == "закрыт" ? "соединение отклонено" : state;
    }
    return result;
}

static QSet<int> selectedPorts(const QJsonObject& report)
{
    QSet<int> ports;
    for (const auto& port : report["config"].toObject()["ports"].toArray())
        ports.insert(port.toInt());
    return ports;
}

QJsonArray compare_reports(const QJsonObject& previous, const QJsonObject& current)
{
    QJsonArray changes;

    const auto previousPorts = selectedPorts(previous), currentPorts = selectedPorts(current);
    if (previousPorts != currentPorts)
        appendChange(changes,
                     "—",
                     "Изменился набор портов",
                     "Добавлено: " + QString::number((currentPorts - previousPorts).size()) +
                         ". Исключено: " + QString::number((previousPorts - currentPorts).size()) +
                         ". Для этих портов сравнение ограничено.");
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
        const auto a = portStates(old_devices[ip]), b = portStates(it.value());
        QSet<int> ports;
        for (int p : a.keys())
            ports.insert(p);
        for (int p : b.keys())
            ports.insert(p);
        auto ordered = ports.values();
        sort(ordered.begin(), ordered.end());
        for (int p : ordered)
        {
            if (a.value(p) == b.value(p))
                continue;
            const bool missing = (!currentPorts.isEmpty() && !currentPorts.contains(p)) ||
                                 (!previousPorts.isEmpty() && !previousPorts.contains(p));
            const QString event = missing                  ? "Разный охват проверки"
                                  : b.value(p) == "открыт" ? "Новый открытый порт"
                                  : a.value(p) == "открыт" ? "Порт не подтверждён"
                                                           : "Изменился ответ";
            appendChange(changes,
                         ip,
                         event,
                         "TCP/" + QString::number(p) + ": " + a.value(p, "нет данных") + " → " +
                             b.value(p, "нет данных"));
        }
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
