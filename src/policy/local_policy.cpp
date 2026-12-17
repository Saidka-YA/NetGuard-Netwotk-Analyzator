#include "policy/local_policy.h"
#include <QDateTime>
#include <QFile>
#include <QHostAddress>
#include <QRegularExpression>
#include <QSysInfo>
#include <QtEndian>
#include <cstring>

using namespace std;

namespace
{
struct Setting
{
    QString file, label;
    int maximum;
};

const QMap<QString, Setting> settings{
    {"local.forwarding", {"ip_forward", "Linux · пересылка IPv4 включена", 1}},
    {"local.syncookies", {"tcp_syncookies", "Linux · TCP SYN cookies включены", 2}},
    {"local.ignore_broadcast",
     {"icmp_echo_ignore_broadcasts", "Linux · широковещательный ICMP Echo игнорируется", 1}}};

struct SocketTable
{
    QSet<int> bound, external;
    bool complete = false;
};

// /proc/net хранит каждый 32-битный блок адреса в порядке байтов машины.
bool readSockets(const QString& path, bool ipv6, bool tcp, SocketTable& table)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || !file.readLine().contains("local_address"))
        return false;
    for (;;)
    {
        const auto line = file.readLine();
        if (line.isNull())
            return file.error() == QFileDevice::NoError;
        const auto fields = line.simplified().split(' ');
        if (fields.size() < 4)
            return false;
        if (tcp && fields[3] != "0A")
            continue;
        const auto parts = fields[1].split(':');
        if (parts.size() != 2 || parts[0].size() != (ipv6 ? 32 : 8) || parts[1].size() != 4)
            return false;
        bool ok = false;
        const auto port = parts[1].toUShort(&ok, 16);
        if (!ok)
            return false;
        Q_IPV6ADDR bytes{};
        for (int i = 0; i < parts[0].size(); i += 8)
        {
            const auto word = parts[0].mid(i, 8).toUInt(&ok, 16);
            if (!ok)
                return false;
            memcpy(bytes.c + i / 2, &word, 4);
        }
        const QHostAddress address(ipv6 ? QHostAddress(bytes)
                                        : QHostAddress(qFromBigEndian<quint32>(bytes.c)));
        bool mapped = false;
        const auto v4 = address.toIPv4Address(&mapped);
        table.bound.insert(port);
        if (!(mapped ? QHostAddress(v4) : address).isLoopback())
            table.external.insert(port);
    }
}
} // namespace

QString localLabel(const QString& key)
{
    if (settings.contains(key))
        return settings.value(key).label;
    static const QRegularExpression pattern(R"(^local\.(udp|tcp)\.(bound|external)\.([1-9][0-9]{0,4})\z)");
    const auto m = pattern.match(key);
    if (!m.hasMatch() || m.captured(3).toInt() > 65535)
        return {};
    return "Этот ПК · " + m.captured(1).toUpper() + "/" + m.captured(3) +
           (m.captured(1) == "udp" ? " привязан" : " слушает") +
           (m.captured(2) == "external" ? " вне loopback" : "");
}

QStringList localHelp()
{
    QStringList lines{"Этот компьютер · Linux · IPv4 и IPv6",
                      "local.udp.bound.5353 — есть привязка UDP к порту, включая клиентские сокеты.",
                      "local.tcp.bound.443 — есть слушающий TCP-сокет.",
                      "Вместо bound укажите external для привязок вне loopback, включая все адреса.",
                      "Замените номер порта на 1–65535. Доступ извне и правила фильтрации не определяются."};
    for (auto it = settings.cbegin(); it != settings.cend(); ++it)
        lines << it.key() + "   ·   " + it.value().label;
    return lines;
}

LocalEvidence collectLocal(const QSet<QString>& inputs, const QString& root)
{
    LocalEvidence out;
    out.host = QSysInfo::machineHostName();
    out.time = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    QMap<QString, SocketTable> cache;
    for (const auto& key : inputs)
    {
        if (!key.startsWith("local.") || localLabel(key).isEmpty())
            continue;
        auto& result = out.results[key];
        if (settings.contains(key))
        {
            const auto s = settings.value(key);
            QFile file(root + "/sys/net/ipv4/" + s.file);
            bool ok = false;
            const int v = file.open(QIODevice::ReadOnly) ? file.readLine().trimmed().toInt(&ok) : -1;
            if (ok && v >= 0 && v <= s.maximum)
            {
                result.value = v != 0;
                result.detail = s.file + " = " + QString::number(v);
            }
            else
                result.detail = s.file + " недоступен";
            continue;
        }
        const auto proto = key.section('.', 1, 1);
        if (!cache.contains(proto))
        {
            auto& table = cache[proto];
            const auto path = root + "/net/" + proto;
            const bool v4 = readSockets(path, false, proto == "tcp", table);
            const bool v6 = readSockets(path + "6", true, proto == "tcp", table);
            table.complete = v4 && v6;
        }
        const auto& table = cache[proto];
        const int port = key.section('.', 3, 3).toInt();
        const bool external = key.section('.', 2, 2) == "external";
        const bool found = (external ? table.external : table.bound).contains(port);
        if (found || table.complete)
            result.value = found;
        result.detail = localLabel(key) + " — " +
                        (found            ? "да"
                         : table.complete ? "нет"
                                          : "неполные таблицы IPv4/IPv6");
    }
    return out;
}
