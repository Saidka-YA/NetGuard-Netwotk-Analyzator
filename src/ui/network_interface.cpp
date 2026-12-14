#include "ui/network_interface.h"

using namespace std;

QStringList available_interfaces()
{
    ifaddrs* list = nullptr;
    QStringList names;
    if (getifaddrs(&list) != 0)
        return names;

    for (ifaddrs* item = list; item; item = item->ifa_next)
    {
        if (!item->ifa_addr || item->ifa_addr->sa_family != AF_INET || !(item->ifa_flags & IFF_UP) ||
            (item->ifa_flags & IFF_LOOPBACK))
            continue;
        const QString name = QString::fromLatin1(item->ifa_name);
        if (!names.contains(name))
            names.push_back(name);
    }
    freeifaddrs(list);
    return names;
}

QString default_cidr(const QString& interface_name)
{
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0)
        return {};
    QString result;
    for (ifaddrs* it = list; it; it = it->ifa_next)
    {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET || interface_name != it->ifa_name)
            continue;
        uint32_t ip = ntohl(reinterpret_cast<sockaddr_in*>(it->ifa_addr)->sin_addr.s_addr);
        if (!it->ifa_netmask)
            break;
        uint32_t interface_mask = ntohl(reinterpret_cast<sockaddr_in*>(it->ifa_netmask)->sin_addr.s_addr);
        int prefix = 0;
        for (uint32_t bits = interface_mask; bits; bits <<= 1)
            prefix += int((bits & 0x80000000u) != 0);
        prefix = max(24, prefix);
        uint32_t requested_mask = prefix == 0 ? 0 : 0xffffffffu << (32 - prefix);
        uint32_t network = ip & requested_mask;
        in_addr address{htonl(network)};
        char text[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &address, text, sizeof text);
        result = QString::fromLatin1(text) + "/" + QString::number(prefix);
        break;
    }
    freeifaddrs(list);
    return result;
}
