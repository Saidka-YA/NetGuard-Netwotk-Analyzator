#include "audit/audit_findings.h"

using namespace std;

static void appendPortFindings(const Device& d, vector<Finding>& findings)
{
    for (const pair<const int, PortResult>& entry : d.ports)
    {
        const int port = entry.first;
        const PortResult& p = entry.second;
        if (p.state != "открыт")
            continue;
        if (port == 23)
            findings.push_back({d.ip,
                                "Средний",
                                "Доступен TCP/23, типичный порт Telnet",
                                "TCP/23 открыт. Подтвердите протокол по конфигурации. Если это "
                                "Telnet, замените его на SSH."});
        else if (port == 21)
            findings.push_back({d.ip,
                                "Средний",
                                "Доступен TCP/21, типичный порт FTP",
                                "TCP/21 открыт. Подтвердите протокол и проверьте защиту учётных данных."});
        if (p.banner.rfind("HTTP/", 0) == 0)
            findings.push_back({d.ip,
                                "Информация",
                                "Сервис ответил по HTTP",
                                "TCP/" + to_string(port) + ": " + p.banner +
                                    ". Проверьте, предназначен ли сервис для управления."});
    }
}

static void appendServiceFindings(const Device& d, vector<Finding>& findings)
{
    for (int port : d.observed_tcp_services)
    {
        const map<int, PortResult>::const_iterator active = d.ports.find(port);
        const bool open = active != d.ports.end() && active->second.state == "открыт";
        const string detail =
            "TCP/" + to_string(port) + ": в захвате виден SYN/ACK сервера и последующие данные от него.";
        findings.push_back({d.ip,
                            "Информация",
                            open ? "Доступность и использование порта подтверждены" : "Сервис виден пассивно",
                            detail + (open ? " TCP-проверка тоже установила соединение." : "")});
    }
}

static void appendSourceFindings(const Device& d, vector<Finding>& findings)
{
    if ((d.lldp_seen || d.cdp_seen) && d.active_reply)
        findings.push_back({d.ip,
                            "Информация",
                            "Подтверждение из двух источников",
                            "Получено объявление LLDP/CDP и ответ на активную TCP-проверку"});
    else if ((d.lldp_seen || d.cdp_seen) && !d.active_reply)
        findings.push_back({d.ip,
                            "Информация",
                            "Пассивное наблюдение без TCP-ответа",
                            "Объявление получено; причина отсутствия TCP-ответа не установлена"});
    if (d.passive_arp_seen && d.active_reply)
        findings.push_back({d.ip,
                            "Информация",
                            "ARP и TCP подтверждают адрес",
                            "Зафиксирован ARP-обмен, не адресованный сканеру, и ответ на TCP-проверку"});
    else if (d.passive_arp_seen && !d.active_reply)
        findings.push_back({d.ip,
                            "Информация",
                            "Наблюдение без TCP-ответа",
                            "Зафиксирован ARP-обмен, не адресованный сканеру; TCP-ответ не получен"});
}

void appendFindings(const Device& device, vector<Finding>& findings)
{
    appendPortFindings(device, findings);
    appendServiceFindings(device, findings);
    appendSourceFindings(device, findings);
}
