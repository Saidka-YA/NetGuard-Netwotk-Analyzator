#include "audit_internal.h"

using namespace std;

AuditEngine::~AuditEngine()
{
    stop();
}

bool AuditEngine::start(const AuditConfig& config, string& error)
{
    if (running_)
    {
        error = "Аудит уже выполняется";
        return false;
    }
    if (job_.joinable())
        job_.join();
    uint32_t network = 0, mask = 0, local = 0, local_mask = 0;
    vector<unsigned char> mac;
    string effective;
    uint64_t host_count = 0;
    if (!resolve_local_cidr(config.interface_name, config.cidr, effective, host_count, error) ||
        !parse_cidr(effective, network, mask))
        return false;
    if (config.ports.empty() || config.ports.size() > 32 || config.capture_seconds < 5 ||
        config.capture_seconds > 120)
    {
        error = "Проверьте порты и время захвата";
        return false;
    }
    if (!interface_details(config.interface_name, local, local_mask, mac))
    {
        error = "Не удалось получить IPv4 и MAC выбранного интерфейса";
        return false;
    }
    uint32_t last = network | ~mask;
    if ((network & local_mask) != (local & local_mask) || (last & local_mask) != (local & local_mask))
    {
        error = "Диапазон должен целиком находиться в локальной сети интерфейса";
        return false;
    }
    {
        lock_guard<mutex> lock(mutex_);
        state_ = AuditSnapshot{};
        state_.config = config;
        state_.effective_cidr = effective;
        state_.total = host_count;
        state_.running = true;
        state_.status = "Запуск аудита";
        devices_.clear();
        pending_arp_.clear();
        observed_handshakes_.clear();
        scope_network_ = network;
        scope_mask_ = mask;
    }
    cancel_ = false;
    running_ = true;
    auto active_config = config;
    active_config.cidr = effective;
    job_ = thread(&AuditEngine::run, this, move(active_config), network, mask, local, mac);
    return true;
}

void AuditEngine::stop()
{
    cancel_ = true;
    if (job_.joinable())
        job_.join();
}

void AuditEngine::update_status(const string& text)
{
    lock_guard<mutex> lock(mutex_);
    state_.status = text;
}

AuditSnapshot AuditEngine::snapshot() const
{
    lock_guard<mutex> lock(mutex_);
    AuditSnapshot result = state_;
    result.devices.clear();
    result.findings.clear();
    for (const auto& [ip, d] : devices_)
    {
        result.devices.push_back(d);
        for (const auto& [port, p] : d.ports)
        {
            if (p.state != "открыт")
                continue;
            if (port == 23)
                result.findings.push_back({ip,
                                           "Средний",
                                           "Доступен TCP/23, типичный порт Telnet",
                                           "TCP/23 открыт. Подтвердите протокол по конфигурации. Если это "
                                           "Telnet, замените его на SSH."});
            else if (port == 21)
                result.findings.push_back(
                    {ip,
                     "Средний",
                     "Доступен TCP/21, типичный порт FTP",
                     "TCP/21 открыт. Подтвердите протокол и проверьте защиту учётных данных."});
            if (p.banner.rfind("HTTP/", 0) == 0)
                result.findings.push_back({ip,
                                           "Информация",
                                           "Сервис ответил по HTTP",
                                           "TCP/" + to_string(port) + ": " + p.banner +
                                               ". Проверьте, предназначен ли сервис для управления."});
        }
        for (int port : d.observed_tcp_services)
        {
            const auto active = d.ports.find(port);
            const bool open = active != d.ports.end() && active->second.state == "открыт";
            const string detail =
                "TCP/" + to_string(port) + ": в захвате виден SYN/ACK сервера и последующие данные от него.";
            result.findings.push_back(
                {ip,
                 "Информация",
                 open ? "Доступность и использование порта подтверждены" : "Сервис виден пассивно",
                 detail + (open ? " TCP-проверка тоже установила соединение." : "")});
        }
        if ((d.lldp_seen || d.cdp_seen) && d.active_reply)
            result.findings.push_back({ip,
                                       "Информация",
                                       "Подтверждение из двух источников",
                                       "Получено объявление LLDP/CDP и ответ на активную TCP-проверку"});
        else if ((d.lldp_seen || d.cdp_seen) && !d.active_reply)
            result.findings.push_back({ip,
                                       "Информация",
                                       "Пассивное наблюдение без TCP-ответа",
                                       "Объявление получено; причина отсутствия TCP-ответа не установлена"});
        if (d.passive_arp_seen && d.active_reply)
            result.findings.push_back(
                {ip,
                 "Информация",
                 "ARP и TCP подтверждают адрес",
                 "Зафиксирован ARP-обмен, не адресованный сканеру, и ответ на TCP-проверку"});
        else if (d.passive_arp_seen && !d.active_reply)
            result.findings.push_back(
                {ip,
                 "Информация",
                 "Наблюдение без TCP-ответа",
                 "Зафиксирован ARP-обмен, не адресованный сканеру; TCP-ответ не получен"});
    }
    return result;
}
