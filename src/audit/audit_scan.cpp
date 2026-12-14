#include "audit/audit_internal.h"

using namespace std;
using namespace audit_internal;

void AuditEngine::scan_hosts(const AuditConfig& config, uint32_t first, uint32_t last, uint32_t local_ip)
{
    update_status("Проверка TCP-портов");
    const uint64_t total = uint64_t(last) - first + 1;
    atomic<uint64_t> next{first};
    vector<thread> scanners;
    const int count = int(min<uint64_t>(16, total));
    for (int t = 0; t < count; ++t)
    {
        scanners.emplace_back(
            [&]
            {
                while (!cancel_)
                {
                    const uint64_t ip = next.fetch_add(1);
                    if (ip > last)
                        break;
                    in_addr addr{htonl(uint32_t(ip))};
                    string text = ipv4(reinterpret_cast<unsigned char*>(&addr.s_addr));
                    const bool echoed = config.icmp && icmp_echo(addr, in_addr{htonl(local_ip)});
                    bool any_reply = false;
                    map<int, PortResult> results;
                    for (int port : config.ports)
                    {
                        if (cancel_)
                            break;
                        PortResult p = tcp_probe(text, port);
                        if (p.state == "открыт" || p.state == "закрыт")
                            any_reply = true;
                        results.emplace(port, move(p));
                    }
                    lock_guard<mutex> lock(data_.guard);
                    if (!cancel_)
                    {
                        Device& d = data_.devices[text];
                        if (echoed || any_reply || d.arp_seen || d.lldp_seen || d.cdp_seen ||
                            !d.observed_tcp_services.empty() || !d.observed_names.empty())
                        {
                            d.ip = text;
                            d.active_reply = any_reply;
                            d.ports = move(results);
                            d.icmp_reply = echoed;
                        }
                        else
                            data_.devices.erase(text);
                        ++data_.state.scanned;
                    }
                }
            });
    }
    for (thread& worker : scanners)
        worker.join();
}

void AuditEngine::discover_arp(const AuditConfig& config,
                               uint32_t first,
                               uint32_t last,
                               uint32_t local_ip,
                               const vector<unsigned char>& local_mac,
                               int sender)
{
    if (sender < 0)
        return;
    const unsigned index = if_nametoindex(config.interface_name.c_str());
    for (uint64_t ip = first; ip <= last && !cancel_; ++ip)
    {
        if (ip != local_ip)
        {
            lock_guard<mutex> lock(data_.guard);
            if (send_arp(sender, index, local_mac, local_ip, uint32_t(ip)))
                data_.pending_arp.insert(uint32_t(ip));
        }
        if ((ip & 15u) == 15u)
            this_thread::sleep_for(chrono::milliseconds(10));
    }
    for (int i = 0; i < 200 && !cancel_; ++i)
        this_thread::sleep_for(chrono::milliseconds(10));
}

pair<uint32_t, uint32_t> AuditEngine::scan_range(uint32_t network, uint32_t mask) const
{
    uint32_t first = network;
    uint32_t last = network | ~mask;
    if (mask != 0xffffffffu && mask != 0xfffffffeu)
    {
        ++first;
        --last;
    }
    return {first, last};
}
