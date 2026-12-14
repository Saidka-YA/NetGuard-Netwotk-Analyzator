#include "audit/audit_internal.h"

using namespace std;
using namespace audit_internal;

bool parse_cidr(const string& text, uint32_t& network, uint32_t& mask)
{
    size_t slash = text.find('/');
    if (slash == string::npos)
        return false;
    string bits = text.substr(slash + 1);
    if (bits.empty() || bits.size() > 2 || bits.find_first_not_of("0123456789") != string::npos)
        return false;
    int prefix = 0;
    for (char c : bits)
        prefix = prefix * 10 + c - '0';
    if (prefix > 32)
        return false;
    in_addr address{};
    if (inet_pton(AF_INET, text.substr(0, slash).c_str(), &address) != 1)
        return false;
    mask = prefix == 0 ? 0 : 0xffffffffu << (32 - prefix);
    network = ntohl(address.s_addr) & mask;
    return true;
}

bool resolve_local_cidr(
    const string& interface_name, const string& cidr, string& effective, uint64_t& host_count, string& error)
{
    uint32_t network = 0, mask = 0, local = 0, local_mask = 0;
    vector<unsigned char> mac;
    if (!parse_cidr(cidr, network, mask))
    {
        error = "Введите IPv4-адрес и префикс от /0 до /32, например 192.168.1.0/24.";
        return false;
    }
    if (!interface_details(interface_name, local, local_mask, mac))
    {
        error = "На выбранном интерфейсе нет подходящего IPv4-адреса.";
        return false;
    }
    const uint32_t common = min(mask, local_mask);
    if ((network & common) != (local & common))
    {
        error = "Диапазон не пересекается с локальной сетью выбранного интерфейса.";
        return false;
    }
    if (mask < local_mask)
    {
        mask = local_mask;
        network = local & mask;
    }
    const uint32_t encoded = htonl(network);
    unsigned prefix = 0;
    for (uint32_t bits = mask; bits; bits <<= 1)
        ++prefix;
    effective = ipv4(reinterpret_cast<const unsigned char*>(&encoded)) + "/" + to_string(prefix);
    host_count = uint64_t(~mask) + 1;
    if (prefix <= 30)
        host_count -= 2;
    return true;
}

bool parse_ports(const string& text, vector<int>& ports)
{
    ports.clear();
    istringstream stream(text);
    string token;
    while (getline(stream, token, ','))
    {
        if (token.empty() || token.size() > 5 || token.find_first_not_of("0123456789") != string::npos)
            return false;
        int port = 0;
        for (char c : token)
            port = port * 10 + c - '0';
        if (port < 1 || port > 65535)
            return false;
        ports.push_back(port);
        if (ports.size() > 32)
            return false;
    }
    if (ports.empty())
        return false;
    sort(ports.begin(), ports.end());
    ports.erase(unique(ports.begin(), ports.end()), ports.end());
    return true;
}
