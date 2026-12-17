#include "audit/audit_internal.h"

using namespace std;

void NameParser::ingest_mdns(const unsigned char* data, size_t size)
{
    if (size < 12)
        return;

    size_t offset = 12;
    string name;
    const unsigned questions = be16(data + 4);
    for (unsigned i = 0; i < questions; ++i)
    {
        if (!dns_name(data, size, offset, name) || size - offset < 4)
            return;
        offset += 4;
    }

    const unsigned records = unsigned(be16(data + 6)) + be16(data + 8) + be16(data + 10);
    for (unsigned i = 0; i < records; ++i)
    {
        if (!dns_name(data, size, offset, name) || size - offset < 10)
            return;
        const unsigned type = be16(data + offset);
        const unsigned recordClass = be16(data + offset + 2) & 0x7fffu;
        const unsigned dataSize = be16(data + offset + 8);
        offset += 10;
        if (dataSize > size - offset)
            return;
        if (type == 1 && recordClass == 1 && dataSize == 4)
            remember_name(data + offset, "mDNS", name);
        offset += dataSize;
    }
}

void NameParser::ingest_dhcp(const unsigned char* data, size_t size)
{
    if (size < 240 || data[0] != 2 || be16(data + 236) != 0x6382 || be16(data + 238) != 0x5363)
        return;

    string name;
    bool acknowledged = false;
    for (size_t offset = 240; offset < size;)
    {
        const unsigned code = data[offset++];
        if (code == 255)
            break;
        if (code == 0)
            continue;
        if (offset >= size)
            return;
        const unsigned count = data[offset++];
        if (count > size - offset)
            return;
        if (code == 53 && count == 1)
            acknowledged = data[offset] == 5;
        if (code == 12)
            name = clean_text(data + offset, count);
        offset += count;
    }
    if (acknowledged)
        remember_name(data + 16, "DHCP", name);
}

void NameParser::remember_name(const unsigned char* address, const char* protocol, const string& name)
{
    uint32_t raw = 0;
    memcpy(&raw, address, sizeof raw);
    if (raw == 0 || name.empty())
        return;

    lock_guard<mutex> lock(data_.guard);
    if ((ntohl(raw) & data_.scope_mask) != data_.scope_network)
        return;
    const string addressText = ipv4(address);
    Device& device = data_.devices[addressText];
    device.ip = addressText;
    device.observed_names[protocol] = name;
    if (!device.lldp_seen && !device.cdp_seen)
        device.name = name;
}
