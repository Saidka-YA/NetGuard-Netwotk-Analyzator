#include "audit/audit_internal.h"

using namespace std;

void NeighborParser::ingest_neighbor_frame(const unsigned char* bytes,
                                           size_t length,
                                           size_t offset,
                                           uint16_t type)
{
    Neighbor neighbor;
    neighbor.source_mac = mac_text(bytes + 6);
    const bool parsed = type == 0x88cc ? parse_lldp(bytes, length, offset, neighbor)
                                       : parse_cdp(bytes, length, offset, neighbor);
    if (parsed && (!neighbor.chassis.empty() || !neighbor.name.empty()))
        record_neighbor(neighbor);
}

bool NeighborParser::parse_lldp(const unsigned char* bytes, size_t length, size_t& offset, Neighbor& neighbor)
{
    neighbor.protocol = "LLDP";
    while (offset + 2 <= length)
    {
        const uint16_t header = be16(bytes + offset);
        offset += 2;
        const unsigned kind = header >> 9;
        const unsigned size = header & 0x1ff;
        if (offset + size > length || kind == 0)
            break;
        parseLldpField(bytes + offset, kind, size, neighbor);
        offset += size;
    }
    return true;
}

void NeighborParser::parseLldpField(const unsigned char* value,
                                    unsigned kind,
                                    unsigned size,
                                    Neighbor& neighbor)
{
    if (kind == 1 && size > 1)
        neighbor.chassis = value[0] == 4 && size == 7 ? mac_text(value + 1) : clean_text(value + 1, size - 1);
    else if (kind == 2 && size > 1)
        neighbor.port = value[0] == 3 && size == 7 ? mac_text(value + 1) : clean_text(value + 1, size - 1);
    else if (kind == 5)
        neighbor.name = clean_text(value, size);
    else if (kind == 6)
        neighbor.platform = clean_text(value, size);
    else if (kind == 8 && size >= 6 && value[0] == 5 && value[1] == 1)
        neighbor.management_ip = ipv4(value + 2);
}

bool NeighborParser::parse_cdp(const unsigned char* bytes, size_t length, size_t& offset, Neighbor& neighbor)
{
    if (length < offset + 12 || bytes[offset] != 0xaa || bytes[offset + 1] != 0xaa ||
        bytes[offset + 2] != 0x03 || bytes[offset + 3] != 0 || bytes[offset + 4] != 0 ||
        bytes[offset + 5] != 0x0c || be16(bytes + offset + 6) != 0x2000)
        return false;

    neighbor.protocol = "CDP";
    offset += 12;
    while (offset + 4 <= length)
    {
        const unsigned kind = be16(bytes + offset);
        const unsigned size = be16(bytes + offset + 2);
        if (size < 4 || offset + size > length)
            break;
        parseCdpField(bytes + offset + 4, kind, size - 4, neighbor);
        offset += size;
    }
    neighbor.chassis = neighbor.name;
    return true;
}

void NeighborParser::parseCdpField(const unsigned char* value,
                                   unsigned kind,
                                   unsigned size,
                                   Neighbor& neighbor)
{
    if (kind == 1)
        neighbor.name = clean_text(value, size);
    else if (kind == 2)
        neighbor.management_ip = cdp_address(value, size);
    else if (kind == 3)
        neighbor.port = clean_text(value, size);
    else if (kind == 5)
        neighbor.software = clean_text(value, size);
    else if (kind == 6)
        neighbor.platform = clean_text(value, size);
}

void NeighborParser::record_neighbor(const Neighbor& neighbor)
{
    lock_guard<mutex> lock(data_.guard);
    vector<Neighbor>& neighbors = data_.state.neighbors;
    if (none_of(neighbors.begin(),
                neighbors.end(),
                [&](const Neighbor& item)
                {
                    return item.protocol == neighbor.protocol && item.chassis == neighbor.chassis &&
                           item.port == neighbor.port;
                }))
        neighbors.push_back(neighbor);
    updateDeviceFromNeighbor(neighbor);
}

void NeighborParser::updateDeviceFromNeighbor(const Neighbor& neighbor)
{
    if (neighbor.management_ip.empty())
        return;
    in_addr address{};
    if (inet_pton(AF_INET, neighbor.management_ip.c_str(), &address) != 1 ||
        (ntohl(address.s_addr) & data_.scope_mask) != data_.scope_network)
        return;

    Device& device = data_.devices[neighbor.management_ip];
    device.ip = neighbor.management_ip;
    if (!neighbor.name.empty())
        device.name = neighbor.name;
    if (neighbor.protocol == "LLDP")
        device.lldp_seen = true;
    else
        device.cdp_seen = true;
}
