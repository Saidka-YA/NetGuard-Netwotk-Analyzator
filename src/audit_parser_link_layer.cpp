#include "audit_internal.h"

void AuditEngine::ingest_arp_frame(const unsigned char* bytes,
                                   size_t length,
                                   size_t offset,
                                   const string& local_ip)
{
    if (length < offset + 28 || be16(bytes + offset) != 1 ||
        be16(bytes + offset + 2) != 0x0800 || bytes[offset + 4] != 6 || bytes[offset + 5] != 4)
        return;

    const unsigned char* arp = bytes + offset;
    const string ip = ipv4(arp + 14);
    if (ip.empty() || ip == "0.0.0.0")
        return;

    uint32_t encoded = 0;
    memcpy(&encoded, arp + 14, sizeof encoded);
    lock_guard<mutex> lock(mutex_);
    if ((ntohl(encoded) & scope_mask_) != scope_network_)
        return;

    Device& device = devices_[ip];
    device.ip = ip;
    device.mac = mac_text(arp + 8);
    device.arp_seen = true;
    const string target = ipv4(arp + 24);
    const bool ownReply = be16(arp + 6) == 2 && target == local_ip &&
                          pending_arp_.erase(ntohl(encoded)) != 0;
    if (ownReply)
        device.arp_probe_reply = true;
    if (!ownReply && ip != local_ip && target != local_ip)
        device.passive_arp_seen = true;
}

void AuditEngine::ingest_neighbor_frame(const unsigned char* bytes,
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

bool AuditEngine::parse_lldp(const unsigned char* bytes,
                             size_t length,
                             size_t& offset,
                             Neighbor& neighbor)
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

void AuditEngine::parseLldpField(const unsigned char* value,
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

bool AuditEngine::parse_cdp(const unsigned char* bytes,
                            size_t length,
                            size_t& offset,
                            Neighbor& neighbor)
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

void AuditEngine::parseCdpField(const unsigned char* value,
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

void AuditEngine::record_neighbor(const Neighbor& neighbor)
{
    lock_guard<mutex> lock(mutex_);
    auto& neighbors = state_.neighbors;
    const auto sameNeighbor = [&](const Neighbor& item)
    {
        return item.protocol == neighbor.protocol && item.chassis == neighbor.chassis &&
               item.port == neighbor.port;
    };
    if (find_if(neighbors.begin(), neighbors.end(), sameNeighbor) == neighbors.end())
        neighbors.push_back(neighbor);
    updateDeviceFromNeighbor(neighbor);
}

void AuditEngine::updateDeviceFromNeighbor(const Neighbor& neighbor)
{
    if (neighbor.management_ip.empty())
        return;
    in_addr address{};
    if (inet_pton(AF_INET, neighbor.management_ip.c_str(), &address) != 1 ||
        (ntohl(address.s_addr) & scope_mask_) != scope_network_)
        return;

    Device& device = devices_[neighbor.management_ip];
    device.ip = neighbor.management_ip;
    if (!neighbor.name.empty())
        device.name = neighbor.name;
    if (neighbor.protocol == "LLDP")
        device.lldp_seen = true;
    else
        device.cdp_seen = true;
}
