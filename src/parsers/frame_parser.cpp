#include "audit/audit_internal.h"

using namespace std;

void FrameParser::ingest_frame(const unsigned char* bytes, size_t length, const string& local_ip)
{
    if (length < 14)
        return;

    size_t offset = 14;
    uint16_t type = be16(bytes + 12);
    if ((type == 0x8100 || type == 0x88a8) && length >= 18)
    {
        type = be16(bytes + 16);
        offset = 18;
    }

    if (type == 0x0800)
        Ipv4Parser(data_).ingest_ipv4_frame(bytes, length, offset, local_ip);
    else if (type == 0x0806)
        ingest_arp_frame(bytes, length, offset, local_ip);
    else
        NeighborParser(data_).ingest_neighbor_frame(bytes, length, offset, type);
}

void FrameParser::ingest_arp_frame(const unsigned char* bytes,
                                   size_t length,
                                   size_t offset,
                                   const string& local_ip)
{
    if (length < offset + 28 || be16(bytes + offset) != 1 || be16(bytes + offset + 2) != 0x0800 ||
        bytes[offset + 4] != 6 || bytes[offset + 5] != 4)
        return;

    const unsigned char* arp = bytes + offset;
    const string ip = ipv4(arp + 14);
    if (ip.empty() || ip == "0.0.0.0")
        return;

    uint32_t encoded = 0;
    memcpy(&encoded, arp + 14, sizeof encoded);
    lock_guard<mutex> lock(data_.guard);
    if ((ntohl(encoded) & data_.scope_mask) != data_.scope_network)
        return;

    Device& device = data_.devices[ip];
    device.ip = ip;
    device.mac = mac_text(arp + 8);
    device.arp_seen = true;
    const string target = ipv4(arp + 24);
    const bool ownReply =
        be16(arp + 6) == 2 && target == local_ip && data_.pending_arp.erase(ntohl(encoded)) != 0;
    if (ownReply)
        device.arp_probe_reply = true;
    if (!ownReply && ip != local_ip && target != local_ip)
        device.passive_arp_seen = true;
}
