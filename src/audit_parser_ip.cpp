#include "audit_internal.h"

void AuditEngine::ingest_ipv4_frame(const unsigned char* bytes,
                                    size_t length,
                                    size_t offset,
                                    const string& local_ip)
{
    if (length < offset + 20)
        return;
    const unsigned char* ip = bytes + offset;
    const size_t ip_header = (ip[0] & 15u) * 4u;
    const size_t packet_size = be16(ip + 2);
    if (!valid_ipv4_packet(ip, ip_header, packet_size, length - offset))
        return;

    if (ip[9] == 17)
        ingest_udp_packet(bytes, length, offset, ip, ip_header, packet_size);
    else if (ip[9] == 6)
        ingest_tcp_packet(bytes, length, offset, ip, ip_header, packet_size, local_ip);
}

bool AuditEngine::valid_ipv4_packet(const unsigned char* ip,
                                   size_t ip_header,
                                   size_t packet_size,
                                   size_t available) const
{
    return (ip[0] >> 4) == 4 && ip_header >= 20 && packet_size >= ip_header + 8 &&
           available >= ip_header + 8 && (be16(ip + 6) & 0x3fffu) == 0;
}

void AuditEngine::ingest_udp_packet(const unsigned char* bytes,
                                    size_t length,
                                    size_t offset,
                                    const unsigned char* ip,
                                    size_t ip_header,
                                    size_t packet_size)
{
    (void)bytes;
    const unsigned char* udp = ip + ip_header;
    const size_t udp_size = be16(udp + 4);
    if (udp_size < 8 || udp_size > packet_size - ip_header ||
        udp_size > length - offset - ip_header)
        return;
    ingest_udp_frame(ip, udp, packet_size, offset, length);
}

void AuditEngine::ingest_tcp_packet(const unsigned char* bytes,
                                    size_t length,
                                    size_t offset,
                                    const unsigned char* ip,
                                    size_t ip_header,
                                    size_t packet_size,
                                    const string& local_ip)
{
    (void)bytes;
    if (packet_size < ip_header + 20 || length < offset + ip_header + 20)
        return;
    const unsigned char* tcp = ip + ip_header;
    const size_t tcp_header = (tcp[12] >> 4) * 4u;
    if (tcp_header < 20 || packet_size < ip_header + tcp_header ||
        length < offset + ip_header + tcp_header)
        return;
    ingest_tcp_frame(ip, tcp, packet_size, offset, length, ip_header, local_ip);
}

void AuditEngine::ingest_tcp_frame(const unsigned char* ip,
                                   const unsigned char* tcp,
                                   size_t packet_size,
                                   size_t frame_offset,
                                   size_t frame_length,
                                   size_t ip_header,
                                   const string& local_ip)
{
    const string source = ipv4(ip + 12);
    const string destination = ipv4(ip + 16);
    if (local_ip.empty() || source == local_ip || destination == local_ip)
        return;

    uint32_t source_ip = 0;
    memcpy(&source_ip, ip + 12, sizeof source_ip);
    const int source_port = be16(tcp);
    const int destination_port = be16(tcp + 2);
    if ((ntohl(source_ip) & scope_mask_) != scope_network_ || source_port == 0 || destination_port == 0)
        return;

    const auto flow = make_tuple(source, source_port, destination, destination_port);
    if ((tcp[13] & 0x17) == 0x12)
    {
        rememberHandshake(flow);
        return;
    }
    const size_t tcp_header = (tcp[12] >> 4) * 4u;
    if ((tcp[13] & 0x17) == 0x10)
        rememberTcpData(flow, tcp, packet_size, ip_header, tcp_header,
                        frame_offset, frame_length, source, source_port);
}

void AuditEngine::rememberHandshake(const tuple<string, int, string, int>& flow)
{
    lock_guard<mutex> lock(mutex_);
    if (observed_handshakes_.size() < 8192)
        observed_handshakes_.insert(flow);
}

bool AuditEngine::rememberTcpData(const tuple<string, int, string, int>& flow,
                                  const unsigned char* tcp,
                                  size_t packet_size,
                                  size_t ip_header,
                                  size_t tcp_header,
                                  size_t frame_offset,
                                  size_t frame_length,
                                  const string& source,
                                  int source_port)
{
    (void)tcp;
    if (packet_size <= ip_header + tcp_header || frame_length <= frame_offset + ip_header + tcp_header)
        return false;

    lock_guard<mutex> lock(mutex_);
    if (!observed_handshakes_.erase(flow))
        return false;
    Device& device = devices_[source];
    device.ip = source;
    device.observed_tcp_services.insert(source_port);
    return true;
}

void AuditEngine::ingest_udp_frame(const unsigned char* ip,
                                   const unsigned char* udp,
                                   size_t packet_size,
                                   size_t frame_offset,
                                   size_t frame_length)
{
    const size_t ip_header = size_t(ip[0] & 15u) * 4u;
    if (packet_size < ip_header + 8 || frame_length < frame_offset + ip_header + 8)
        return;

    const unsigned char* data = udp + 8;
    const size_t data_size = be16(udp + 4) - 8;
    if (be16(udp) == 5353 && data_size >= 12 && (data[2] & 0x80))
        ingest_mdns(data, data_size);
    else if (be16(udp) == 67 && be16(udp + 2) == 68)
        ingest_dhcp(data, data_size);
}

void AuditEngine::ingest_mdns(const unsigned char* data, size_t size)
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

void AuditEngine::ingest_dhcp(const unsigned char* data, size_t size)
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

void AuditEngine::remember_name(const unsigned char* address,
                               const char* protocol,
                               const string& name)
{
    uint32_t raw = 0;
    memcpy(&raw, address, sizeof raw);
    if (raw == 0 || name.empty())
        return;

    lock_guard<mutex> lock(mutex_);
    if ((ntohl(raw) & scope_mask_) != scope_network_)
        return;
    const string addressText = ipv4(address);
    Device& device = devices_[addressText];
    device.ip = addressText;
    device.observed_names[protocol] = name;
    if (!device.lldp_seen && !device.cdp_seen)
        device.name = name;
}
