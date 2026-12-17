#include "audit/audit_internal.h"

using namespace std;

void Ipv4Parser::ingest_ipv4_frame(const unsigned char* bytes,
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
        ingest_udp_packet(length, offset, ip, ip_header, packet_size);
    else if (ip[9] == 6)
        ingest_tcp_packet(length, offset, ip, ip_header, packet_size, local_ip);
}

bool Ipv4Parser::valid_ipv4_packet(const unsigned char* ip,
                                   size_t ip_header,
                                   size_t packet_size,
                                   size_t available) const
{
    return (ip[0] >> 4) == 4 && ip_header >= 20 && packet_size >= ip_header + 8 &&
           available >= ip_header + 8 && (be16(ip + 6) & 0x3fffu) == 0;
}

void Ipv4Parser::ingest_udp_packet(
    size_t length, size_t offset, const unsigned char* ip, size_t ip_header, size_t packet_size)
{
    const unsigned char* udp = ip + ip_header;
    const size_t udp_size = be16(udp + 4);
    if (udp_size < 8 || udp_size > packet_size - ip_header || udp_size > length - offset - ip_header)
        return;
    ingest_udp_frame(ip, udp, packet_size, offset, length);
}

void Ipv4Parser::ingest_tcp_packet(size_t length,
                                   size_t offset,
                                   const unsigned char* ip,
                                   size_t ip_header,
                                   size_t packet_size,
                                   const string& local_ip)
{
    if (packet_size < ip_header + 20 || length < offset + ip_header + 20)
        return;
    const unsigned char* tcp = ip + ip_header;
    const size_t tcp_header = (tcp[12] >> 4) * 4u;
    if (tcp_header < 20 || packet_size < ip_header + tcp_header || length < offset + ip_header + tcp_header)
        return;
    ingest_tcp_frame(ip, tcp, packet_size, offset, length, ip_header, local_ip);
}

void Ipv4Parser::ingest_tcp_frame(const unsigned char* ip,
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
    if ((ntohl(source_ip) & data_.scope_mask) != data_.scope_network || source_port == 0 ||
        destination_port == 0)
        return;

    const TcpFlow flow = make_tuple(source, source_port, destination, destination_port);
    if ((tcp[13] & 0x17) == 0x12)
    {
        rememberHandshake(flow);
        return;
    }
    const size_t tcp_header = (tcp[12] >> 4) * 4u;
    if ((tcp[13] & 0x17) == 0x10 && packet_size > ip_header + tcp_header &&
        frame_length > frame_offset + ip_header + tcp_header)
        rememberTcpData(flow);
}

void Ipv4Parser::rememberHandshake(const TcpFlow& flow)
{
    lock_guard<mutex> lock(data_.guard);
    if (data_.observed_handshakes.size() < 8192)
        data_.observed_handshakes.insert(flow);
}

void Ipv4Parser::rememberTcpData(const TcpFlow& flow)
{
    lock_guard<mutex> lock(data_.guard);
    if (!data_.observed_handshakes.erase(flow))
        return;
    const string& source = get<0>(flow);
    Device& device = data_.devices[source];
    device.ip = source;
    device.observed_tcp_services.insert(get<1>(flow));
}

void Ipv4Parser::ingest_udp_frame(const unsigned char* ip,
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
        NameParser(data_).ingest_mdns(data, data_size);
    else if (be16(udp) == 67 && be16(udp + 2) == 68)
        NameParser(data_).ingest_dhcp(data, data_size);
}
