#pragma once

#include "audit/audit_data.h"

class Ipv4Parser
{
public:
    explicit Ipv4Parser(AuditData& data) : data_(data) {}
    void ingest_ipv4_frame(const unsigned char* bytes, size_t length, size_t offset, const string& local_ip);

private:
    AuditData& data_;

    bool
    valid_ipv4_packet(const unsigned char* ip, size_t ip_header, size_t packet_size, size_t available) const;
    void ingest_udp_packet(
        size_t length, size_t offset, const unsigned char* ip, size_t ip_header, size_t packet_size);
    void ingest_tcp_packet(size_t length,
                           size_t offset,
                           const unsigned char* ip,
                           size_t ip_header,
                           size_t packet_size,
                           const string& local_ip);
    void ingest_udp_frame(const unsigned char* ip,
                          const unsigned char* udp,
                          size_t packet_size,
                          size_t frame_offset,
                          size_t frame_length);
    void ingest_tcp_frame(const unsigned char* ip,
                          const unsigned char* tcp,
                          size_t packet_size,
                          size_t frame_offset,
                          size_t frame_length,
                          size_t ip_header,
                          const string& local_ip);
    void rememberHandshake(const TcpFlow& flow);
    void rememberTcpData(const TcpFlow& flow);
};
