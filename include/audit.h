#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

struct pcap_pkthdr;
struct pcap;
typedef struct pcap pcap_t;
struct bpf_program;

struct PortResult
{
    int number = 0;
    std::string state;
    std::string banner;
};

struct Device
{
    std::string ip;
    std::string mac;
    std::string name;
    bool arp_seen = false;
    bool arp_probe_reply = false;
    bool passive_arp_seen = false;
    bool active_reply = false;
    bool icmp_reply = false;
    bool lldp_seen = false;
    bool cdp_seen = false;
    std::map<int, PortResult> ports;
    std::set<int> observed_tcp_services;
    std::map<std::string, std::string> observed_names;
};

struct Neighbor
{
    std::string protocol;
    std::string chassis;
    std::string port;
    std::string name;
    std::string platform;
    std::string management_ip;
    std::string software;
    std::string source_mac;
};

struct Finding
{
    std::string ip;
    std::string severity;
    std::string title;
    std::string evidence;
};

struct AuditConfig
{
    std::string interface_name;
    std::string cidr;
    std::vector<int> ports;
    int capture_seconds = 35;
    bool icmp = false;
    std::string pcap_path{};
    int capture_socket = -1;
};

struct AuditSnapshot
{
    AuditConfig config;
    std::string effective_cidr;
    std::string status = "Готово";
    std::string capture_message;
    bool running = false;
    bool passive_enabled = false;
    bool arp_probe_enabled = false;
    uint64_t scanned = 0;
    uint64_t total = 0;
    std::vector<Device> devices;
    std::vector<Neighbor> neighbors;
    std::vector<Finding> findings;
};

class AuditEngine
{
public:
    AuditEngine() = default;
    ~AuditEngine();
    AuditEngine(const AuditEngine&) = delete;
    AuditEngine& operator=(const AuditEngine&) = delete;

    bool start(const AuditConfig& config, std::string& error);
    void request_stop()
    {
        cancel_ = true;
    }
    void stop();
    AuditSnapshot snapshot() const;
    void ingest_frame(const unsigned char* bytes, size_t length, const std::string& local_ip = "");

private:
    void run(AuditConfig config,
             uint32_t network,
             uint32_t mask,
             uint32_t local_ip,
             std::vector<unsigned char> local_mac);
    void scan_hosts(const AuditConfig& config, uint32_t first, uint32_t last, uint32_t local_ip);
    std::pair<uint32_t, uint32_t> scan_range(uint32_t network, uint32_t mask) const;
    void discover_arp(const AuditConfig& config,
                      uint32_t first,
                      uint32_t last,
                      uint32_t local_ip,
                      const std::vector<unsigned char>& local_mac,
                      int sender);
    void update_status(const std::string& text);
    void ingest_ipv4_frame(const unsigned char* bytes, size_t length, size_t offset,
                           const std::string& local_ip);
    bool valid_ipv4_packet(const unsigned char* ip, size_t ip_header,
                           size_t packet_size, size_t available) const;
    void ingest_udp_packet(const unsigned char* bytes, size_t length, size_t offset,
                           const unsigned char* ip, size_t ip_header, size_t packet_size);
    void ingest_tcp_packet(const unsigned char* bytes, size_t length, size_t offset,
                           const unsigned char* ip, size_t ip_header, size_t packet_size,
                           const std::string& local_ip);
    void ingest_udp_frame(const unsigned char* ip, const unsigned char* udp, size_t packet_size,
                          size_t frame_offset, size_t frame_length);
    void ingest_mdns(const unsigned char* data, size_t size);
    void ingest_dhcp(const unsigned char* data, size_t size);
    void remember_name(const unsigned char* address, const char* protocol, const std::string& name);
    void ingest_tcp_frame(const unsigned char* ip, const unsigned char* tcp, size_t packet_size,
                          size_t frame_offset, size_t frame_length, size_t ip_header,
                          const std::string& local_ip);
    void rememberHandshake(const std::tuple<std::string, int, std::string, int>& flow);
    bool rememberTcpData(const std::tuple<std::string, int, std::string, int>& flow,
                         const unsigned char* tcp, size_t packet_size, size_t ip_header,
                         size_t tcp_header, size_t frame_offset, size_t frame_length,
                         const std::string& source, int source_port);
    void ingest_arp_frame(const unsigned char* bytes, size_t length, size_t offset,
                          const std::string& local_ip);
    void ingest_neighbor_frame(const unsigned char* bytes, size_t length, size_t offset, uint16_t type);
    bool parse_lldp(const unsigned char* bytes, size_t length, size_t& offset, Neighbor& neighbor);
    bool parse_cdp(const unsigned char* bytes, size_t length, size_t& offset, Neighbor& neighbor);
    void parseLldpField(const unsigned char* value, unsigned kind, unsigned size, Neighbor& neighbor);
    void parseCdpField(const unsigned char* value, unsigned kind, unsigned size, Neighbor& neighbor);
    void record_neighbor(const Neighbor& neighbor);
    void updateDeviceFromNeighbor(const Neighbor& neighbor);
    mutable std::mutex mutex_;
    AuditSnapshot state_;
    std::map<std::string, Device> devices_;
    std::set<uint32_t> pending_arp_;
    std::set<std::tuple<std::string, int, std::string, int>> observed_handshakes_;
    uint32_t scope_network_ = 0;
    uint32_t scope_mask_ = 0;
    std::atomic<bool> cancel_{false};
    std::atomic<bool> running_{false};
    std::thread job_;
};

bool parse_cidr(const std::string& text, uint32_t& network, uint32_t& mask);
bool resolve_local_cidr(const std::string& interface_name,
                        const std::string& cidr,
                        std::string& effective,
                        uint64_t& host_count,
                        std::string& error);
bool parse_ports(const std::string& text, std::vector<int>& ports);
