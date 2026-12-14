#pragma once
#include "audit/audit_data.h"
#include <atomic>
#include <chrono>
#include <thread>

struct CaptureResources;

class AuditEngine
{
public:
    AuditEngine() = default;
    ~AuditEngine();
    AuditEngine(const AuditEngine&) = delete;
    AuditEngine& operator=(const AuditEngine&) = delete;

    bool start(const AuditConfig& config, string& error);
    void request_stop()
    {
        cancel_ = true;
    }
    void stop();
    AuditSnapshot snapshot() const;
    void ingest_frame(const unsigned char* bytes, size_t length, const string& local_ip = "");

private:
    void listenFrames(const AuditConfig& config,
                      const string& local_ip_text,
                      CaptureResources& resources,
                      chrono::steady_clock::time_point deadline);
    void run(AuditConfig config,
             uint32_t network,
             uint32_t mask,
             uint32_t local_ip,
             vector<unsigned char> local_mac);
    void scan_hosts(const AuditConfig& config, uint32_t first, uint32_t last, uint32_t local_ip);
    pair<uint32_t, uint32_t> scan_range(uint32_t network, uint32_t mask) const;
    void discover_arp(const AuditConfig& config,
                      uint32_t first,
                      uint32_t last,
                      uint32_t local_ip,
                      const vector<unsigned char>& local_mac,
                      int sender);
    void update_status(const string& text);
    AuditData data_;
    atomic<bool> cancel_{false};
    atomic<bool> running_{false};
    thread job_;
};

bool parse_cidr(const string& text, uint32_t& network, uint32_t& mask);
bool resolve_local_cidr(
    const string& interface_name, const string& cidr, string& effective, uint64_t& host_count, string& error);
bool parse_ports(const string& text, vector<int>& ports);
