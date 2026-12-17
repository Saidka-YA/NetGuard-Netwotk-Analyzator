#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace std;

struct PortResult
{
    int number = 0;
    string state;
    string banner;
};

struct Device
{
    string ip;
    string mac;
    string name;
    bool arp_seen = false;
    bool arp_probe_reply = false;
    bool passive_arp_seen = false;
    bool active_reply = false;
    bool icmp_reply = false;
    bool lldp_seen = false;
    bool cdp_seen = false;
    map<int, PortResult> ports;
    set<int> observed_tcp_services;
    map<string, string> observed_names;
};

struct Neighbor
{
    string protocol;
    string chassis;
    string port;
    string name;
    string platform;
    string management_ip;
    string software;
    string source_mac;
};

struct Finding
{
    string ip;
    string severity;
    string title;
    string evidence;
};

struct AuditConfig
{
    string interface_name;
    string cidr;
    vector<int> ports;
    int capture_seconds = 35;
    bool icmp = false;
    string pcap_path{};
    int capture_socket = -1;
    bool native_capture = false;
};

struct AuditSnapshot
{
    AuditConfig config;
    string effective_cidr;
    string status = "Готово";
    string capture_message;
    bool running = false;
    bool passive_enabled = false;
    bool arp_probe_enabled = false;
    uint64_t scanned = 0;
    uint64_t total = 0;
    vector<Device> devices;
    vector<Neighbor> neighbors;
    vector<Finding> findings;
};
