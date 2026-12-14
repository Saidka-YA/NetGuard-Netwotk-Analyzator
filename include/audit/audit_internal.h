#pragma once

#include "audit/audit.h"
#include "audit/audit_findings.h"
#include "parsers/frame_parser.h"
#include "parsers/ipv4_parser.h"
#include "parsers/name_parser.h"
#include "parsers/neighbor_parser.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/ip_icmp.h>
#include <netpacket/packet.h>
#include <pcap/pcap.h>
#include <poll.h>
#include <spawn.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

using namespace std;

namespace audit_internal
{
string ipv4(const unsigned char* bytes);
string mac_text(const unsigned char* bytes);
string clean_text(const unsigned char* bytes, size_t length);
uint16_t be16(const unsigned char* bytes);
bool dns_name(const unsigned char* data, size_t size, size_t& offset, string& name);
string cdp_address(const unsigned char* value, size_t length);
bool interface_details(const string& name, uint32_t& ip, uint32_t& mask, vector<unsigned char>& mac);
bool send_arp(int fd, unsigned ifindex, const vector<unsigned char>& mac, uint32_t source, uint32_t target);
PortResult tcp_probe(const string& ip, int port);
bool icmp_echo(in_addr address, in_addr source);
} // namespace audit_internal

using namespace audit_internal;
