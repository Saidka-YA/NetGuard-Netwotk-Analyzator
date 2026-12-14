#pragma once
#include "audit/audit_types.h"
#include <mutex>
#include <tuple>

using TcpFlow = tuple<string, int, string, int>;

struct AuditData
{
    void reset(const AuditConfig& config,
               const string& effective,
               uint64_t host_count,
               uint32_t network,
               uint32_t mask);

    mutable mutex guard;
    AuditSnapshot state;
    map<string, Device> devices;
    set<uint32_t> pending_arp;
    set<TcpFlow> observed_handshakes;
    uint32_t scope_network = 0;
    uint32_t scope_mask = 0;
};
