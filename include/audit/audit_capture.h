#pragma once

#include "audit/audit_internal.h"
#include <sys/stat.h>

struct CaptureResources
{
    pcap_t* capture = nullptr;
    bool delegated = false;
    bpf_program delegated_filter{};
    string capture_message;
    int sender = -1;
    pcap_dumper_t* dump = nullptr;
};

CaptureResources prepare_capture(const AuditConfig& config, const string& local_ip_text);
void closeCapture(CaptureResources& resources);
