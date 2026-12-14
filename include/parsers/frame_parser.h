#pragma once
#include "audit/audit_data.h"

class FrameParser
{
public:
    explicit FrameParser(AuditData& data) : data_(data) {}
    void ingest_frame(const unsigned char* bytes, size_t length, const string& local_ip);

private:
    AuditData& data_;
    void ingest_arp_frame(const unsigned char* bytes, size_t length, size_t offset, const string& local_ip);
};
