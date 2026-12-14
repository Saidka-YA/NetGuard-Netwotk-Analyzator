#pragma once

#include "audit/audit_data.h"

class NameParser
{
public:
    explicit NameParser(AuditData& data) : data_(data) {}
    void ingest_mdns(const unsigned char* data, size_t size);
    void ingest_dhcp(const unsigned char* data, size_t size);

private:
    AuditData& data_;

    void remember_name(const unsigned char* address, const char* protocol, const string& name);
};
