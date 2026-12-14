#pragma once

#include "audit/audit_data.h"

class NeighborParser
{
public:
    explicit NeighborParser(AuditData& data) : data_(data) {}
    void ingest_neighbor_frame(const unsigned char* bytes, size_t length, size_t offset, uint16_t type);

private:
    AuditData& data_;

    bool parse_lldp(const unsigned char* bytes, size_t length, size_t& offset, Neighbor& neighbor);
    bool parse_cdp(const unsigned char* bytes, size_t length, size_t& offset, Neighbor& neighbor);
    void parseLldpField(const unsigned char* value, unsigned kind, unsigned size, Neighbor& neighbor);
    void parseCdpField(const unsigned char* value, unsigned kind, unsigned size, Neighbor& neighbor);
    void record_neighbor(const Neighbor& neighbor);
    void updateDeviceFromNeighbor(const Neighbor& neighbor);
};
