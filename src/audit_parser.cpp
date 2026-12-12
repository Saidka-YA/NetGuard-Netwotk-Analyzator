#include "audit_internal.h"

void AuditEngine::ingest_frame(const unsigned char* bytes, size_t length, const string& local_ip)
{
    if (length < 14)
        return;

    size_t offset = 14;
    uint16_t type = be16(bytes + 12);
    if ((type == 0x8100 || type == 0x88a8) && length >= 18)
    {
        type = be16(bytes + 16);
        offset = 18;
    }

    if (type == 0x0800)
        ingest_ipv4_frame(bytes, length, offset, local_ip);
    else if (type == 0x0806)
        ingest_arp_frame(bytes, length, offset, local_ip);
    else
        ingest_neighbor_frame(bytes, length, offset, type);
}
