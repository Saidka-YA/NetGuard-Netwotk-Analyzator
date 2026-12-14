#include "audit/audit.h"

#include <cassert>
#include <cstring>
#include <iostream>

using namespace std;

static void testInput()
{
    uint32_t network = 0, mask = 0;
    assert(parse_cidr("192.168.1.37/24", network, mask));
    assert(network == 0xc0a80100u && mask == 0xffffff00u);
    assert(parse_cidr("192.168.1.0/23", network, mask) && network == 0xc0a80000u);
    assert(parse_cidr("192.168.1.37/0", network, mask) && network == 0 && mask == 0);
    assert(!parse_cidr("192.168.1.0/33", network, mask));
    assert(!parse_cidr("192.168.1.0/999999999", network, mask));
    vector<int> ports;
    assert(parse_ports("443,22,443", ports));
    assert((ports == vector<int>{22, 443}));
    assert(!parse_ports("9999999999999999", ports));
}

static void testArp(AuditEngine& engine)
{
    unsigned char arp[42]{};
    arp[12] = 0x08;
    arp[13] = 0x06;
    arp[15] = 1;
    arp[16] = 8;
    arp[18] = 6;
    arp[19] = 4;
    arp[21] = 2;
    arp[22] = 0xaa;
    arp[23] = 0xbb;
    arp[24] = 0xcc;
    arp[25] = 0xdd;
    arp[26] = 0xee;
    arp[27] = 0xff;
    arp[28] = 192;
    arp[29] = 168;
    arp[30] = 1;
    arp[31] = 10;
    arp[38] = 192;
    arp[39] = 168;
    arp[40] = 1;
    arp[41] = 5;
    engine.ingest_frame(arp, sizeof arp, "192.168.1.5");
    AuditSnapshot s = engine.snapshot();
    assert(s.devices.size() == 1);
    assert(s.devices[0].ip == "192.168.1.10");
    assert(s.devices[0].mac == "aa:bb:cc:dd:ee:ff");
    assert(!s.devices[0].arp_probe_reply); // The test never sent a matching ARP request.
    assert(!s.devices[0].passive_arp_seen);
    arp[21] = 1; // request to another host, independent of this audit's ARP probes
    arp[41] = 99;
    engine.ingest_frame(arp, sizeof arp, "192.168.1.5");
    assert(engine.snapshot().devices[0].passive_arp_seen);
}

static void testLldp(AuditEngine& engine)
{
    unsigned char lldp[64]{};
    lldp[12] = 0x88;
    lldp[13] = 0xcc;
    // Chassis ID TLV: subtype 7, value "sw1".
    lldp[14] = 0x02;
    lldp[15] = 0x04;
    lldp[16] = 7;
    memcpy(lldp + 17, "sw1", 3);
    // Port ID TLV: subtype 5, value "p1".
    lldp[20] = 0x04;
    lldp[21] = 0x03;
    lldp[22] = 5;
    memcpy(lldp + 23, "p1", 2);
    // System name TLV.
    lldp[25] = 0x0a;
    lldp[26] = 0x03;
    memcpy(lldp + 27, "sw1", 3);
    // Management address TLV with IPv4 address 192.168.1.10.
    lldp[30] = 0x10;
    lldp[31] = 0x06;
    lldp[32] = 5;
    lldp[33] = 1;
    lldp[34] = 192;
    lldp[35] = 168;
    lldp[36] = 1;
    lldp[37] = 10;
    engine.ingest_frame(lldp, 40);
    const AuditSnapshot s = engine.snapshot();
    assert(s.neighbors.size() == 1 && s.neighbors[0].name == "sw1");
    assert(s.devices[0].lldp_seen && s.devices[0].name == "sw1");
    engine.ingest_frame(lldp, 40);
    assert(engine.snapshot().neighbors.size() == 1);
}

static void testCdp(AuditEngine& engine)
{
    unsigned char cdp[64]{};
    cdp[12] = 0;
    cdp[13] = 48; // IEEE 802.3 length
    cdp[14] = 0xaa;
    cdp[15] = 0xaa;
    cdp[16] = 3;
    cdp[19] = 0x0c;
    cdp[20] = 0x20;
    cdp[21] = 0x00;
    cdp[22] = 2;
    cdp[23] = 180; // version, TTL
    cdp[26] = 0;
    cdp[27] = 1;
    cdp[28] = 0;
    cdp[29] = 7;
    memcpy(cdp + 30, "rtr", 3);
    cdp[33] = 0;
    cdp[34] = 2;
    cdp[35] = 0;
    cdp[36] = 17;
    cdp[40] = 1; // one address, big endian count
    cdp[41] = 1;
    cdp[42] = 1;
    cdp[43] = 0xcc;
    cdp[44] = 0;
    cdp[45] = 4;
    cdp[46] = 192;
    cdp[47] = 168;
    cdp[48] = 1;
    cdp[49] = 20;
    engine.ingest_frame(cdp, 50);
    const AuditSnapshot s = engine.snapshot();
    assert(s.neighbors.size() == 2);
    assert(s.neighbors[1].protocol == "CDP");
    assert(s.neighbors[1].management_ip == "192.168.1.20");

    unsigned char malformed[17]{};
    malformed[12] = 0x88;
    malformed[13] = 0xcc;
    malformed[14] = 0x03;
    malformed[15] = 0xff; // TLV longer than packet
    engine.ingest_frame(malformed, sizeof malformed);
    assert(engine.snapshot().neighbors.size() == 2);
}

static void testPassiveTraffic()
{
    // A server packet with application data needs a preceding SYN/ACK on the same flow.
    unsigned char tcp[55]{};
    tcp[12] = 8;
    tcp[14] = 0x45;
    tcp[17] = 40;
    tcp[23] = 6;
    const unsigned char addresses[]{192, 168, 1, 30, 192, 168, 1, 40};
    memcpy(tcp + 26, addresses, sizeof addresses);
    tcp[35] = 23;
    tcp[36] = 0xab;
    tcp[37] = 0xcd;
    tcp[46] = 0x50;
    AuditEngine passive;
    tcp[47] = 0x18;
    tcp[17] = 41;
    passive.ingest_frame(tcp, sizeof tcp, "192.168.1.5");
    assert(passive.snapshot().devices.empty());
    tcp[47] = 0x12;
    tcp[17] = 40;
    passive.ingest_frame(tcp, sizeof tcp - 1, "192.168.1.5");
    tcp[47] = 0x18;
    tcp[17] = 41;
    passive.ingest_frame(tcp, sizeof tcp, "192.168.1.5");
    AuditSnapshot observation = passive.snapshot();
    assert(observation.devices.size() == 1);
    assert(observation.devices[0].observed_tcp_services.count(23) == 1);
    assert(!observation.devices[0].active_reply);
    assert(observation.findings[0].title == "Сервис виден пассивно");
    AuditEngine own_traffic;
    tcp[47] = 0x12;
    tcp[17] = 40;
    own_traffic.ingest_frame(tcp, sizeof tcp - 1, "192.168.1.40");
    tcp[47] = 0x18;
    tcp[17] = 41;
    own_traffic.ingest_frame(tcp, sizeof tcp, "192.168.1.40");
    assert(own_traffic.snapshot().devices.empty());
}

int main()
{
    testInput();
    AuditEngine engine;
    testArp(engine);
    testLldp(engine);
    testCdp(engine);
    testPassiveTraffic();
    cout << "core tests passed\n";
}
