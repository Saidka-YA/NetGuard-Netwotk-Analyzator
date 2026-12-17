#include "audit/audit_capture.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <pcap/pcap.h>
#include <thread>

using namespace std;

static void testScope()
{
    string effective, scope_error;
    uint64_t count = 0;
    assert(resolve_local_cidr("lo", "0.0.0.0/0", effective, count, scope_error));
    assert(effective == "127.0.0.0/8" && count == 16777214);
    assert(!resolve_local_cidr("lo", "192.0.2.0/24", effective, count, scope_error));
}

static int createServer(int& port)
{
    int server = socket(AF_INET, SOCK_STREAM, 0);
    assert(server >= 0);
    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(server, reinterpret_cast<sockaddr*>(&bind_address), sizeof bind_address) == 0);
    assert(listen(server, 8) == 0);
    socklen_t size = sizeof bind_address;
    assert(getsockname(server, reinterpret_cast<sockaddr*>(&bind_address), &size) == 0);
    port = ntohs(bind_address.sin_port);
    return server;
}

static void testDelegatedCapture(AuditEngine& engine, AuditConfig config)
{
    string error;
    // Simulate a delegated descriptor without privileged sockets or network traffic.
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
    config.capture_socket = pair[0];
    config.icmp = false;
    assert(engine.start(config, error));
    for (int i = 0; i < 200 && !engine.snapshot().passive_enabled; ++i)
        this_thread::sleep_for(chrono::milliseconds(10));
    assert(engine.snapshot().passive_enabled);
    assert(engine.snapshot().capture_message.empty());
    unsigned char frame[128]{};
    frame[12] = 0x08;
    frame[13] = 0x06;
    assert(send(pair[1], frame, sizeof frame, 0) == sizeof frame);
    for (int i = 0; i < 100 && engine.snapshot().running; ++i)
        this_thread::sleep_for(chrono::milliseconds(100));
    engine.stop();
    const AuditSnapshot delegated = engine.snapshot();
    assert(delegated.passive_enabled);
    assert(delegated.capture_message.find("недоступен") == string::npos);
    assert(delegated.capture_message.find("PCAP сохранён: 1 ") != string::npos);
    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_t* saved = pcap_open_offline(config.pcap_path.c_str(), errbuf);
    assert(saved);
    pcap_pkthdr* hdr = nullptr;
    const unsigned char* data = nullptr;
    assert(pcap_next_ex(saved, &hdr, &data) == 1);
    assert(hdr->len == sizeof frame && hdr->caplen == 96);
    assert(pcap_next_ex(saved, &hdr, &data) == PCAP_ERROR_BREAK);
    pcap_close(saved);
    close(pair[0]);
    close(pair[1]);
    unlink(config.pcap_path.c_str());
}

int main()
{
    testScope();
    int port = 0;
    int server = createServer(port);
    AuditEngine engine;
    AuditConfig config{"lo", "127.0.0.1/32", {port}, 5};
    const auto ordinary = prepare_capture(config, "127.0.0.1");
    assert(!ordinary.capture && ordinary.sender < 0 && ordinary.capture_message.empty());
    config.native_capture = geteuid() == 0;
    if (const char* fd = getenv("NETGUARD_CAPTURE_FD"))
        config.capture_socket = atoi(fd);
    char temporary_dir[] = "/tmp/netguard-test-XXXXXX";
    assert(mkdtemp(temporary_dir));
    config.pcap_path = string(temporary_dir) + "/loopback.pcap";
    config.icmp = true;
    string error;
    assert(engine.start(config, error));
    for (int i = 0; i < 100 && engine.snapshot().running; ++i)
        this_thread::sleep_for(chrono::milliseconds(100));
    AuditSnapshot result = engine.snapshot();
    close(server);
    assert(!result.running && result.status == "Аудит завершён");
    assert(result.scanned == 1 && result.total == 1);
    assert(result.devices.size() == 1);
    assert(result.devices[0].ip == "127.0.0.1");
    assert(result.devices[0].active_reply);
    assert(result.devices[0].ports.at(port).state == "открыт");
    if (geteuid() == 0 || config.capture_socket >= 0)
    {
        assert(result.devices[0].icmp_reply);
        assert(result.passive_enabled);
        char errbuf[PCAP_ERRBUF_SIZE]{};
        pcap_t* replay = pcap_open_offline(config.pcap_path.c_str(), errbuf);
        assert(replay);
        pcap_pkthdr* header = nullptr;
        const unsigned char* bytes = nullptr;
        assert(pcap_next_ex(replay, &header, &bytes) == 1 && header->caplen <= 96);
        pcap_close(replay);
    }
    unlink(config.pcap_path.c_str());
    testDelegatedCapture(engine, config);
    rmdir(temporary_dir);
    cout << "loopback integration passed\n";
}
