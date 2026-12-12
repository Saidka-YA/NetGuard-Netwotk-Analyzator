#include "audit.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <cstdlib>
#include <chrono>
#include <iostream>
#include <thread>
#include <pcap/pcap.h>

using namespace std;

int main() {
    string effective, scope_error;
    uint64_t count = 0;
    assert(resolve_local_cidr("lo", "0.0.0.0/0", effective, count, scope_error));
    assert(effective == "127.0.0.0/8" && count == 16777214);
    assert(!resolve_local_cidr("lo", "192.0.2.0/24", effective, count, scope_error));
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
    int port = ntohs(bind_address.sin_port);
    AuditEngine engine;
    AuditConfig config{"lo", "127.0.0.1/32", {port}, 5};
    if (const char* fd = getenv("NETGUARD_CAPTURE_FD")) config.capture_socket = atoi(fd);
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
    if (geteuid() == 0 || config.capture_socket >= 0) {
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
    rmdir(temporary_dir);
    cout << "loopback integration passed\n";
}
