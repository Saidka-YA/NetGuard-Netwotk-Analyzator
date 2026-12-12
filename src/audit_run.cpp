#include "audit_capture.h"

#include <sys/stat.h>

using namespace std;
using namespace audit_internal;

void AuditEngine::run(
    AuditConfig config, uint32_t network, uint32_t mask, uint32_t local_ip, vector<unsigned char> local_mac)
{
    auto finish = [&](const string& text)
    {
        lock_guard<mutex> lock(mutex_);
        state_.status = text;
        state_.running = false;
        running_ = false;
    };
    const uint32_t local_ip_be = htonl(local_ip);
    const string local_ip_text = ipv4(reinterpret_cast<const unsigned char*>(&local_ip_be));
    CaptureResources captureResources = prepare_capture(config, local_ip_text);
    pcap_t* capture = captureResources.capture;
    bpf_program delegated_filter = captureResources.delegated_filter;
    string capture_message = captureResources.capture_message;
    const bool delegated = captureResources.delegated;
    const int sender = captureResources.sender;
    pcap_dumper_t* dump = captureResources.dump;
    {
        lock_guard<mutex> lock(mutex_);
        state_.passive_enabled = capture != nullptr;
        state_.arp_probe_enabled = sender >= 0;
        state_.capture_message = capture_message;
    }
    auto deadline = chrono::steady_clock::now() + chrono::seconds(config.capture_seconds);
    thread listener;
    if (capture)
    {
        listener = thread(
            [&]
            {
                size_t exported = 0;
                unsigned char frame[65535];
                while (!cancel_ && chrono::steady_clock::now() < deadline)
                {
                    pcap_pkthdr* header = nullptr;
                    const unsigned char* bytes = nullptr;
                    pcap_pkthdr record{};
                    int rc = 0;
                    if (delegated)
                    {
                        const auto size = recv(config.capture_socket, frame, sizeof frame, MSG_DONTWAIT);
                        if (size > 0)
                        {
                            gettimeofday(&record.ts, nullptr);
                            record.len = record.caplen = bpf_u_int32(size);
                            if (!pcap_offline_filter(&delegated_filter, &record, frame))
                                continue;
                            header = &record;
                            bytes = frame;
                            rc = 1;
                        }
                        else if (size < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                        {
                            rc = -1;
                        }
                    }
                    else
                    {
                        rc = pcap_next_ex(capture, &header, &bytes);
                    }
                    if (rc == 1 && header && bytes)
                    {
                        ingest_frame(bytes, header->caplen, local_ip_text);
                        if (dump && exported < 50000)
                        {
                            auto record = *header;
                            record.caplen = min<bpf_u_int32>(record.caplen, 96);
                            pcap_dump(reinterpret_cast<unsigned char*>(dump), &record, bytes);
                            ++exported;
                        }
                    }
                    else if (rc < 0)
                    {
                        lock_guard<mutex> lock(mutex_);
                        state_.passive_enabled = false;
                        state_.capture_message =
                            string("Захват остановился с ошибкой: ") + pcap_geterr(capture);
                        break;
                    }
                    else
                        this_thread::sleep_for(chrono::milliseconds(10));
                }
                if (dump)
                {
                    const bool failed = pcap_dump_flush(dump) != 0 || ferror(pcap_dump_file(dump));
                    lock_guard<mutex> lock(mutex_);
                    state_.capture_message +=
                        failed ? " Ошибка записи PCAP."
                               : " PCAP сохранён: " + to_string(exported) + " кадров." +
                                     (exported == 50000 ? " Достигнут предел записи." : "");
                }
            });
    }
    update_status(sender >= 0 ? "ARP-обнаружение и пассивное наблюдение"
                              : "TCP-проверка без повышенных прав");
    const auto range = scan_range(network, mask);
    const uint32_t first = range.first;
    const uint32_t last = range.second;
    discover_arp(config, first, last, local_ip, local_mac, sender);
    scan_hosts(config, first, last, local_ip);
    if (listener.joinable())
    {
        if (!cancel_)
            update_status("Ожидание объявлений LLDP/CDP");
        listener.join();
    }
    if (sender >= 0)
        close(sender);
    if (delegated_filter.bf_insns)
        pcap_freecode(&delegated_filter);
    if (dump)
        pcap_dump_close(dump);
    if (capture)
        pcap_close(capture);
    finish(cancel_ ? "Остановлено" : "Аудит завершён");
}

using namespace std;
using namespace audit_internal;

CaptureResources prepare_capture(const AuditConfig& config, const string& local_ip_text)
{
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    const bool delegated = config.capture_socket >= 0;
    if (delegated)
    {
        // The socket can collect packets while the user adjusts the audit settings.
        // Discard a bounded number of stale packets before starting this session.
        unsigned char discard[1];
        for (int i = 0; i < 4096; ++i)
            if (recv(config.capture_socket, discard, sizeof discard, MSG_DONTWAIT) < 0)
                break;
    }
    pcap_t* capture = delegated ? pcap_open_dead(DLT_EN10MB, 65535)
                                : pcap_create(config.interface_name.c_str(), error_buffer);
    bpf_program delegated_filter{};
    string capture_message;
    if (capture && !delegated)
    {
        pcap_set_snaplen(capture, 65535);
        pcap_set_promisc(capture, 0);
        pcap_set_timeout(capture, 100);
        int activation = pcap_activate(capture);
        if (activation < 0)
        {
            capture_message = string("Пассивный захват недоступен: ") + pcap_geterr(capture);
            pcap_close(capture);
            capture = nullptr;
        }
        else if (pcap_datalink(capture) != DLT_EN10MB)
        {
            capture_message = "Пассивный захват недоступен: интерфейс не передаёт Ethernet-кадры";
            pcap_close(capture);
            capture = nullptr;
        }
    }
    else
    {
        capture_message = string("Пассивный захват недоступен: ") + error_buffer;
    }
    if (capture)
    {
        bpf_program filter{};
        int rc = delegated ? 0 : pcap_setnonblock(capture, 1, error_buffer);
        if (rc == 0)
        {
            const string scoped_ip = "((tcp or icmp) and (src net " + config.cidr + " or src host " +
                                     local_ip_text + ") and (dst net " + config.cidr + " or dst host " +
                                     local_ip_text + "))";
            const string discoveries = "arp or ether proto 0x88cc or udp port 5353 or udp port 67";
            const string expression = "(" + discoveries + " or ether dst 01:00:0c:cc:cc:cc or " + scoped_ip +
                                      ") or (vlan and (" + discoveries + " or " + scoped_ip + "))";
            rc = pcap_compile(capture, &filter, expression.c_str(), 1, PCAP_NETMASK_UNKNOWN);
            if (rc == 0)
            {
                if (delegated)
                    delegated_filter = filter;
                else
                {
                    rc = pcap_setfilter(capture, &filter);
                    pcap_freecode(&filter);
                }
            }
        }
        if (rc != 0)
        {
            capture_message = string("Не удалось настроить пассивный захват: ") + pcap_geterr(capture);
            pcap_close(capture);
            capture = nullptr;
        }
    }
    int sender = delegated ? fcntl(config.capture_socket, F_DUPFD_CLOEXEC, 0)
                           : socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
    if (sender < 0)
    {
        if (!capture_message.empty())
            capture_message += " ";
        capture_message += "ARP-запросы недоступны без CAP_NET_RAW.";
    }
    pcap_dumper_t* dump = nullptr;
    if (!config.pcap_path.empty() && capture)
    {
        const int file = open(config.pcap_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (file >= 0)
        {
            if (fchmod(file, 0600) == 0)
            {
                // Reopen the already-created inode and let libpcap own its output stream.
                const string file_path = "/proc/self/fd/" + to_string(file);
                dump = pcap_dump_open(capture, file_path.c_str());
            }
            close(file);
        }
        if (!dump)
            capture_message += " PCAP не открыт. Выберите новый файл в доступном каталоге.";
    }
    else if (!config.pcap_path.empty())
    {
        capture_message += " PCAP не записан: захват недоступен.";
    }

    CaptureResources resources;
    resources.capture = capture;
    resources.delegated = delegated;
    resources.delegated_filter = delegated_filter;
    resources.capture_message = capture_message;
    resources.sender = sender;
    resources.dump = dump;
    return resources;
}
