#include "audit/audit_capture.h"

using namespace std;

static void exportFrame(pcap_dumper_t* dump, pcap_pkthdr record, const unsigned char* bytes, size_t& exported)
{
    if (!dump || exported >= 50000)
        return;
    record.caplen = min<bpf_u_int32>(record.caplen, 96);
    pcap_dump(reinterpret_cast<unsigned char*>(dump), &record, bytes);
    ++exported;
}

static string dumpSummary(pcap_dumper_t* dump, size_t exported)
{
    if (pcap_dump_flush(dump) != 0 || ferror(pcap_dump_file(dump)))
        return " Ошибка записи PCAP.";
    string message = " PCAP сохранён: " + to_string(exported) + " кадров.";
    if (exported == 50000)
        message += " Достигнут предел записи.";
    return message;
}

void AuditEngine::listenFrames(const AuditConfig& config,
                               const string& local_ip_text,
                               CaptureResources& resources,
                               chrono::steady_clock::time_point deadline)
{
    pcap_t* capture = resources.capture;
    pcap_dumper_t* dump = resources.dump;
    const bool delegated = resources.delegated;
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
            const ssize_t size = recv(config.capture_socket, frame, sizeof frame, MSG_DONTWAIT);
            if (size > 0)
            {
                gettimeofday(&record.ts, nullptr);
                record.len = record.caplen = bpf_u_int32(size);
                if (!pcap_offline_filter(&resources.delegated_filter, &record, frame))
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
            exportFrame(dump, *header, bytes, exported);
        }
        else if (rc < 0)
        {
            const string reason = delegated ? strerror(errno) : pcap_geterr(capture);
            lock_guard<mutex> lock(data_.guard);
            data_.state.passive_enabled = false;
            data_.state.capture_message = "Захват остановился с ошибкой: " + reason;
            break;
        }
        else
            this_thread::sleep_for(chrono::milliseconds(10));
    }
    if (dump)
    {
        const string message = dumpSummary(dump, exported);
        lock_guard<mutex> lock(data_.guard);
        data_.state.capture_message += message;
    }
}

void AuditEngine::run(
    AuditConfig config, uint32_t network, uint32_t mask, uint32_t local_ip, vector<unsigned char> local_mac)
{
    const uint32_t local_ip_be = htonl(local_ip);
    const string local_ip_text = ipv4(reinterpret_cast<const unsigned char*>(&local_ip_be));
    CaptureResources resources = prepare_capture(config, local_ip_text);
    const int sender = resources.sender;
    {
        lock_guard<mutex> lock(data_.guard);
        data_.state.passive_enabled = resources.capture != nullptr;
        data_.state.arp_probe_enabled = sender >= 0;
        data_.state.capture_message = resources.capture_message;
    }

    thread listener;
    if (resources.capture)
    {
        const chrono::steady_clock::time_point deadline =
            chrono::steady_clock::now() + chrono::seconds(config.capture_seconds);
        listener = thread([&config, &resources, &local_ip_text, deadline, this]
                          { listenFrames(config, local_ip_text, resources, deadline); });
    }
    update_status(sender >= 0 ? "ARP-обнаружение и пассивное наблюдение"
                              : "TCP-проверка без повышенных прав");
    const pair<uint32_t, uint32_t> range = scan_range(network, mask);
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
    closeCapture(resources);
    lock_guard<mutex> lock(data_.guard);
    data_.state.status = cancel_ ? "Остановлено" : "Аудит завершён";
    data_.state.running = false;
    running_ = false;
}
