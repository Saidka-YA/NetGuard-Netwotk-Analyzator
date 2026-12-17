#include "audit/audit_capture.h"

using namespace std;

static void activateCapture(pcap_t*& capture, string& capture_message)
{
    int activation = pcap_set_snaplen(capture, 65535);
    if (!activation)
        activation = pcap_set_promisc(capture, 0);
    if (!activation)
        activation = pcap_set_timeout(capture, 100);
    if (!activation)
        activation = pcap_activate(capture);
    if (activation < 0)
    {
        const char* detail = pcap_geterr(capture);
        capture_message =
            string("Пассивный захват недоступен: ") + (*detail ? detail : pcap_statustostr(activation));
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

static void configureFilter(const AuditConfig& config,
                            const string& local_ip_text,
                            pcap_t*& capture,
                            bpf_program& delegated_filter,
                            string& capture_message)
{
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    const bool delegated = config.capture_socket >= 0;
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

static pcap_dumper_t* openDump(const AuditConfig& config, pcap_t* capture, string& capture_message)
{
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

    return dump;
}

CaptureResources prepare_capture(const AuditConfig& config, const string& local_ip_text)
{
    char error_buffer[PCAP_ERRBUF_SIZE]{};
    const bool delegated = config.capture_socket >= 0;
    if (!delegated && !config.native_capture)
    {
        CaptureResources resources;
        if (!config.pcap_path.empty())
            resources.capture_message = "Для записи PCAP включите полный режим и повторите аудит.";
        return resources;
    }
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
        activateCapture(capture, capture_message);
    }
    else if (!capture)
    {
        capture_message = string("Пассивный захват недоступен: ") +
                          (delegated ? "не удалось создать контекст libpcap" : error_buffer);
    }
    if (capture)
    {
        configureFilter(config, local_ip_text, capture, delegated_filter, capture_message);
    }
    int sender = delegated ? fcntl(config.capture_socket, F_DUPFD_CLOEXEC, 0)
                           : socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
    if (sender < 0)
    {
        if (!capture_message.empty())
            capture_message += " ";
        capture_message += string("ARP-запросы недоступны: ") + strerror(errno);
    }
    pcap_dumper_t* dump = openDump(config, capture, capture_message);
    CaptureResources resources;
    resources.capture = capture;
    resources.delegated = delegated;
    resources.delegated_filter = delegated_filter;
    resources.capture_message = capture_message;
    resources.sender = sender;
    resources.dump = dump;
    return resources;
}

void closeCapture(CaptureResources& resources)
{
    if (resources.sender >= 0)
        close(resources.sender);
    if (resources.delegated_filter.bf_insns)
        pcap_freecode(&resources.delegated_filter);
    if (resources.dump)
        pcap_dump_close(resources.dump);
    if (resources.capture)
        pcap_close(resources.capture);
}
