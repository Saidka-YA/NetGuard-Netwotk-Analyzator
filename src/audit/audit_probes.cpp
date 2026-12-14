#include "audit/audit_internal.h"

using namespace std;

extern char** environ;

namespace audit_internal
{
bool interface_details(const string& name, uint32_t& ip, uint32_t& mask, vector<unsigned char>& mac)
{
    if (name.empty() || name.size() >= IFNAMSIZ || !if_nametoindex(name.c_str()))
        return false;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return false;
    ifreq req{};
    snprintf(req.ifr_name, sizeof req.ifr_name, "%s", name.c_str());
    bool ok = ioctl(fd, SIOCGIFADDR, &req) == 0;
    if (ok)
        ip = ntohl(reinterpret_cast<sockaddr_in*>(&req.ifr_addr)->sin_addr.s_addr);
    if (ok)
        ok = ioctl(fd, SIOCGIFNETMASK, &req) == 0;
    if (ok)
        mask = ntohl(reinterpret_cast<sockaddr_in*>(&req.ifr_netmask)->sin_addr.s_addr);
    if (ok)
        ok = ioctl(fd, SIOCGIFHWADDR, &req) == 0;
    if (ok)
    {
        const unsigned char* p = reinterpret_cast<unsigned char*>(req.ifr_hwaddr.sa_data);
        mac.assign(p, p + 6);
    }
    close(fd);
    return ok;
}

bool send_arp(int fd, unsigned ifindex, const vector<unsigned char>& mac, uint32_t source, uint32_t target)
{
    unsigned char frame[42]{};
    memset(frame, 0xff, 6);
    memcpy(frame + 6, mac.data(), 6);
    frame[12] = 0x08;
    frame[13] = 0x06;
    frame[15] = 1;
    frame[16] = 8;
    frame[18] = 6;
    frame[19] = 4;
    frame[21] = 1;
    memcpy(frame + 22, mac.data(), 6);
    uint32_t source_be = htonl(source), target_be = htonl(target);
    memcpy(frame + 28, &source_be, 4);
    memcpy(frame + 38, &target_be, 4);
    sockaddr_ll to{};
    to.sll_family = AF_PACKET;
    to.sll_ifindex = int(ifindex);
    to.sll_protocol = htons(ETH_P_ARP);
    to.sll_halen = 6;
    memset(to.sll_addr, 0xff, 6);
    return sendto(fd, frame, sizeof frame, 0, reinterpret_cast<sockaddr*>(&to), sizeof to) ==
           ssize_t(sizeof frame);
}

PortResult tcp_probe(const string& ip, int port)
{
    PortResult result{port, "нет ответа", ""};
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0)
    {
        result.state = "ошибка";
        return result;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(uint16_t(port));
    inet_pton(AF_INET, ip.c_str(), &address.sin_addr);
    int rc = connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof address);
    if (rc < 0 && errno != EINPROGRESS)
    {
        result.state = errno == ECONNREFUSED ? "закрыт" : "ошибка";
        close(fd);
        return result;
    }
    if (rc < 0)
    {
        pollfd wait{fd, POLLOUT, 0};
        rc = poll(&wait, 1, 350);
        if (rc == 0)
        {
            close(fd);
            return result;
        }
        int error = 0;
        socklen_t size = sizeof error;
        if (rc < 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) < 0)
            error = EIO;
        if (error != 0)
        {
            result.state = error == ECONNREFUSED ? "закрыт" : "нет ответа";
            close(fd);
            return result;
        }
    }
    result.state = "открыт";
    if (port == 80 || port == 8080 || port == 8000)
    {
        const string request = "HEAD / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n";
        send(fd, request.data(), request.size(), MSG_NOSIGNAL);
    }
    pollfd wait{fd, POLLIN, 0};
    if (poll(&wait, 1, 180) > 0 && (wait.revents & POLLIN))
    {
        unsigned char buffer[256];
        ssize_t n = recv(fd, buffer, sizeof buffer, 0);
        if (n > 0)
            result.banner = clean_text(buffer, size_t(n));
    }
    close(fd);
    return result;
}

bool icmp_echo(in_addr address, in_addr source)
{
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (fd < 0)
    {
        if (errno != EACCES && errno != EPERM)
            return false;
        char program[] = "/usr/bin/ping";
        char family[] = "-4", quiet[] = "-q", count[] = "-c", one[] = "1";
        char deadline[] = "-w", iface[] = "-I";
        string target_text = ipv4(reinterpret_cast<const unsigned char*>(&address));
        string source_text = ipv4(reinterpret_cast<const unsigned char*>(&source));
        char* args[]{program,
                     family,
                     quiet,
                     count,
                     one,
                     deadline,
                     one,
                     iface,
                     source_text.data(),
                     target_text.data(),
                     nullptr};
        posix_spawn_file_actions_t actions;
        if (posix_spawn_file_actions_init(&actions) != 0)
            return false;
        pid_t pid = -1;
        const bool started =
            posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
            posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
            posix_spawn(&pid, program, &actions, nullptr, args, environ) == 0;
        posix_spawn_file_actions_destroy(&actions);
        if (!started)
            return false;
        int status = 0;
        pid_t result;
        do
        {
            result = waitpid(pid, &status, 0);
        } while (result < 0 && errno == EINTR);
        return result == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    sockaddr_in target{}, local{};
    target.sin_family = local.sin_family = AF_INET;
    target.sin_addr = address;
    local.sin_addr = source;
    icmphdr request{};
    request.type = ICMP_ECHO;
    request.un.echo.sequence = htons(1);
    bool replied = false;
    if (bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof local) == 0 &&
        connect(fd, reinterpret_cast<sockaddr*>(&target), sizeof target) == 0 &&
        send(fd, &request, sizeof request, MSG_NOSIGNAL) == sizeof request)
    {
        pollfd ready{fd, POLLIN, 0};
        icmphdr answer{};
        if (poll(&ready, 1, 250) > 0 && (ready.revents & POLLIN) &&
            recv(fd, &answer, sizeof answer, MSG_DONTWAIT) == sizeof answer)
            replied = answer.type == ICMP_ECHOREPLY && answer.code == 0 &&
                      answer.un.echo.sequence == request.un.echo.sequence;
    }
    close(fd);
    return replied;
}

} // namespace audit_internal
