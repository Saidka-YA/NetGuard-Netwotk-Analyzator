#include "capture/capture_channel.h"

using namespace std;

namespace
{
bool unix_address(const string& path, sockaddr_un& address)
{
    if (path.empty() || path.size() >= sizeof address.sun_path)
        return false;
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, path.c_str(), path.size() + 1);
    return true;
}

int ethernet_socket(const string& name)
{
    if (name.empty() || name.size() >= IFNAMSIZ)
        return -1;
    const unsigned index = if_nametoindex(name.c_str());
    if (!index)
        return -1;
    const int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0)
        return -1;
    ifreq info{};
    memcpy(info.ifr_name, name.c_str(), name.size() + 1);
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = int(index);
    if (ioctl(fd, SIOCGIFHWADDR, &info) != 0 ||
        (info.ifr_hwaddr.sa_family != ARPHRD_ETHER && info.ifr_hwaddr.sa_family != ARPHRD_LOOPBACK) ||
        bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0)
    {
        close(fd);
        return -1;
    }
    return fd;
}
} // namespace

int listen_for_capture(const char* path)
{
    sockaddr_un address{};
    if (!path || !unix_address(path, address))
        return -1;
    const int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0 || listen(fd, 1) != 0)
    {
        close(fd);
        return -1;
    }
    return fd;
}

int receive_capture(int listener)
{
    const int peer = accept4(listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (peer < 0)
        return -1;
    ucred identity{};
    socklen_t length = sizeof identity;
    int result = -1;
    if (getsockopt(peer, SOL_SOCKET, SO_PEERCRED, &identity, &length) == 0 && identity.uid == 0)
    {
        char byte{};
        iovec payload{&byte, 1};
        alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
        msghdr message{};
        message.msg_iov = &payload;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof control;
        if (recvmsg(peer, &message, MSG_CMSG_CLOEXEC) == 1)
        {
            const cmsghdr* header = CMSG_FIRSTHDR(&message);
            if (header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
                header->cmsg_len == CMSG_LEN(sizeof(int)))
            {
                memcpy(&result, CMSG_DATA(header), sizeof result);
            }
        }
    }
    close(peer);
    return result;
}

bool send_capture(const string& path, const string& interface_name)
{
    if (geteuid() != 0)
        return false;
    sockaddr_un address{};
    if (!unix_address(path, address))
        return false;
    const int peer = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (peer < 0)
        return false;
    bool sent = false;
    if (connect(peer, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0)
    {
        ucred identity{};
        socklen_t length = sizeof identity;
        const char* caller = getenv("PKEXEC_UID");
        if (caller && getsockopt(peer, SOL_SOCKET, SO_PEERCRED, &identity, &length) == 0 &&
            to_string(identity.uid) == caller)
        {
            const int capture = ethernet_socket(interface_name);
            if (capture >= 0)
            {
                char byte = 'C';
                iovec payload{&byte, 1};
                alignas(cmsghdr) char control[CMSG_SPACE(sizeof capture)]{};
                msghdr message{};
                message.msg_iov = &payload;
                message.msg_iovlen = 1;
                message.msg_control = control;
                message.msg_controllen = sizeof control;
                cmsghdr* header = CMSG_FIRSTHDR(&message);
                header->cmsg_level = SOL_SOCKET;
                header->cmsg_type = SCM_RIGHTS;
                header->cmsg_len = CMSG_LEN(sizeof capture);
                memcpy(CMSG_DATA(header), &capture, sizeof capture);
                sent = sendmsg(peer, &message, MSG_NOSIGNAL) == 1;
                close(capture);
            }
        }
    }
    close(peer);
    return sent;
}
