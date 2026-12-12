#pragma once

#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netpacket/packet.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

using CaptureListen = int (*)(const char*);
using CaptureReceive = int (*)(int);

extern "C" int listen_for_capture(const char* path);
extern "C" int receive_capture(int listener);
bool send_capture(const std::string& path, const std::string& interface_name);
