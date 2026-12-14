#pragma once

#include <QString>
#include <QStringList>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <string>
#include <sys/socket.h>

QString default_cidr(const QString& interface_name);
QStringList available_interfaces();
