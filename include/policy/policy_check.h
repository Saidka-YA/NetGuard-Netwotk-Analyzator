#pragma once

#include <QHostAddress>
#include <QSslSocket>
#include <QString>
#include <QTcpSocket>
#include <QUrl>
#include <array>

using namespace std;

struct Target
{
    QHostAddress address;
    quint16 port = 0;
};

struct Observation
{
    QString state = "проверка не выполнялась";
    QString detail;
    bool telnet = false;
};

struct Evidence
{
    Observation ssh;
    Observation http;
    Observation https;
    Observation telnet;
    Observation service;
    bool collected = false;
    QString time;
};

struct Rule
{
    QString name;
    QString status;
    QString detail;
};

bool parseTarget(const QString& text, Target& target);
Observation tcp(const Target& target, bool readGreeting = false);
Observation plainHttp(const QHostAddress& address);
Observation secureHttp(const QHostAddress& address);
array<Rule, 4> evaluate(const Evidence& admin, const Evidence& guest, const Target& service);
