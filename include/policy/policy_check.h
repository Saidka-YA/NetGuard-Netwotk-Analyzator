#pragma once

#include "policy/local_policy.h"
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QSslSocket>
#include <QString>
#include <QTcpSocket>
#include <QUrl>
#include <vector>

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
    QString tlsVersion{};
    QString certificateExpiry{};
    int daysRemaining = -1;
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

struct Policy
{
    QString name = "Стандартная";
    QString version = "1.0";
    QString ssh = "admin_only";
    QString https = "allow_redirect";
    QString telnet = "require_ssh";
    bool isolation = true;
    QJsonArray rules{};
    QSet<QString> inputs{};

    bool uses(const QString& input) const;
    bool needsLocal() const;
    bool needsService() const;
    bool needsPoint(bool fromAdmin) const;

    QJsonObject json() const;
    bool needsManagement() const;
};

Policy standardPolicy();
bool readPolicy(const QByteArray& data, Policy& policy, QString& error);

struct Rule
{
    QString id, name, status, detail, expected, advice;
    QString priority{};
    bool localCheck = false;
};

bool parseTarget(const QString& text, Target& target);
Observation tcp(const Target& target, bool readGreeting = false);
Observation plainHttp(const QHostAddress& address);
Observation secureHttp(const QHostAddress& address);
QString policyHelp();
QString summarize(const Observation& observation);
bool parseRules(const QJsonObject& obj, Policy& policy, QString& error);
vector<Rule> evaluateRules(const Evidence& admin,
                           const Evidence& guest,
                           const Target& service,
                           const Policy& policy,
                           const LocalEvidence& local = {});
vector<Rule> evaluate(const Evidence& admin,
                      const Evidence& guest,
                      const Target& service,
                      const Policy& policy = {},
                      const LocalEvidence& local = {});
QStringList comparePolicy(const QJsonObject& before, const QJsonObject& after, QString& error);
