#pragma once
#include "audit/audit.h"
#include <QFile>
#include <QMessageBox>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QStandardPaths>
#include <QTimer>
#include <arpa/inet.h>
#include <pwd.h>
#include <unistd.h>

class SnmpQuery : public QObject
{
public:
    SnmpQuery(QWidget* parent, QPushButton* button) : QObject(parent), window_(parent), snmpButton_(button) {}
    void run(const QString& address, const string& scope);

private:
    QWidget* window_;
    QPushButton* snmpButton_;
    bool prepareSnmpCommand(QString& program, QStringList& prefix);
    bool showSnmpCommandError(const QString& program);
    void startSnmpProcess(const QString& program, const QStringList& prefix, const QString& address);
    void connectSnmpProcess(QProcess* process, const QString& address);
    void showSnmpResult(QProcess* process, const QString& address, int code, QProcess::ExitStatus status);
};
