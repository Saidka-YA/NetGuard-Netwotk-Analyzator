#include "ui/snmp_query.h"

using namespace std;

static bool inAuditScope(const QString& address, const string& scope)
{
    uint32_t network = 0;
    uint32_t mask = 0;
    if (address.isEmpty() || !parse_cidr(scope, network, mask))
        return false;

    in_addr target{};
    return inet_pton(AF_INET, address.toLatin1().constData(), &target) == 1 &&
           (ntohl(target.s_addr) & mask) == network;
}

void SnmpQuery::run(const QString& address, const string& scope)
{
    if (!inAuditScope(address, scope))
    {
        QMessageBox::information(window_, "SNMPv3", "Выберите устройство из проверенного диапазона.");
        return;
    }
    QString program = QStandardPaths::findExecutable("snmpget", {"/usr/bin", "/usr/local/bin"});
    QStringList prefix;
    if (!prepareSnmpCommand(program, prefix))
        return;
    startSnmpProcess(program, prefix, address);
}

bool SnmpQuery::prepareSnmpCommand(QString& program, QStringList& prefix)
{
    if (geteuid() != 0)
        return showSnmpCommandError(program);

    bool validUid = false;
    const uint uid = qEnvironmentVariable("SUDO_UID").toUInt(&validUid);
    const passwd* user = validUid && uid ? getpwuid(uid) : nullptr;
    if (user && !program.isEmpty() && QFile::exists("/usr/sbin/runuser"))
    {
        prefix << "-u" << QString::fromLocal8Bit(user->pw_name) << "--" << program;
        program = "/usr/sbin/runuser";
        return true;
    }
    program.clear();
    return showSnmpCommandError(program);
}

bool SnmpQuery::showSnmpCommandError(const QString& program)
{
    if (!program.isEmpty())
        return true;
    QMessageBox::information(window_,
                             "SNMPv3",
                             "Требуется клиент Net-SNMP и запуск из пользовательской сессии. "
                             "Параметры доступа считываются из пользовательской конфигурации Net-SNMP.");
    return false;
}

void SnmpQuery::startSnmpProcess(const QString& program, const QStringList& prefix, const QString& address)
{
    QProcess* process = new QProcess(this);
    if (!prefix.isEmpty())
    {
        QProcessEnvironment clean;
        clean.insert("PATH", "/usr/sbin:/usr/bin:/bin");
        process->setProcessEnvironment(clean);
    }
    snmpButton_->setEnabled(false);
    connectSnmpProcess(process, address);
    const QStringList arguments = prefix + QStringList{"-v",
                                                       "3",
                                                       "-l",
                                                       "authPriv",
                                                       "-On",
                                                       "-r",
                                                       "0",
                                                       "-t",
                                                       "2",
                                                       "udp:" + address,
                                                       ".1.3.6.1.2.1.1.1.0",
                                                       ".1.3.6.1.2.1.1.2.0",
                                                       ".1.3.6.1.2.1.1.5.0"};
    process->start(program, arguments);
    QTimer::singleShot(7000,
                       process,
                       [process]
                       {
                           if (process->state() != QProcess::NotRunning)
                               process->kill();
                       });
}

void SnmpQuery::connectSnmpProcess(QProcess* process, const QString& address)
{
    connect(process,
            &QProcess::errorOccurred,
            this,
            [this, process](QProcess::ProcessError error)
            {
                if (error != QProcess::FailedToStart)
                    return;
                snmpButton_->setEnabled(true);
                QMessageBox::warning(window_, "SNMPv3", "Не удалось запустить snmpget.");
                process->deleteLater();
            });
    connect(process,
            &QProcess::finished,
            this,
            [this, process, address](int code, QProcess::ExitStatus status)
            {
                snmpButton_->setEnabled(true);
                showSnmpResult(process, address, code, status);
            });
}

void SnmpQuery::showSnmpResult(QProcess* process,
                               const QString& address,
                               int code,
                               QProcess::ExitStatus status)
{
    const bool success = status == QProcess::NormalExit && code == 0;
    QMessageBox details(window_);
    details.setWindowTitle("SNMPv3 · " + address);
    details.setTextFormat(Qt::PlainText);
    const QByteArray output = success ? process->readAllStandardOutput() : process->readAllStandardError();
    details.setText(QString::fromUtf8(output).left(4096));
    if (details.text().isEmpty())
        details.setText("Ответ не получен.");
    process->deleteLater();
    details.exec();
}
