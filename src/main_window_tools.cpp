#include "main_window.h"

void MainWindow::connectToolSignals()
{
    connect(snmpButton_, &QPushButton::clicked, this, &MainWindow::runSnmpQuery);
    connect(cveButton_, &QPushButton::clicked, this, &MainWindow::checkCveCatalog);
}

void MainWindow::runSnmpQuery()
{
    QString address;
    if (!selectedDeviceInAuditScope(address))
    {
        QMessageBox::information(this, "SNMPv3", "Выберите устройство из проверенного диапазона.");
        return;
    }

    QString program = QStandardPaths::findExecutable("snmpget", {"/usr/bin", "/usr/local/bin"});
    QStringList prefix;
    if (!prepareSnmpCommand(program, prefix))
        return;
    startSnmpProcess(program, prefix, address);
}

bool MainWindow::prepareSnmpCommand(QString& program, QStringList& prefix)
{
    if (geteuid() != 0)
        return showSnmpCommandError(program);

    bool validUid = false;
    const uint uid = qEnvironmentVariable("SUDO_UID").toUInt(&validUid);
    const auto* user = validUid && uid ? getpwuid(uid) : nullptr;
    if (user && !program.isEmpty() && QFile::exists("/usr/sbin/runuser"))
    {
        prefix << "-u" << QString::fromLocal8Bit(user->pw_name) << "--" << program;
        program = "/usr/sbin/runuser";
        return true;
    }
    program.clear();
    return showSnmpCommandError(program);
}

bool MainWindow::showSnmpCommandError(const QString& program)
{
    if (!program.isEmpty())
        return true;
    QMessageBox::information(this,
                             "SNMPv3",
                             "Требуется клиент Net-SNMP и запуск из пользовательской сессии. "
                             "Параметры доступа считываются из пользовательской конфигурации Net-SNMP.");
    return false;
}

void MainWindow::startSnmpProcess(const QString& program, const QStringList& prefix, const QString& address)
{
    auto* process = new QProcess(this);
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

void MainWindow::connectSnmpProcess(QProcess* process, const QString& address)
{
    connect(process,
            &QProcess::errorOccurred,
            this,
            [this, process](QProcess::ProcessError error)
            {
                if (error != QProcess::FailedToStart)
                    return;
                snmpButton_->setEnabled(true);
                QMessageBox::warning(this, "SNMPv3", "Не удалось запустить snmpget.");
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

void MainWindow::showSnmpResult(QProcess* process,
                                const QString& address,
                                int code,
                                QProcess::ExitStatus status)
{
    const bool success = status == QProcess::NormalExit && code == 0;
    QMessageBox details(this);
    details.setWindowTitle("SNMPv3 · " + address);
    details.setTextFormat(Qt::PlainText);
    const QByteArray output = success ? process->readAllStandardOutput() : process->readAllStandardError();
    details.setText(QString::fromUtf8(output).left(4096));
    if (details.text().isEmpty())
        details.setText("Ответ не получен.");
    process->deleteLater();
    details.exec();
}

void MainWindow::checkCveCatalog()
{
    const QString cpe = promptCpe();
    if (cpe.isEmpty())
        return;

    QJsonArray catalog;
    if (!readCveCatalog(catalog))
        return;
    showCveMatches(catalog, cpe);
}

QString MainWindow::promptCpe()
{
    bool accepted = false;
    const QString cpe = QInputDialog::getText(this,
                                              "Сверка CVE",
                                              "Введите точный CPE 2.3 из инвентаризации, включая версию.",
                                              QLineEdit::Normal,
                                              {},
                                              &accepted)
                            .trimmed();
    if (!accepted || !cpe.startsWith("cpe:2.3:"))
        return {};
    return cpe;
}

bool MainWindow::readCveCatalog(QJsonArray& catalog)
{
    const QString path = QFileDialog::getOpenFileName(this,
                                                      "Открыть локальный каталог CVE",
                                                      QApplication::applicationDirPath() + "/../data",
                                                      "JSON (*.json)");
    if (path.isEmpty())
        return false;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 20 * 1024 * 1024)
    {
        QMessageBox::warning(this, "Сверка CVE", "Каталог недоступен или больше 20 МБ.");
        return false;
    }
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll());
    if (!document.isArray())
    {
        QMessageBox::warning(this, "Сверка CVE", "Ожидается JSON-массив записей cpe, cve, cvss и source.");
        return false;
    }
    catalog = document.array();
    return true;
}

void MainWindow::showCveMatches(const QJsonArray& catalog, const QString& cpe)
{
    const QStringList matches = advisory_matches(catalog, cpe);
    QMessageBox result(this);
    result.setWindowTitle("Сверка CVE");
    result.setTextFormat(Qt::PlainText);
    result.setText(matches.isEmpty() ? "В этом каталоге нет совпадений для данного CPE."
                                     : "Совпадения в каталоге: " + QString::number(matches.size()) +
                                           ". Сверьте исправления у поставщика.");
    result.setDetailedText(matches.join("\n\n"));
    result.exec();
}
