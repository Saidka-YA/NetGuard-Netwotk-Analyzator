#include "main_window.h"

void MainWindow::connectAuditSignals()
{
    connect(cidrInput_,
            &QLineEdit::textChanged,
            this,
            [this] { startButton_->setEnabled(updateScopePreview() && !engine_.snapshot().running); });
    connect(startButton_, &QPushButton::clicked, this, &MainWindow::startAudit);
    connect(stopButton_, &QPushButton::clicked, this, &MainWindow::stopAudit);
    connect(devicesTable_,
            &QTableWidget::currentCellChanged,
            this,
            [this] { updateDeviceCard(engine_.snapshot()); });
}

bool MainWindow::updateScopePreview()
{
    string effective;
    string error;
    uint64_t count = 0;
    const bool valid = resolve_local_cidr(interfaceBox_->currentText().toStdString(),
                                          cidrInput_->text().trimmed().toStdString(),
                                          effective,
                                          count,
                                          error);
    updateScopePreviewText(valid, effective, count, error);
    return valid;
}

void MainWindow::updateScopePreviewText(bool valid,
                                        const string& effective,
                                        uint64_t count,
                                        const string& error)
{
    if (!valid)
    {
        scopePreview_->setText(qs(error));
        return;
    }

    scopePreview_->setText(QString("Будет проверено %1 адресов в %2")
                               .arg(QLocale(QLocale::Russian).toString(qulonglong(count)))
                               .arg(qs(effective)));
}

void MainWindow::startAudit()
{
    AuditConfig config;
    if (!readAuditConfig(config) || !confirmAuditScope(config))
        return;

    config.icmp = icmpCheck_->isChecked();
    if (captureAvailable_)
        config.capture_socket = captureSocket_;
    if (!selectPcapPath(config))
        return;

    string error;
    if (!engine_.start(config, error))
        QMessageBox::warning(this, "Ошибка", qs(error));
}

bool MainWindow::readAuditConfig(AuditConfig& config)
{
    vector<int> selectedPorts;
    if (!parse_ports(portsInput_->text().trimmed().toStdString(), selectedPorts))
    {
        QMessageBox::warning(this, "Ошибка", "Укажите от 1 до 32 корректных TCP-портов.");
        return false;
    }

    config.interface_name = interfaceBox_->currentText().toStdString();
    config.cidr = cidrInput_->text().trimmed().toStdString();
    config.ports = std::move(selectedPorts);
    config.capture_seconds = durationInput_->value();
    return true;
}

bool MainWindow::confirmAuditScope(const AuditConfig& config)
{
    string effective;
    string error;
    uint64_t hostCount = 0;
    if (!resolve_local_cidr(config.interface_name, config.cidr, effective, hostCount, error))
    {
        QMessageBox::warning(this, "Диапазон сети", qs(error));
        return false;
    }

    uint32_t wantedNetwork = 0;
    uint32_t wantedMask = 0;
    uint32_t actualNetwork = 0;
    uint32_t actualMask = 0;
    parse_cidr(config.cidr, wantedNetwork, wantedMask);
    parse_cidr(effective, actualNetwork, actualMask);
    if (hostCount <= 1024 && wantedMask == actualMask)
        return true;

    const QString message = QString("Будет проверено %1 адресов в локальной сети %2. Начать аудит?")
                                .arg(QLocale(QLocale::Russian).toString(qulonglong(hostCount)))
                                .arg(qs(effective));
    return QMessageBox::question(this,
                                 "Подтвердите диапазон",
                                 message,
                                 QMessageBox::Yes | QMessageBox::Cancel,
                                 QMessageBox::Cancel) == QMessageBox::Yes;
}

bool MainWindow::selectPcapPath(AuditConfig& config)
{
    if (!savePcapCheck_->isChecked())
        return true;

    const QString path = QFileDialog::getSaveFileName(this,
                                                      "Выберите новый файл PCAP",
                                                      "audit.pcap",
                                                      "PCAP (*.pcap)",
                                                      nullptr,
                                                      QFileDialog::DontConfirmOverwrite);
    if (path.isEmpty())
        return false;
    config.pcap_path = QFile::encodeName(path).toStdString();
    return true;
}

void MainWindow::stopAudit()
{
    engine_.request_stop();
}

bool MainWindow::selectedDeviceInAuditScope(QString& address) const
{
    const auto* selected = devicesTable_->item(devicesTable_->currentRow(), 0);
    uint32_t network = 0;
    uint32_t mask = 0;
    if (!selected || !parse_cidr(engine_.snapshot().effective_cidr, network, mask))
        return false;

    in_addr target{};
    address = selected->text();
    return inet_pton(AF_INET, address.toLatin1().constData(), &target) == 1 &&
           (ntohl(target.s_addr) & mask) == network;
}
void MainWindow::buildAuditControls(QVBoxLayout* layout)
{
    auto* form = new QFormLayout;
    interfaceBox_ = new QComboBox(this);
    interfaceBox_->addItems(available_interfaces());

    const int requestedInterface = interfaceBox_->findText(argumentValue("--netguard-interface"));
    if (requestedInterface >= 0)
        interfaceBox_->setCurrentIndex(requestedInterface);

    cidrInput_ = new QLineEdit(default_cidr(interfaceBox_->currentText()), this);
    if (requestedInterface >= 0)
        cidrInput_->setText(argumentValue("--netguard-cidr"));

    portsInput_ = new QLineEdit("21,22,23,80,443,8080", this);
    if (!argumentValue("--netguard-ports").isEmpty())
        portsInput_->setText(argumentValue("--netguard-ports"));

    durationInput_ = new QSpinBox(this);
    durationInput_->setRange(5, 120);
    durationInput_->setValue(35);
    durationInput_->setSuffix(" с");
    bool hasDuration = false;
    const int requestedDuration = argumentValue("--netguard-duration").toInt(&hasDuration);
    if (hasDuration)
        durationInput_->setValue(requestedDuration);

    scopePreview_ = new QLabel(this);
    scopePreview_->setWordWrap(true);
    icmpCheck_ = new QCheckBox("Проверять ответ ICMP Echo", this);
    icmpCheck_->setChecked(arguments_.contains("--netguard-icmp"));
    savePcapCheck_ = new QCheckBox("Записать PCAP (первые 96 байт каждого кадра)", this);

    form->addRow("Интерфейс:", interfaceBox_);
    form->addRow("Диапазон IPv4 (CIDR)", cidrInput_);
    cidrInput_->setPlaceholderText("Например, 192.168.1.0/24");
    form->addRow(scopePreview_);
    form->addRow("TCP-порты через запятую:", portsInput_);
    form->addRow("Время пассивного наблюдения:", durationInput_);
    form->addRow(icmpCheck_);
    form->addRow(savePcapCheck_);
    layout->addLayout(form);

    modeLabel_ = new QLabel(this);
    modeLabel_->setWordWrap(true);
    modeLabel_->setStyleSheet("QLabel { padding: 8px; border-radius: 5px; }");
    layout->addWidget(modeLabel_);
    enableCaptureButton_ = new QPushButton("Включить полный режим", this);
    layout->addWidget(enableCaptureButton_, 0, Qt::AlignLeft);
}

void MainWindow::buildActionBar(QVBoxLayout* layout)
{
    auto* actions = new QHBoxLayout;
    startButton_ = new QPushButton("Начать аудит", this);
    startButton_->setObjectName("auditStart");
    stopButton_ = new QPushButton("Остановить", this);
    saveButton_ = new QPushButton("Экспорт JSON", this);
    compareButton_ = new QPushButton("Сравнить с прошлым отчётом", this);
    snmpButton_ = new QPushButton("SNMPv3", this);
    cveButton_ = new QPushButton("Сверка CVE", this);
    stopButton_->setEnabled(false);

    actions->addWidget(startButton_);
    actions->addWidget(stopButton_);
    actions->addWidget(saveButton_);
    actions->addWidget(compareButton_);
    actions->addWidget(snmpButton_);
    actions->addWidget(cveButton_);
    actions->addStretch();
    layout->addLayout(actions);

    summaryLabel_ = new QLabel("Выберите локальный диапазон и начните аудит.", this);
    progressBar_ = new QProgressBar(this);
    progressBar_->setVisible(false);
    captureNote_ = new QLabel(this);
    captureNote_->setWordWrap(true);
    captureNote_->setStyleSheet("QLabel { color: #f5d68d; }");
    layout->addWidget(summaryLabel_);
    layout->addWidget(progressBar_);
    layout->addWidget(captureNote_);
}
