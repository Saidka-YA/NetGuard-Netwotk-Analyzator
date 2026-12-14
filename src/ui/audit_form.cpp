#include "ui/audit_form.h"

AuditForm::AuditForm(QWidget* window,
                     AuditEngine& engine,
                     const QStringList& arguments,
                     QVBoxLayout* layout,
                     QHBoxLayout* actions)
    : QObject(window), window_(window), engine_(engine), arguments_(arguments)
{
    addFields(layout);
    addActions(actions);
}

QString AuditForm::argumentValue(const QString& name) const
{
    const int index = arguments_.indexOf(name);
    if (index < 0 || index + 1 >= arguments_.size())
        return {};
    return arguments_.at(index + 1);
}

void AuditForm::addFields(QVBoxLayout* layout)
{
    QFormLayout* form = new QFormLayout;
    interfaceBox_ = new QComboBox(window_);
    interfaceBox_->addItems(available_interfaces());

    const int requestedInterface = interfaceBox_->findText(argumentValue("--netguard-interface"));
    if (requestedInterface >= 0)
        interfaceBox_->setCurrentIndex(requestedInterface);

    cidrInput_ = new QLineEdit(default_cidr(interfaceBox_->currentText()), window_);
    if (requestedInterface >= 0)
        cidrInput_->setText(argumentValue("--netguard-cidr"));

    portsInput_ = new QLineEdit("21,22,23,80,443,8080", window_);
    const QString ports = argumentValue("--netguard-ports");
    if (!ports.isEmpty())
        portsInput_->setText(ports);

    durationInput_ = new QSpinBox(window_);
    durationInput_->setRange(5, 120);
    durationInput_->setValue(35);
    durationInput_->setSuffix(" с");
    bool hasDuration = false;
    const int requestedDuration = argumentValue("--netguard-duration").toInt(&hasDuration);
    if (hasDuration)
        durationInput_->setValue(requestedDuration);

    scopePreview_ = new QLabel(window_);
    scopePreview_->setWordWrap(true);
    icmpCheck_ = new QCheckBox("Проверять ответ ICMP Echo", window_);
    icmpCheck_->setChecked(arguments_.contains("--netguard-icmp"));

    form->addRow("Интерфейс:", interfaceBox_);
    form->addRow("Диапазон IPv4 (CIDR)", cidrInput_);
    cidrInput_->setPlaceholderText("Например, 192.168.1.0/24");
    form->addRow(scopePreview_);
    form->addRow("TCP-порты через запятую:", portsInput_);
    form->addRow("Время пассивного наблюдения:", durationInput_);
    form->addRow(icmpCheck_);
    layout->addLayout(form);
    connect(interfaceBox_,
            &QComboBox::currentTextChanged,
            this,
            [this](const QString& name) { cidrInput_->setText(default_cidr(name)); });
    capture_ = new CaptureMode(window_, interfaceBox_);
    capture_->addFields(form, layout, arguments_.contains("--netguard-pcap"));
}

void AuditForm::addActions(QHBoxLayout* actions)
{
    startButton_ = new QPushButton("Начать аудит", window_);
    startButton_->setObjectName("auditStart");
    stopButton_ = new QPushButton("Остановить", window_);
    stopButton_->setEnabled(false);
    actions->addWidget(startButton_);
    actions->addWidget(stopButton_);
    capture_->connectStartButton(startButton_, engine_);
    connect(cidrInput_,
            &QLineEdit::textChanged,
            this,
            [this] { startButton_->setEnabled(updateScopePreview() && !engine_.snapshot().running); });
    connect(startButton_, &QPushButton::clicked, this, &AuditForm::startAudit);
    connect(stopButton_, &QPushButton::clicked, this, [this] { engine_.request_stop(); });
    updateScopePreview();
}

void AuditForm::refresh(bool running)
{
    const bool ready = !running && !capture_->authorizing();
    startButton_->setEnabled(ready && updateScopePreview());
    stopButton_->setEnabled(running);
    interfaceBox_->setEnabled(ready);
    cidrInput_->setEnabled(!running);
    portsInput_->setEnabled(!running);
    durationInput_->setEnabled(!running);
    icmpCheck_->setEnabled(!running);
    capture_->refresh(running);
}

bool AuditForm::updateScopePreview()
{
    string effective;
    string error;
    uint64_t count = 0;
    const bool valid = resolve_local_cidr(interfaceBox_->currentText().toStdString(),
                                          cidrInput_->text().trimmed().toStdString(),
                                          effective,
                                          count,
                                          error);
    if (!valid)
    {
        scopePreview_->setText(qs(error));
        return false;
    }
    scopePreview_->setText(QString("Будет проверено %1 адресов в %2")
                               .arg(QLocale(QLocale::Russian).toString(qulonglong(count)))
                               .arg(qs(effective)));
    return true;
}

void AuditForm::startAudit()
{
    AuditConfig config;
    if (!readAuditConfig(config) || !confirmAuditScope(config))
        return;

    config.icmp = icmpCheck_->isChecked();
    if (!capture_->configure(config))
        return;

    string error;
    if (!engine_.start(config, error))
        QMessageBox::warning(window_, "Ошибка", qs(error));
}

bool AuditForm::readAuditConfig(AuditConfig& config)
{
    if (!parse_ports(portsInput_->text().trimmed().toStdString(), config.ports))
    {
        QMessageBox::warning(window_, "Ошибка", "Укажите от 1 до 32 корректных TCP-портов.");
        return false;
    }

    config.interface_name = interfaceBox_->currentText().toStdString();
    config.cidr = cidrInput_->text().trimmed().toStdString();
    config.capture_seconds = durationInput_->value();
    return true;
}

bool AuditForm::confirmAuditScope(const AuditConfig& config)
{
    string effective;
    string error;
    uint64_t hostCount = 0;
    if (!resolve_local_cidr(config.interface_name, config.cidr, effective, hostCount, error))
    {
        QMessageBox::warning(window_, "Диапазон сети", qs(error));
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
    return QMessageBox::question(window_,
                                 "Подтвердите диапазон",
                                 message,
                                 QMessageBox::Yes | QMessageBox::Cancel,
                                 QMessageBox::Cancel) == QMessageBox::Yes;
}
