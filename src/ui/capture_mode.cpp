#include "ui/capture_mode.h"

CaptureMode::CaptureMode(QWidget* window, QComboBox* interfaceBox)
    : QObject(window), window_(window), interfaceBox_(interfaceBox)
{
    permissionProcess_ = new QProcess(this);
    connect(permissionProcess_, &QProcess::finished, this, &CaptureMode::handlePermissionFinished);
    connect(permissionProcess_, &QProcess::errorOccurred, this, &CaptureMode::handlePermissionError);
    connect(interfaceBox_,
            &QComboBox::currentTextChanged,
            this,
            [this](const QString& name)
            {
                access_.selectInterface(name);
                displayMode(false);
            });
}

CaptureMode::~CaptureMode()
{
    permissionProcess_->disconnect(this);
}

void CaptureMode::addFields(QFormLayout* form, QVBoxLayout* layout, bool savePcap)
{
    savePcapCheck_ = new QCheckBox("Записать PCAP (первые 96 байт каждого кадра)", window_);
    form->addRow(savePcapCheck_);
    modeLabel_ = new QLabel(window_);
    modeLabel_->setWordWrap(true);
    modeLabel_->setStyleSheet("QLabel { padding: 8px; border-radius: 5px; }");
    layout->addWidget(modeLabel_);
    enableCaptureButton_ = new QPushButton("Включить полный режим", window_);
    layout->addWidget(enableCaptureButton_, 0, Qt::AlignLeft);
    displayMode(true);
    savePcapCheck_->setChecked(available() && savePcap);
}

bool CaptureMode::available() const
{
    return access_.available(interfaceBox_->currentText());
}

bool CaptureMode::authorizing() const
{
    return permissionProcess_->state() != QProcess::NotRunning;
}

void CaptureMode::refresh(bool running)
{
    savePcapCheck_->setEnabled(available() && !running);
    enableCaptureButton_->setEnabled(!running && !authorizing());
}

void CaptureMode::displayMode(bool initial)
{
    const bool enabled = available();
    enableCaptureButton_->setVisible(!enabled);
    savePcapCheck_->setEnabled(enabled);
    if (enabled)
    {
        modeLabel_->setText(initial ? "Доступен полный режим: TCP-проверка, ARP и пассивный захват LLDP/CDP."
                                    : "Полный режим включён. Доступны ARP, пассивное наблюдение и PCAP.");
        modeLabel_->setStyleSheet("QLabel { padding: 8px; background: #173b3b; color: #c0eee6; }");
    }
    else
    {
        modeLabel_->setText(initial ? "TCP и ICMP доступны в обычном режиме. Для ARP, пассивного наблюдения "
                                      "и PCAP включите полный режим."
                                    : "Для ARP, пассивного наблюдения и PCAP включите полный режим.");
        modeLabel_->setStyleSheet("QLabel { padding: 8px; background: #382f24; color: #f5d68d; }");
        savePcapCheck_->setChecked(false);
    }
}

bool CaptureMode::configure(AuditConfig& config)
{
    if (available())
        config.capture_socket = access_.descriptor();
    if (!savePcapCheck_->isChecked())
        return true;

    const QString path = QFileDialog::getSaveFileName(window_,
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

void CaptureMode::connectStartButton(QPushButton* start, const AuditEngine& engine)
{
    connect(enableCaptureButton_,
            &QPushButton::clicked,
            this,
            [this, start, &engine]
            {
                if (!authorizing() && !engine.snapshot().running)
                    requestFullMode(start);
            });
}

void CaptureMode::requestFullMode(QPushButton* start)
{
    const QString helper = QStringLiteral("/usr/libexec/netguard-capture");
    const QString error = access_.prepare(helper);
    if (!error.isEmpty())
    {
        QMessageBox::warning(window_, "Полный режим", error);
        return;
    }
    requestedCaptureInterface_ = interfaceBox_->currentText();
    start->setEnabled(false);
    interfaceBox_->setEnabled(false);
    permissionProcess_->start(
        "/usr/bin/pkexec", {"--disable-internal-agent", helper, access_.path(), requestedCaptureInterface_});
}

void CaptureMode::handlePermissionFinished(int code, QProcess::ExitStatus status)
{
    const bool granted =
        status == QProcess::NormalExit && code == 0 && access_.receive(requestedCaptureInterface_);
    access_.closeCaptureListener();
    if (granted)
        displayMode(false);
    else if (code != 126)
        QMessageBox::information(window_,
                                 "Полный режим",
                                 "Права не получены. Проверьте, что в сеансе работает служба запроса "
                                 "пароля PolicyKit.");
}

void CaptureMode::handlePermissionError(QProcess::ProcessError error)
{
    if (error != QProcess::FailedToStart)
        return;
    access_.closeCaptureListener();
    QMessageBox::warning(window_, "Полный режим", "Не удалось вызвать PolicyKit.");
}
