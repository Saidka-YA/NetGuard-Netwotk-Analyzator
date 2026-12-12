#include "main_window.h"

#include <QFileInfo>

void MainWindow::setupCaptureMode()
{
    const int probe = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    nativeCapture_ = probe >= 0;
    captureAvailable_ = nativeCapture_;
    if (probe >= 0)
        ::close(probe);

    permissionProcess_ = new QProcess(this);
    capturePath_ = permissionDirectory_.path() + "/capture";
    captureLibrary_ =
        new QLibrary(QApplication::applicationDirPath() + "/../modules/libnetguard-capture.so", this);
    enableCaptureButton_->setVisible(!captureAvailable_);
    savePcapCheck_->setEnabled(captureAvailable_);
    savePcapCheck_->setChecked(captureAvailable_ && arguments_.contains("--netguard-pcap"));
    if (nativeCapture_)
    {
        modeLabel_->setText("Доступен полный режим: TCP-проверка, ARP и пассивный захват LLDP/CDP.");
        modeLabel_->setStyleSheet("QLabel { padding: 8px; background: #173b3b; color: #c0eee6; }");
    }
    else
    {
        modeLabel_->setText("TCP и ICMP доступны в обычном режиме. Для ARP, пассивного наблюдения и PCAP "
                            "включите полный режим.");
        modeLabel_->setStyleSheet("QLabel { padding: 8px; background: #382f24; color: #f5d68d; }");
    }
}

void MainWindow::connectCaptureHandlers()
{
    connect(interfaceBox_,
            &QComboBox::currentTextChanged,
            this,
            [this](const QString& name)
            {
                cidrInput_->setText(default_cidr(name));
                if (captureSocket_ >= 0 && captureInterface_ != name)
                    releaseCaptureSocket();
                refreshCaptureMode();
            });
    connect(permissionProcess_, &QProcess::finished, this, &MainWindow::handlePermissionFinished);
    connect(permissionProcess_, &QProcess::errorOccurred, this, &MainWindow::handlePermissionError);
    connect(enableCaptureButton_, &QPushButton::clicked, this, &MainWindow::requestFullMode);
}

void MainWindow::refreshCaptureMode()
{
    captureAvailable_ =
        nativeCapture_ || (captureSocket_ >= 0 && captureInterface_ == interfaceBox_->currentText());
    enableCaptureButton_->setVisible(!captureAvailable_);
    savePcapCheck_->setEnabled(captureAvailable_);
    if (captureAvailable_)
    {
        modeLabel_->setText("Полный режим включён. Доступны ARP, пассивное наблюдение и PCAP.");
        modeLabel_->setStyleSheet("QLabel { padding: 8px; background: #173b3b; color: #c0eee6; }");
        return;
    }

    modeLabel_->setText("Для ARP, пассивного наблюдения и PCAP включите полный режим.");
    modeLabel_->setStyleSheet("QLabel { padding: 8px; background: #382f24; color: #f5d68d; }");
    savePcapCheck_->setChecked(false);
}

void MainWindow::requestFullMode()
{
    if (permissionProcess_->state() != QProcess::NotRunning || engine_.snapshot().running)
        return;
    const QString helper = QStringLiteral("/usr/libexec/netguard-capture");
    const QFileInfo helperInfo(helper);
    const auto writableByOthers = QFileDevice::WriteGroup | QFileDevice::WriteOther;
    if (!helperInfo.isFile() || helperInfo.isSymLink() || !helperInfo.isExecutable() ||
        helperInfo.ownerId() != 0 || (helperInfo.permissions() & writableByOthers))
    {
        QMessageBox::warning(this,
                             "Полный режим",
                             "Установите системный компонент захвата NetGuard по инструкции проекта.");
        return;
    }
    if (!permissionDirectory_.isValid())
    {
        QMessageBox::warning(this, "Полный режим", "Не удалось создать каталог для запроса прав.");
        return;
    }

    captureListen_ = reinterpret_cast<CaptureListen>(captureLibrary_->resolve("listen_for_capture"));
    captureReceive_ = reinterpret_cast<CaptureReceive>(captureLibrary_->resolve("receive_capture"));
    if (!captureListen_ || !captureReceive_)
    {
        QMessageBox::warning(this, "Полный режим", "Не удалось загрузить модуль доступа к интерфейсу.");
        return;
    }
    captureListener_ = captureListen_(capturePath_.toStdString().c_str());
    if (captureListener_ < 0)
    {
        QMessageBox::warning(this, "Полный режим", "Не удалось подготовить запрос прав.");
        return;
    }

    requestedCaptureInterface_ = interfaceBox_->currentText();
    startButton_->setEnabled(false);
    interfaceBox_->setEnabled(false);
    permissionProcess_->start("/usr/bin/pkexec",
                              {"--disable-internal-agent", helper, capturePath_, requestedCaptureInterface_});
}

void MainWindow::handlePermissionFinished(int code, QProcess::ExitStatus status)
{
    if (status == QProcess::NormalExit && code == 0)
        captureSocket_ = captureReceive_(captureListener_);
    closeCaptureListener();
    if (captureSocket_ >= 0)
    {
        captureInterface_ = requestedCaptureInterface_;
        refreshCaptureMode();
    }
    else if (code != 126)
        QMessageBox::information(this,
                                 "Полный режим",
                                 "Права не получены. Проверьте, что в сеансе работает служба запроса "
                                 "пароля PolicyKit.");
}

void MainWindow::handlePermissionError(QProcess::ProcessError error)
{
    if (error != QProcess::FailedToStart)
        return;
    closeCaptureListener();
    QMessageBox::warning(this, "Полный режим", "Не удалось вызвать PolicyKit.");
}

void MainWindow::closeCaptureListener()
{
    if (captureListener_ >= 0)
        ::close(captureListener_);
    captureListener_ = -1;
    if (!capturePath_.isEmpty())
        unlink(capturePath_.toStdString().c_str());
}

void MainWindow::releaseCaptureSocket()
{
    if (captureSocket_ >= 0)
        ::close(captureSocket_);
    captureSocket_ = -1;
    captureInterface_.clear();
}
