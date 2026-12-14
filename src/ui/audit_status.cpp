#include "ui/audit_status.h"

AuditStatus::AuditStatus(QVBoxLayout* layout) : QObject(layout)
{
    summaryLabel_ = new QLabel("Выберите локальный диапазон и начните аудит.");
    progressBar_ = new QProgressBar;
    progressBar_->setVisible(false);
    captureNote_ = new QLabel;
    captureNote_->setWordWrap(true);
    captureNote_->setStyleSheet("QLabel { color: #f5d68d; }");
    layout->addWidget(summaryLabel_);
    layout->addWidget(progressBar_);
    layout->addWidget(captureNote_);
}

void AuditStatus::refresh(const AuditSnapshot& snapshot)
{
    summaryLabel_->setText(qs(snapshot.status) +
                           QString("  |  Проверено адресов: %1/%2  |  Устройств: %3  |  Находок: %4")
                               .arg(snapshot.scanned)
                               .arg(snapshot.total)
                               .arg(snapshot.devices.size())
                               .arg(snapshot.findings.size()));
    progressBar_->setVisible(snapshot.running || snapshot.total > 0);
    progressBar_->setRange(0, 1000);
    progressBar_->setValue(snapshot.total ? int(snapshot.scanned * 1000 / snapshot.total) : 0);
    updateCaptureNote(snapshot);
}

void AuditStatus::updateCaptureNote(const AuditSnapshot& snapshot)
{
    if (!snapshot.capture_message.empty())
        captureNote_->setText(qs(snapshot.capture_message));
    else if (!snapshot.running && snapshot.total > 0 && snapshot.passive_enabled &&
             snapshot.neighbors.empty())
        captureNote_->setText("Захват работал, но объявлений LLDP/CDP на этом интерфейсе не было видно. "
                              "Это не ошибка сканирования.");
    else
        captureNote_->clear();
}
