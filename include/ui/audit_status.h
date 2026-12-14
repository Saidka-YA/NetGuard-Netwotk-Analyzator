#pragma once

#include "audit/audit_types.h"
#include "ui/application_helpers.h"
#include <QLabel>
#include <QProgressBar>
#include <QVBoxLayout>

class AuditStatus : public QObject
{
public:
    explicit AuditStatus(QVBoxLayout* layout);
    void refresh(const AuditSnapshot& snapshot);

private:
    void updateCaptureNote(const AuditSnapshot& snapshot);
    QLabel* summaryLabel_;
    QProgressBar* progressBar_;
    QLabel* captureNote_;
};
