#pragma once

#include "ui/application_helpers.h"
#include "ui/capture_mode.h"
#include "ui/network_interface.h"
#include <QLineEdit>
#include <QLocale>
#include <QSpinBox>

class AuditForm : public QObject
{
public:
    AuditForm(QWidget* window,
              AuditEngine& engine,
              const QStringList& arguments,
              QVBoxLayout* layout,
              QHBoxLayout* actions);
    void refresh(bool running);

private:
    void addFields(QVBoxLayout* layout);
    void addActions(QHBoxLayout* actions);
    QString argumentValue(const QString& name) const;
    bool updateScopePreview();
    void startAudit();
    bool readAuditConfig(AuditConfig& config);
    bool confirmAuditScope(const AuditConfig& config);

    QWidget* window_;
    AuditEngine& engine_;
    QStringList arguments_;
    CaptureMode* capture_;
    QComboBox* interfaceBox_;
    QLineEdit* cidrInput_;
    QLineEdit* portsInput_;
    QSpinBox* durationInput_;
    QCheckBox* icmpCheck_;
    QLabel* scopePreview_;
    QPushButton* startButton_;
    QPushButton* stopButton_;
};
