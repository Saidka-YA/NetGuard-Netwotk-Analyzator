#pragma once

#include "audit/audit.h"
#include "capture/capture_access.h"
#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QLabel>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QVBoxLayout>

class CaptureMode : public QObject
{
public:
    CaptureMode(QWidget* window, QComboBox* interfaceBox);
    ~CaptureMode() override;
    void addFields(QFormLayout* form, QVBoxLayout* layout, bool savePcap);
    void connectStartButton(QPushButton* start, const AuditEngine& engine);
    bool authorizing() const;
    void refresh(bool running);
    bool configure(AuditConfig& config);

private:
    void displayMode(bool initial);
    bool available() const;
    void requestFullMode(QPushButton* start);
    void handlePermissionFinished(int code, QProcess::ExitStatus status);
    void handlePermissionError(QProcess::ProcessError error);

    QWidget* window_;
    QComboBox* interfaceBox_;
    QCheckBox* savePcapCheck_;
    QLabel* modeLabel_;
    QPushButton* enableCaptureButton_;
    CaptureAccess access_;
    QProcess* permissionProcess_;
    QString requestedCaptureInterface_;
};
