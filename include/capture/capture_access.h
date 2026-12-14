#pragma once

#include "capture/capture_channel.h"
#include <QApplication>
#include <QFileInfo>
#include <QLibrary>
#include <QTemporaryDir>
#include <net/ethernet.h>

class CaptureAccess
{
public:
    CaptureAccess();
    ~CaptureAccess();
    CaptureAccess(const CaptureAccess&) = delete;
    CaptureAccess& operator=(const CaptureAccess&) = delete;

    bool available(const QString& interface) const;
    void selectInterface(const QString& interface);
    int descriptor() const;
    QString prepare(const QString& helper);
    QString path() const;
    bool receive(const QString& interface);
    void closeCaptureListener();

private:
    void releaseCaptureSocket();
    QTemporaryDir permissionDirectory_;
    QLibrary captureLibrary_;
    QString capturePath_;
    QString captureInterface_;
    CaptureReceive captureReceive_ = nullptr;
    int captureListener_ = -1;
    int captureSocket_ = -1;
    bool nativeCapture_ = false;
};
