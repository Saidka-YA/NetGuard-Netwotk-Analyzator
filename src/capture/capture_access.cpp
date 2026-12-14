#include "capture/capture_access.h"

CaptureAccess::CaptureAccess()
    : captureLibrary_(QApplication::applicationDirPath() + "/../modules/libnetguard-capture.so")
{
    const int probe = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    nativeCapture_ = probe >= 0;
    if (probe >= 0)
        ::close(probe);

    capturePath_ = permissionDirectory_.path() + "/capture";
}

CaptureAccess::~CaptureAccess()
{
    closeCaptureListener();
    releaseCaptureSocket();
}

bool CaptureAccess::available(const QString& interface) const
{
    return nativeCapture_ || (captureSocket_ >= 0 && captureInterface_ == interface);
}

void CaptureAccess::selectInterface(const QString& interface)
{
    if (captureSocket_ >= 0 && captureInterface_ != interface)
        releaseCaptureSocket();
}

int CaptureAccess::descriptor() const
{
    return captureSocket_;
}

QString CaptureAccess::path() const
{
    return capturePath_;
}

QString CaptureAccess::prepare(const QString& helper)
{
    const QFileInfo helperInfo(helper);
    const QFileDevice::Permissions writableByOthers = QFileDevice::WriteGroup | QFileDevice::WriteOther;
    if (!helperInfo.isFile() || helperInfo.isSymLink() || !helperInfo.isExecutable() ||
        helperInfo.ownerId() != 0 || (helperInfo.permissions() & writableByOthers))
    {
        return "Установите системный компонент захвата NetGuard по инструкции проекта.";
    }
    if (!permissionDirectory_.isValid())
    {
        return "Не удалось создать каталог для запроса прав.";
    }

    const CaptureListen listen =
        reinterpret_cast<CaptureListen>(captureLibrary_.resolve("listen_for_capture"));
    captureReceive_ = reinterpret_cast<CaptureReceive>(captureLibrary_.resolve("receive_capture"));
    if (!listen || !captureReceive_)
    {
        return "Не удалось загрузить модуль доступа к интерфейсу.";
    }
    captureListener_ = listen(capturePath_.toStdString().c_str());
    if (captureListener_ < 0)
    {
        return "Не удалось подготовить запрос прав.";
    }

    return {};
}

bool CaptureAccess::receive(const QString& interface)
{
    captureSocket_ = captureReceive_(captureListener_);
    if (captureSocket_ < 0)
        return false;
    captureInterface_ = interface;
    return true;
}

void CaptureAccess::closeCaptureListener()
{
    if (captureListener_ >= 0)
        ::close(captureListener_);
    captureListener_ = -1;
    if (!capturePath_.isEmpty())
        unlink(capturePath_.toStdString().c_str());
}

void CaptureAccess::releaseCaptureSocket()
{
    if (captureSocket_ >= 0)
        ::close(captureSocket_);
    captureSocket_ = -1;
    captureInterface_.clear();
}
