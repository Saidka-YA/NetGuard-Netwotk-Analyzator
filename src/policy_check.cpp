#include "policy_check.h"

using namespace std;

const int timeoutMs = 900;

bool parseTarget(const QString& text, Target& target)
{
    const QStringList parts = text.trimmed().split(':');
    if (parts.size() != 2)
        return false;
    bool ok = false;
    target.port = parts[1].toUShort(&ok);
    if (!ok || !target.port || !target.address.setAddress(parts[0]) ||
        target.address.protocol() != QAbstractSocket::IPv4Protocol)
        return false;
    return target.address.isInSubnet(QHostAddress("10.0.0.0"), 8) ||
           target.address.isInSubnet(QHostAddress("172.16.0.0"), 12) ||
           target.address.isInSubnet(QHostAddress("192.168.0.0"), 16) || target.address.isLoopback();
}

static void recordTcpError(const QTcpSocket& socket, Observation& result)
{
    if (socket.error() == QAbstractSocket::ConnectionRefusedError)
        result.state = "закрыт";
    else if (socket.error() == QAbstractSocket::SocketTimeoutError)
        result.state = "тайм-аут";
    else
    {
        result.state = "ошибка TCP";
        result.detail = socket.errorString();
    }
}
static bool connectTcp(QTcpSocket& socket, const Target& target, Observation& result)
{
    socket.connectToHost(target.address, target.port);
    if (socket.waitForConnected(timeoutMs))
    {
        result.state = "открыт";
        return true;
    }
    recordTcpError(socket, result);
    return false;
}

Observation tcp(const Target& target, bool readGreeting)
{
    QTcpSocket socket;
    Observation result;
    if (connectTcp(socket, target, result) && readGreeting)
    {
        if (socket.bytesAvailable() || socket.waitForReadyRead(350))
        {
            const QByteArray data = socket.read(256);
            if (data.size() >= 3 && static_cast<unsigned char>(data[0]) == 255)
            {
                const unsigned char command = data[1];
                if (command >= 251 && command <= 254)
                {
                    result.telnet = true;
                    result.detail = "Обнаружено согласование Telnet (IAC).";
                    return result;
                }
            }
            result.detail = QString::fromLatin1(data.split('\n').value(0)).trimmed();
        }
    }
    return result;
}

static QByteArray readHttp(QTcpSocket& socket, const QHostAddress& address)
{
    const QByteArray request =
        "GET / HTTP/1.1\r\nHost: " + address.toString().toLatin1() + "\r\nConnection: close\r\n\r\n";
    if (socket.write(request) != request.size())
        return {};
    socket.flush();
    QByteArray response;
    for (int i = 0; i < 4 && response.size() < 8192; ++i)
    {
        if (!socket.bytesAvailable() && !socket.waitForReadyRead(350))
            break;
        response += socket.read(8192 - response.size());
        if (response.contains("\r\n\r\n"))
            break;
    }
    return response;
}

Observation plainHttp(const QHostAddress& address)
{
    QTcpSocket socket;
    Observation result;
    if (!connectTcp(socket, {address, 80}, result))
        return result;
    const auto response = readHttp(socket, address);
    const auto lines = response.split('\n');
    const auto first = lines.value(0).trimmed();
    if (!first.startsWith("HTTP/"))
    {
        result.state = "ответ HTTP не получен";
        return result;
    }
    result.detail = QString::fromLatin1(first);
    const int status = first.split(' ').value(1).toInt();
    if (status >= 300 && status < 400)
    {
        for (const auto& line : lines)
        {
            if (line.trimmed().isEmpty())
                break;
            if (!line.toLower().startsWith("location:"))
                continue;
            const QUrl location(QString::fromLatin1(line.mid(9).trimmed()));
            if (location.scheme() == "https" && location.host() == address.toString() &&
                location.port(443) == 443 && location.userInfo().isEmpty())
            {
                result.state = "перенаправление";
                return result;
            }
        }
    }
    result.state = "ответ HTTP";
    return result;
}

Observation secureHttp(const QHostAddress& address)
{
    QSslSocket socket;
    Observation result;
    if (!QSslSocket::supportsSsl())
    {
        result.state = "поддержка TLS недоступна";
        return result;
    }
    socket.setPeerVerifyMode(QSslSocket::VerifyPeer);
    socket.setPeerVerifyName(address.toString());
    if (!connectTcp(socket, {address, 443}, result))
        return result;

    socket.startClientEncryption();
    if (!socket.waitForEncrypted(timeoutMs))
    {
        if (!socket.sslHandshakeErrors().isEmpty())
        {
            result.state = "ошибка сертификата";
            result.detail = socket.sslHandshakeErrors().first().errorString();
        }
        else if (socket.error() == QAbstractSocket::SocketTimeoutError)
        {
            result.state = "тайм-аут согласования TLS";
        }
        else
        {
            result.state = "ошибка согласования TLS";
            result.detail = socket.errorString();
        }
        return result;
    }
    const auto first = readHttp(socket, address).split('\n').value(0).trimmed();
    if (first.startsWith("HTTP/"))
    {
        result.state = "HTTPS подтверждён";
        result.detail = QString::fromLatin1(first);
    }
    else
    {
        result.state = "TLS установлен, ответ HTTP не получен";
    }
    return result;
}

static QString summarize(const Observation& observation)
{
    if (observation.detail.isEmpty())
        return observation.state;
    return observation.state + " (" + observation.detail + ")";
}

array<Rule, 4> evaluate(const Evidence& admin, const Evidence& guest, const Target& service)
{
    const QString unknown = "Недостаточно данных";
    array<Rule, 4> rules{
        {{"SSH доступен только из административной сети", unknown, "Нужны проверки из двух сегментов."},
         {"Веб-панель использует HTTPS", unknown, "Нужна проверка из административного сегмента."},
         {"Telnet отключён", unknown, "Нужна проверка порта TCP/23."},
         {"Изоляция внутреннего сервиса", unknown, "Нужны проверки из двух сегментов."}}};
    if (admin.collected || guest.collected)
    {
        rules[0].detail =
            "Административная сеть: " + summarize(admin.ssh) + " · Гостевая сеть: " + summarize(guest.ssh);
        rules[3].detail = service.address.toString() + ":" + QString::number(service.port) +
                          " · Административная сеть: " + summarize(admin.service) +
                          " · Гостевая сеть: " + summarize(guest.service);
    }
    if (guest.collected && guest.ssh.detail.startsWith("SSH-"))
        rules[0].status = "Нарушено";
    else if (admin.collected && admin.ssh.state == "закрыт")
        rules[0].status = "Нарушено";
    else if (admin.collected && guest.collected && admin.ssh.detail.startsWith("SSH-") &&
             guest.ssh.state == "закрыт")
        rules[0].status = "Выполнено";
    if (admin.collected)
    {
        rules[1].detail = "HTTP: " + summarize(admin.http) + " · HTTPS: " + summarize(admin.https);
        if (admin.http.state == "ответ HTTP" || admin.https.state == "ошибка сертификата" ||
            admin.https.state == "ошибка согласования TLS")
            rules[1].status = "Нарушено";
        else if (admin.https.state == "HTTPS подтверждён" &&
                 (admin.http.state == "закрыт" || admin.http.state == "перенаправление"))
            rules[1].status = "Выполнено";
        rules[2].detail = "TCP/23: " + summarize(admin.telnet);
        if (admin.telnet.telnet)
            rules[2].status = "Нарушено";
        else if (admin.telnet.state == "закрыт" && admin.ssh.detail.startsWith("SSH-"))
            rules[2].status = "Выполнено";
    }
    if (guest.collected && guest.service.state == "открыт")
        rules[3].status = "Нарушено";
    else if (admin.collected && guest.collected && admin.service.state == "открыт" &&
             guest.service.state == "закрыт")
        rules[3].status = "Выполнено";
    return rules;
}
