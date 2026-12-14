#include "policy/policy_check.h"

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
