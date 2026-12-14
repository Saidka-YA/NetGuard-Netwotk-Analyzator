#include "policy/policy_check.h"

#include <cassert>
#include <iostream>

using namespace std;

int main()
{
    Target service;
    assert(parseTarget("192.168.2.10:445", service));
    Target publicTarget;
    assert(!parseTarget("1.1.1.1:443", publicTarget));

    Evidence admin, guest;
    array<Rule, 4> result = evaluate(admin, guest, service);
    for (const Rule& rule : result)
        assert(rule.status == "Недостаточно данных");

    admin.collected = true;
    admin.ssh = {"открыт", "SSH-2.0-Test"};
    admin.service.state = "открыт";
    admin.telnet.state = "тайм-аут";
    admin.https = {"ошибка согласования TLS", "unsafe legacy renegotiation disabled"};
    result = evaluate(admin, guest, service);
    assert(result[0].detail.contains("Гостевая сеть: проверка не выполнялась"));
    assert(result[1].status == "Нарушено");
    assert(result[1].detail.contains("HTTPS: ошибка согласования TLS"));
    assert(result[2].detail == "TCP/23: тайм-аут");
    assert(result[3].detail.contains("Гостевая сеть: проверка не выполнялась"));

    admin.http.state = "перенаправление";
    admin.https = {"HTTPS подтверждён", "HTTP/1.1 200 OK"};
    admin.telnet.state = "закрыт";
    admin.service.state = "открыт";
    guest.collected = true;
    guest.ssh = {"открыт", "SSH-2.0-Test"};
    guest.service.state = "открыт";
    result = evaluate(admin, guest, service);
    assert(result[0].status == "Нарушено");
    assert(result[1].status == "Выполнено");
    assert(result[2].status == "Выполнено");
    assert(result[3].status == "Нарушено");

    guest.ssh = {"закрыт", {}};
    guest.service = {"тайм-аут", {}};
    admin.http.state = "ответ HTTP";
    admin.telnet = {"открыт", "Telnet", true};
    result = evaluate(admin, guest, service);
    assert(result[0].status == "Выполнено");
    assert(result[1].status == "Нарушено");
    assert(result[2].status == "Нарушено");
    assert(result[3].status == "Недостаточно данных");
    assert(result[3].detail.contains("Гостевая сеть: тайм-аут"));
    cout << "policy tests passed\n";
}
