#include "policy/policy_check.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QUdpSocket>
#include <cassert>
#include <iostream>

using namespace std;

static void testProfiles()
{
    Policy p;
    QString error;
    auto obj = p.json();
    auto load = [&] { return readPolicy(QJsonDocument(obj).toJson(), p, error); };
    assert(load() && error.isEmpty());
    obj["ssh"] = "deny";
    assert(!load() && p.ssh == "admin_only");
    obj["telnet"] = "deny";
    obj["https"] = "https_only";
    obj["isolation"] = false;
    assert(load());
    obj["unknown"] = false;
    assert(!load());
    obj.remove("unknown");
    obj["isolation"] = "false";
    assert(!load());
    obj["isolation"] = false;
    obj["ssh"] = obj["https"] = obj["telnet"] = "off";
    assert(!load());
    assert(!readPolicy("[]", p, error));
    assert(!readPolicy("{", p, error));
    Evidence a, b;
    a.collected = b.collected = true;
    a.ssh.state = b.ssh.state = a.telnet.state = "закрыт";
    a.http.state = "перенаправление";
    a.https.state = "HTTPS подтверждён";
    const auto rules = evaluate(a, b, Target{}, p);
    assert(rules[0].status == "Выполнено" && rules[1].status == "Нарушено");
    assert(rules[2].status == "Выполнено" && rules[3].status == "Не применяется");
    QJsonArray rows;
    for (const auto& r : rules)
    {
        assert(!r.advice.isEmpty() && !r.expected.isEmpty());
        rows.append(
            QJsonObject{{"id", r.id}, {"rule", r.name}, {"status", r.status}, {"evidence", r.detail}});
    }
    const QJsonObject old{{"schema_version", 2}, {"profile", p.json()}, {"rules", rows}};
    assert(comparePolicy(old, old, error).isEmpty() && error.isEmpty());
    auto now = old;
    auto row = rows[1].toObject();
    row["evidence"] = "Ошибка сертификата";
    rows[1] = row;
    now["rules"] = rows;
    assert(comparePolicy(old, now, error).size() == 1 && error.isEmpty());
    row["status"] = "Выполнено";
    rows[1] = row;
    now["rules"] = rows;
    assert(comparePolicy(old, now, error).size() == 2);
    now["profile"] = Policy{}.json();
    assert(comparePolicy(old, now, error).isEmpty() && !error.isEmpty());
    now = old;
    now["service"] = "other";
    assert(comparePolicy(old, now, error).isEmpty() && !error.isEmpty());
}

static void testLegacyReport()
{
    const QStringList names{"SSH доступен только из административной сети",
                            "Веб-панель использует HTTPS",
                            "Telnet отключён",
                            "Изоляция внутреннего сервиса"};
    QJsonArray legacy, current;
    int index = 0;
    for (const auto& rule : evaluate({}, {}, {}))
    {
        legacy.append(QJsonObject{{"rule", names[index++]}, {"evidence", "old"}, {"status", "Выполнено"}});
        current.append(QJsonObject{
            {"id", rule.id}, {"rule", rule.name}, {"evidence", rule.detail}, {"status", rule.status}});
    }
    QJsonObject old{{"schema_version", 1}, {"rules", legacy}};
    QJsonObject now{{"schema_version", 2}, {"rules", current}, {"profile", Policy{}.json()}};
    QString error;
    auto changes = comparePolicy(old, now, error);
    assert(error.isEmpty() && changes.size() == 5 && changes.last().contains("Старый формат"));
    legacy[0] = legacy[1].toObject();
    old["rules"] = legacy;
    assert(comparePolicy(old, now, error).isEmpty() && !error.isEmpty());
}

static void testExpressions()
{
    const QJsonObject noGuest{{"not", "guest.service"}};
    const QJsonObject all{{"all", QJsonArray{"admin.service", noGuest}}};
    const QJsonObject any{{"any", QJsonArray{"admin.service", noGuest}}};
    auto rule = [](QString id, QJsonValue condition)
    {
        return QJsonObject{{"id", id},
                           {"name", "Проверка"},
                           {"expect", condition},
                           {"recommendation", "Проверить доступ"},
                           {"priority", "high"}};
    };
    auto disabled = rule("skip", "admin.ssh");
    disabled["enabled"] = false;
    QJsonArray rows{
        rule("one", all), rule("two", any), rule("three", noGuest), disabled, rule("five", "admin.service")};
    Policy p;
    QString error;
    auto load = [&](QJsonArray input)
    {
        auto obj =
            QJsonObject{{"name", "Профиль"}, {"version", "1"}, {"schema_version", 2}, {"rules", input}};
        return readPolicy(QJsonDocument(obj).toJson(), p, error);
    };
    assert(load(rows));
    assert(!p.needsManagement() && p.needsService() && p.needsPoint(true) && p.needsPoint(false));
    assert(p.json()["rules"].toArray() == rows);
    const QStringList states{"тайм-аут", "закрыт", "открыт"};
    Evidence a, b;
    a.collected = b.collected = true;
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++)
        {
            a.service.state = states[i];
            b.service.state = states[j];
            const auto results = evaluate(a, b, {}, p);
            assert(results.size() == 5 && results[0].priority == "Высокий");
            const QString fail = "Нарушено", pass = "Выполнено", unknown = "Недостаточно данных";
            assert(results[0].status == (i == 1 || j == 2 ? fail : i == 2 && j == 1 ? pass : unknown));
            assert(results[1].status == (i == 2 || j == 1 ? pass : i == 1 && j == 2 ? fail : unknown));
            assert(results[2].status == (j == 0 ? unknown : j == 1 ? pass : fail));
            assert(results[3].status == "Не применяется");
            if (results[0].status == fail)
                assert(results[0].advice == "Проверить доступ");
        }
    assert(!load({disabled}));
    assert(!load({rows.first(), rows.first()}));
    assert(!load({rule("x", "guest.unknown")}));
    assert(!load({rule("x", QJsonObject{{"any", QJsonArray{}}})}));
    assert(!load({rule("x", QJsonObject{{"not", "admin.ssh"}, {"all", QJsonArray{}}})}));
    QJsonValue expr = "admin.ssh";
    for (int i = 0; i < 9; i++)
        expr = QJsonObject{{"not", expr}};
    assert(!load({rule("deep", expr)}));
    assert(p.json()["rules"].toArray() == rows);
    assert(load({rule("only", noGuest)}));
    assert(!p.needsPoint(true) && p.needsPoint(false));
    assert(evaluate({}, {}, {}, p).front().status == "Недостаточно данных");
    QJsonArray saved{QJsonObject{{"id", "only"}, {"status", "Выполнено"}, {"evidence", "отказ"}}};
    QJsonObject report{{"schema_version", 2}, {"profile", p.json()}, {"rules", saved}};
    assert(comparePolicy(report, report, error).isEmpty() && error.isEmpty());
    assert(load({rule(
        "web",
        QJsonObject{
            {"all",
             QJsonArray{"admin.https",
                        QJsonObject{{"any", QJsonArray{"admin.http_refused", "admin.http_redirect"}}}}}})}));
    assert(!p.needsPoint(false) && !p.needsService() && p.needsManagement());
    a.https.state = "HTTPS подтверждён";
    a.http.state = "перенаправление";
    assert(evaluate(a, {}, {}, p).front().status == "Выполнено");
    a.http.state = "ответ HTTP";
    assert(evaluate(a, {}, {}, p).front().status == "Нарушено");
}

static void testLocalPolicy()
{
    const auto p = standardPolicy();
    assert(p.needsLocal() && p.needsPoint(true) && p.needsPoint(false) && p.uses("admin.telnet"));
    QString error;
    Policy copy;
    assert(readPolicy(QJsonDocument(p.json()).toJson(), copy, error) && copy.json() == p.json());
    assert(localLabel("local.udp.bound.0").isEmpty());
    assert(localLabel("local.udp.external.65536").isEmpty());
    assert(!localLabel("local.tcp.external.65535").isEmpty());

    QTemporaryDir tmp;
    assert(tmp.isValid());
    QDir dir(tmp.path());
    assert(dir.mkpath("net") && dir.mkpath("sys/net/ipv4"));
    auto write = [&](QString path, QByteArray bytes)
    {
        QFile f(dir.filePath(path));
        assert(f.open(QIODevice::WriteOnly) && f.write(bytes) == bytes.size());
    };
    write("net/udp", "sl local_address\n0: 0100007F:0035 00000000:0000 07\n");
    write("sys/net/ipv4/ip_forward", "0\n");
    write("sys/net/ipv4/tcp_syncookies", "1\n");
    const QSet<QString> keys{"local.udp.bound.53",
                             "local.udp.external.53",
                             "local.udp.external.161",
                             "local.forwarding",
                             "local.syncookies",
                             "local.ignore_broadcast",
                             "local.tcp.external.443"};
    auto r = collectLocal(keys, tmp.path());
    assert(r.results["local.udp.bound.53"].value == true);
    assert(!r.results["local.udp.external.53"].value.has_value());
    assert(r.results["local.forwarding"].value == false && r.results["local.syncookies"].value == true);
    assert(!r.results["local.ignore_broadcast"].value.has_value());
    write("net/udp6", "sl local_address\n0: 00000000000000000000000000000000:00A1 00000000:0000 07\n");
    write("net/tcp", "sl local_address\n0: 00000000:01BB 00000000:0000 01\n");
    write("net/tcp6", "sl local_address\n");
    r = collectLocal(keys, tmp.path());
    assert(r.results["local.udp.external.161"].value == true);
    assert(r.results["local.udp.external.53"].value == false);
    assert(r.results["local.tcp.external.443"].value == false);
    Evidence a;
    a.collected = true;
    a.https.tlsVersion = "1.2";
    a.https.daysRemaining = 29;
    auto rows = evaluate(a, {}, {}, p, r);
    assert(rows.size() == 9 && rows[2].status == "Выполнено" && rows[3].status == "Нарушено");
    assert(rows[5].status == "Нарушено" && rows[6].status == "Выполнено" &&
           rows[7].status == "Недостаточно данных");
    a.https.daysRemaining = 30;
    assert(evaluate(a, {}, {}, p, r)[3].status == "Выполнено");
    assert(evaluate({}, {}, {}, p)[3].status == "Недостаточно данных");
    QUdpSocket socket;
    assert(socket.bind(QHostAddress::LocalHost, 0));
    const auto key = "local.udp.bound." + QString::number(socket.localPort());
    const auto live = collectLocal({key});
    assert(live.results.value(key).value == true);
    const auto external = "local.udp.external." + QString::number(socket.localPort());
    assert(!collectLocal({external}).results.value(external).value.value_or(false));
}

int main()
{
    testLocalPolicy();
    testExpressions();
    testProfiles();
    testLegacyReport();
    Target service;
    assert(parseTarget("192.168.2.10:445", service));
    Target publicTarget;
    assert(!parseTarget("1.1.1.1:443", publicTarget));

    Evidence admin, guest;
    auto result = evaluate(admin, guest, service);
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
    assert(result[2].detail.startsWith("TCP/23: тайм-аут"));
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
    guest.service.state = "закрыт";
    admin.ssh = {"закрыт", {}};
    result = evaluate(admin, guest, service);
    assert(result[3].status == "Выполнено" && result[0].status == "Нарушено");
    cout << "policy tests passed\n";
}
