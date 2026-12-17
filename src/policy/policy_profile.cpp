#include "policy/policy_check.h"
#include <QJsonDocument>

QJsonObject Policy::json() const
{
    if (!rules.isEmpty())
        return {{"schema_version", 2}, {"name", name}, {"version", version}, {"rules", rules}};
    return {{"schema_version", 1},
            {"name", name},
            {"version", version},
            {"ssh", ssh},
            {"https", https},
            {"telnet", telnet},
            {"isolation", isolation}};
}

bool Policy::uses(const QString& input) const
{
    if (!rules.isEmpty())
        return inputs.contains(input);
    if (input.endsWith(".service"))
        return isolation;
    if (input.endsWith(".ssh"))
        return ssh != "off";
    if (input == "admin.telnet")
        return telnet != "off";
    return (input == "admin.https" || input == "admin.http") && https != "off";
}

bool Policy::needsLocal() const
{
    for (const auto& key : inputs)
        if (key.startsWith("local."))
            return true;
    return false;
}

bool Policy::needsService() const
{
    return uses("admin.service") || uses("guest.service");
}

bool Policy::needsPoint(bool fromAdmin) const
{
    if (!fromAdmin)
        return uses("guest.service") || uses("guest.ssh");
    return uses("admin.service") || uses("admin.ssh") || uses("admin.https") || uses("admin.http") ||
           uses("admin.telnet");
}

bool Policy::needsManagement() const
{
    return uses("admin.ssh") || uses("guest.ssh") || uses("admin.https") || uses("admin.http") ||
           uses("admin.telnet");
}

bool readPolicy(const QByteArray& data, Policy& policy, QString& error)
{
    if (data.size() > 65536)
    {
        error = "Размер профиля превышает 64 КБ.";
        return false;
    }
    QJsonParseError parse;
    const auto doc = QJsonDocument::fromJson(data, &parse);
    error.clear();
    if (!doc.isObject())
    {
        error = parse.error == QJsonParseError::NoError
                    ? "Ожидается объект JSON."
                    : QString("Ошибка JSON, байт %1: %2").arg(parse.offset).arg(parse.errorString());
        return false;
    }
    const QJsonObject obj = doc.object();
    if (obj["schema_version"].toInt() == 2)
        return parseRules(obj, policy, error);
    const auto defaults = Policy{}.json();
    for (const QString& key : obj.keys())
        if (!defaults.contains(key))
        {
            error = "Неизвестное поле: " + key;
            return false;
        }
    for (const QString& key : defaults.keys())
    {
        const auto value = obj.value(key);
        if (value.type() != defaults.value(key).type() ||
            (value.isString() && (value.toString().trimmed().isEmpty() || value.toString().size() > 160 ||
                                  value.toString().contains('\n') || value.toString().contains('\r'))))
        {
            error = "Отсутствует поле или неверное значение: " + key;
            return false;
        }
    }
    Policy p{obj["name"].toString().trimmed(),
             obj["version"].toString().trimmed(),
             obj["ssh"].toString(),
             obj["https"].toString(),
             obj["telnet"].toString(),
             obj["isolation"].toBool()};
    if (obj["schema_version"].toInt() != 1)
        error = "Поддерживаются schema_version 1 и 2.";
    else if (p.name.size() > 48 || p.version.size() > 16)
        error = "Название до 48 знаков, версия до 16.";
    else if (!QStringList{"admin_only", "deny", "off"}.contains(p.ssh))
        error = "ssh: admin_only, deny или off.";
    else if (!QStringList{"allow_redirect", "https_only", "off"}.contains(p.https))
        error = "https: allow_redirect, https_only или off.";
    else if (!QStringList{"require_ssh", "deny", "off"}.contains(p.telnet))
        error = "telnet: require_ssh, deny или off.";
    else if (p.telnet == "require_ssh" && p.ssh != "admin_only")
        error = "Для telnet = require_ssh задайте ssh = admin_only.";
    else if (!p.needsManagement() && !p.isolation)
        error = "Включите хотя бы одно требование.";
    if (!error.isEmpty())
        return false;
    policy = p;
    return true;
}

Policy standardPolicy()
{
    const auto deny = [](const QString& key) { return QJsonObject{{"not", key}}; };
    const auto both = [](QJsonValue first, QJsonValue second)
    { return QJsonObject{{"all", QJsonArray{first, second}}}; };
    QJsonArray rows;
    auto add = [&](QString id, QString name, QJsonValue expect, QString advice, QString priority = "high")
    {
        rows.append(QJsonObject{{"id", id},
                                {"name", name},
                                {"priority", priority},
                                {"expect", expect},
                                {"recommendation", advice}});
    };
    add("ssh",
        "Доступ администраторов",
        both("admin.ssh", deny("guest.ssh")),
        "Сверьте права доступа обеих сетей к SSH.");
    add("web",
        "Защита веб-панели",
        both("admin.https", QJsonObject{{"any", QJsonArray{"admin.http_refused", "admin.http_redirect"}}}),
        "Проверьте доверие к сертификату и переход с HTTP на HTTPS.");
    add("tls", "Версия TLS", "admin.tls12plus", "Проверьте параметры TLS клиента и сервера.");
    add("expiry",
        "Срок сертификата",
        "admin.cert30",
        "Запланируйте продление сертификата веб-панели.",
        "medium");
    add("isolation",
        "Изоляция сервиса",
        both("admin.service", deny("guest.service")),
        "Сверьте доступность сервиса для администраторов и ограничения для гостевой сети.",
        "critical");
    add("udp",
        "Этот ПК · UDP/161",
        deny("local.udp.external.161"),
        "Проверьте, нужна ли привязка UDP/161 вне loopback. Сверьте её с политикой управления устройствами.",
        "medium");
    add("syn",
        "Этот ПК · SYN cookies",
        "local.syncookies",
        "Проверьте параметр tcp_syncookies в профиле Linux.",
        "medium");
    add("icmp",
        "Этот ПК · ICMP",
        "local.ignore_broadcast",
        "Сверьте обработку широковещательных Echo-запросов с политикой Linux.",
        "medium");
    add("telnet",
        "Устаревшее управление",
        both(deny("admin.telnet"), "admin.ssh"),
        "Проверьте доступность SSH и ограничение Telnet.",
        "medium");
    Policy p;
    QString error;
    if (!parseRules(
            {{"schema_version", 2}, {"name", "Стандартная"}, {"version", "2.0"}, {"rules", rows}}, p, error))
        qFatal("Invalid built-in policy: %s", qPrintable(error));
    return p;
}
