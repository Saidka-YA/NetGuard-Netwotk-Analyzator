#include "policy/policy_check.h"
#include <QJsonArray>
#include <QMap>

static QMap<QString, QJsonObject> indexRules(const QJsonObject& report)
{
    static const QMap<QString, QString> legacy{{"SSH доступен только из административной сети", "ssh"},
                                               {"Веб-панель использует HTTPS", "https"},
                                               {"Telnet отключён", "telnet"},
                                               {"Изоляция внутреннего сервиса", "isolation"}};
    QMap<QString, QJsonObject> result;
    for (const auto& item : report["rules"].toArray())
    {
        const auto row = item.toObject();
        const auto id = report["schema_version"].toInt() == 1 ? legacy.value(row["rule"].toString())
                                                              : row["id"].toString();
        if (id.isEmpty() || result.contains(id) || !row["evidence"].isString() ||
            !QStringList{"Выполнено", "Нарушено", "Недостаточно данных", "Не применяется"}.contains(
                row["status"].toString()))
            return {};
        result.insert(id, row);
    }
    return result;
}

QStringList comparePolicy(const QJsonObject& before, const QJsonObject& after, QString& error)
{
    error.clear();
    const int schema = before["schema_version"].toInt();
    const auto old = indexRules(before), now = indexRules(after);
    if ((schema != 1 && schema != 2) || old.isEmpty() || old.keys() != now.keys())
        error = "Проверьте формат отчёта, состав и идентификаторы правил.";
    else if (before["local_host"] != after["local_host"])
        error = "Различаются имена компьютеров или отсутствует локальная проверка.";
    else if (before["management_ipv4"] != after["management_ipv4"] || before["service"] != after["service"])
        error = "Отчёты относятся к разным объектам проверки.";
    else if ((schema == 1 ? Policy{}.json() : before["profile"].toObject()) != after["profile"].toObject())
        error = "Профили различаются. Для сравнения выберите отчёт с той же версией и настройками.";
    if (!error.isEmpty())
        return {};
    QStringList changes;
    for (const auto& id : now.keys())
    {
        const auto a = old.value(id), b = now.value(id);
        const auto title = b["rule"].toString();
        if (a["status"] != b["status"])
            changes << title + ": " + a["status"].toString() + " → " + b["status"].toString();
        if (schema == 2 && a["evidence"] != b["evidence"])
            changes << title + " · наблюдения\nБыло: " + a["evidence"].toString() +
                           "\nСтало: " + b["evidence"].toString();
    }
    if (schema == 1)
        changes << "Старый формат отчёта. Сопоставлены только статусы стандартного профиля.";
    return changes;
}
