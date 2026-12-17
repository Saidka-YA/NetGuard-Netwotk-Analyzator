#include "policy/policy_check.h"
#include <QRegularExpression>

using namespace std;

namespace
{
enum class Truth
{
    Unknown,
    Yes,
    No
};

struct Fact
{
    QString input;
    QString label;
    const Observation Evidence::* field;
};

const QMap<QString, Fact> facts{
    {"admin.ssh", {"admin.ssh", "SSH из административной сети", &Evidence::ssh}},
    {"guest.ssh", {"guest.ssh", "SSH из гостевой сети", &Evidence::ssh}},
    {"admin.tls12plus", {"admin.https", "Согласован TLS 1.2 или 1.3", &Evidence::https}},
    {"admin.tls13", {"admin.https", "Согласован TLS 1.3", &Evidence::https}},
    {"admin.cert30", {"admin.https", "Сертификат действует ещё не менее 30 суток", &Evidence::https}},
    {"admin.https", {"admin.https", "HTTPS подтверждён", &Evidence::https}},
    {"admin.http_redirect", {"admin.http", "HTTP перенаправляет на HTTPS", &Evidence::http}},
    {"admin.http_refused", {"admin.http", "HTTP отклонён", &Evidence::http}},
    {"admin.telnet", {"admin.telnet", "Telnet обнаружен", &Evidence::telnet}},
    {"admin.service", {"admin.service", "Сервис доступен администраторам", &Evidence::service}},
    {"guest.service", {"guest.service", "Сервис доступен гостям", &Evidence::service}}};

QString validate(const QJsonValue& value, QSet<QString>& inputs, int depth = 0)
{
    if (depth > 8)
        return "Глубина условия превышает 8.";
    if (value.isString())
    {
        const auto key = value.toString();
        if (!localLabel(key).isEmpty())
        {
            inputs.insert(key);
            return {};
        }
        if (!facts.contains(key))
            return "Неизвестный признак: " + key;
        inputs.insert(facts.value(key).input);
        return {};
    }
    const auto node = value.toObject();
    if (node.size() != 1)
        return "Укажите признак или один оператор all, any, not.";
    if (node.contains("not"))
        return validate(node["not"], inputs, depth + 1);
    const auto op = node.keys().first();
    const auto items = node[op].toArray();
    if ((op != "all" && op != "any") || items.isEmpty())
        return "Для all или any нужен непустой массив условий.";
    for (const auto& item : items)
    {
        const auto error = validate(item, inputs, depth + 1);
        if (!error.isEmpty())
            return error;
    }
    return {};
}

Truth observed(const QString& key, const Observation& o)
{
    if (key == "admin.http_refused" || key == "admin.http_redirect")
    {
        if (o.state != "закрыт" && o.state != "перенаправление" && o.state != "ответ HTTP")
            return Truth::Unknown;
        const auto expected = key == "admin.http_refused" ? "закрыт" : "перенаправление";
        return o.state == expected ? Truth::Yes : Truth::No;
    }
    if (key == "admin.cert30")
    {
        if (o.daysRemaining < 0)
            return Truth::Unknown;
        return o.daysRemaining >= 30 ? Truth::Yes : Truth::No;
    }
    if (key == "admin.tls13" || key == "admin.tls12plus")
    {
        if (o.tlsVersion.isEmpty())
            return Truth::Unknown;
        return o.tlsVersion == "1.3" || (key == "admin.tls12plus" && o.tlsVersion == "1.2") ? Truth::Yes
                                                                                            : Truth::No;
    }
    if (o.state == "закрыт")
        return Truth::No;
    if (key == "admin.https")
    {
        if (o.state == "HTTPS подтверждён")
            return Truth::Yes;
        if (o.state == "ошибка сертификата" || o.state == "ошибка согласования TLS")
            return Truth::No;
    }
    if (o.state == "открыт" &&
        (key.endsWith(".service") || (key.endsWith(".ssh") && o.detail.startsWith("SSH-")) ||
         (key == "admin.telnet" && o.telnet)))
        return Truth::Yes;
    return Truth::Unknown;
}

// Значение и текст строятся за один проход. Отрицание сохраняет неопределённость.
struct Condition
{
    const Evidence& admin;
    const Evidence& guest;
    const LocalEvidence& local;
    QStringList observations{};
    QSet<QString> seen{};
    QStringList missing{};

    Truth check(const QJsonValue& expr, QString& text)
    {
        if (expr.isString())
        {
            const QString key = expr.toString();
            if (key.startsWith("local."))
            {
                text = localLabel(key);
                const auto result = local.results.value(key);
                if (!seen.contains(key))
                {
                    seen.insert(key);
                    observations << (result.detail.isEmpty() ? text + " — проверка не выполнялась"
                                                             : result.detail);
                    if (!local.results.contains(key) && !missing.contains("Этот компьютер"))
                        missing << "Этот компьютер";
                }
                if (!result.value.has_value())
                    return Truth::Unknown;
                return *result.value ? Truth::Yes : Truth::No;
            }
            const auto fact = facts.value(key);
            text = fact.label;
            const bool fromAdmin = key.startsWith("admin.");
            const auto& evidence = fromAdmin ? admin : guest;
            const auto& observation = evidence.*fact.field;
            if (!seen.contains(fact.input))
            {
                seen.insert(fact.input);
                const QString point = fromAdmin ? "Административная сеть" : "Гостевая сеть";
                observations << point + " · " + fact.input.section('.', 1).toUpper() + ": " +
                                    (evidence.collected ? summarize(observation).left(320)
                                                        : "проверка не выполнялась");
                if (evidence.collected && !observation.tlsVersion.isEmpty())
                    observations << "Согласован TLS " + observation.tlsVersion;
                if (evidence.collected && !observation.certificateExpiry.isEmpty())
                    observations << "Сертификат действует до " + observation.certificateExpiry;
                if (!evidence.collected && !missing.contains(point))
                    missing << point;
            }
            return evidence.collected ? observed(key, observation) : Truth::Unknown;
        }
        const auto node = expr.toObject();
        if (node.contains("not"))
        {
            const auto result = check(node["not"], text);
            text = "НЕ (" + text + ")";
            if (result == Truth::Unknown)
                return result;
            return result == Truth::Yes ? Truth::No : Truth::Yes;
        }
        const bool all = node.contains("all");
        const auto decisive = all ? Truth::No : Truth::Yes;
        auto result = all ? Truth::Yes : Truth::No;
        QStringList parts;
        for (const auto& item : node[all ? "all" : "any"].toArray())
        {
            QString part;
            const auto value = check(item, part);
            parts << part;
            if (value == decisive || (result != decisive && value == Truth::Unknown))
                result = value;
        }
        text = "(" + parts.join(all ? " И " : " ИЛИ ") + ")";
        return result;
    }
};

bool validText(const QJsonValue& v, int limit)
{
    const QString text = v.toString();
    return !text.trimmed().isEmpty() && text.size() <= limit && text == text.simplified();
}
} // namespace

QString policyHelp()
{
    QStringList lines{"Формат 2   ·   Каждый элемент rules задаёт одно требование.",
                      "id — уникальный код. name — название. recommendation — действие при нарушении.",
                      "priority — low, medium, high или critical. enabled — true или false.",
                      "expect — признак или вложенное условие. all требует все условия, any — хотя бы одно.",
                      "Отрицание not сохраняет неопределённость при отсутствии ответа.",
                      R"({"all": ["admin.service", {"not": "guest.service"}]})",
                      "",
                      "Доступные признаки"};
    for (auto it = facts.cbegin(); it != facts.cend(); ++it)
        lines << it.key() + "   ·   " + it.value().label;
    lines << "" << localHelp();
    return lines.join("\n");
}

bool parseRules(const QJsonObject& obj, Policy& policy, QString& error)
{
    Policy candidate;
    const auto rules = obj["rules"].toArray();
    if (obj.size() != 4 || !validText(obj["name"], 48) || !validText(obj["version"], 16) || rules.isEmpty())
    {
        error = "Нужны только schema_version, name (до 48 знаков), version (строка до 16 знаков) и непустой "
                "массив rules.";
        return false;
    }
    candidate.name = obj["name"].toString();
    candidate.version = obj["version"].toString();
    candidate.rules = rules;
    static const QRegularExpression idPattern("^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}\\z");
    const QStringList keys{"id", "name", "priority", "enabled", "expect", "recommendation"};
    QSet<QString> ids;
    for (int i = 0; i < rules.size(); ++i)
    {
        const auto r = rules[i].toObject();
        const auto id = r["id"].toString();
        const auto prefix = QString("rules[%1] · ").arg(i);
        for (const auto& key : r.keys())
            if (!keys.contains(key))
            {
                error = prefix + "Неизвестное поле: " + key;
                return false;
            }
        if (!idPattern.match(id).hasMatch() || ids.contains(id))
            error = "Нужен уникальный id из латинских букв, цифр, точек, дефисов и подчёркиваний.";
        else if (!validText(r["name"], 96) || !validText(r["recommendation"], 400))
            error = "Укажите name (до 96 знаков) и recommendation (до 400) без лишних пробелов.";
        else if (r.contains("enabled") && !r["enabled"].isBool())
            error = "enabled принимает true или false.";
        else if (r.contains("priority") &&
                 !QStringList{"low", "medium", "high", "critical"}.contains(r["priority"].toString()))
            error = "priority: low, medium, high или critical.";
        QSet<QString> inputs;
        if (error.isEmpty())
            error = validate(r["expect"], inputs);
        if (!error.isEmpty())
        {
            error = prefix + error;
            return false;
        }
        ids.insert(id);
        if (r["enabled"].toBool(true))
            candidate.inputs.unite(inputs);
    }
    if (candidate.inputs.isEmpty())
    {
        error = "Включите хотя бы одно правило.";
        return false;
    }
    policy = candidate;
    return true;
}

vector<Rule> evaluateRules(const Evidence& admin,
                           const Evidence& guest,
                           const Target& service,
                           const Policy& p,
                           const LocalEvidence& local)
{
    static const QMap<QString, QString> priorities{
        {"low", "Низкий"}, {"medium", "Средний"}, {"high", "Высокий"}, {"critical", "Критический"}};
    vector<Rule> result;
    for (const auto& item : p.rules)
    {
        const auto row = item.toObject();
        Rule rule;
        rule.id = row["id"].toString();
        rule.name = row["name"].toString();
        rule.priority = priorities.value(row["priority"].toString("medium"));
        Condition condition{admin, guest, local};
        const auto value = condition.check(row["expect"], rule.expected);
        for (const auto& key : condition.seen)
            if (key.startsWith("local.") && row["enabled"].toBool(true))
                rule.localCheck = true;
        rule.detail = condition.observations.join("\n");
        if (service.port &&
            (condition.seen.contains("admin.service") || condition.seen.contains("guest.service")))
            rule.detail =
                service.address.toString() + ":" + QString::number(service.port) + "\n" + rule.detail;
        if (!row["enabled"].toBool(true))
        {
            rule.status = "Не применяется";
            rule.detail = "Отключено в профиле.";
            rule.advice = "Действий не требуется.";
        }
        else if (value == Truth::Unknown)
        {
            rule.status = "Недостаточно данных";
            rule.advice = condition.missing.isEmpty()
                              ? "Проверьте доступность данных и сообщения в журнале."
                              : "Выполните проверку: " + condition.missing.join(", ") + ".";
        }
        else if (value == Truth::Yes)
        {
            rule.status = "Выполнено";
            rule.advice = "Повторите проверку после изменения конфигурации.";
        }
        else
        {
            rule.status = "Нарушено";
            rule.advice = row["recommendation"].toString();
        }
        result.push_back(rule);
    }
    return result;
}
