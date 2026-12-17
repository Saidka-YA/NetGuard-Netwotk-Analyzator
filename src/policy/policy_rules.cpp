#include "policy/policy_check.h"

using namespace std;

QString summarize(const Observation& observation)
{
    const QString state = observation.state == "закрыт" ? "соединение отклонено" : observation.state;
    return observation.detail.isEmpty() ? state : state + " (" + observation.detail + ")";
}

static Rule assessment(const QString& id,
                       const QString& name,
                       bool enabled,
                       bool failed,
                       bool passed,
                       const QString& expected,
                       const QString& detail,
                       const QString& correction)
{
    if (!enabled)
        return {id,
                name,
                "Не применяется",
                "Исключено из профиля.",
                "Проверка отключена.",
                "Действий не требуется."};
    if (failed)
        return {id, name, "Нарушено", detail, expected, correction};
    if (passed)
        return {id, name, "Выполнено", detail, expected, "Повторите проверку после изменения конфигурации."};
    return {id,
            name,
            "Недостаточно данных",
            detail,
            expected,
            "Проверьте точку подключения и доступность узла. При тайм-ауте сверьте журнал фильтрации."};
}

vector<Rule> evaluate(const Evidence& admin,
                      const Evidence& guest,
                      const Target& service,
                      const Policy& p,
                      const LocalEvidence& local)
{
    if (!p.rules.isEmpty())
        return evaluateRules(admin, guest, service, p, local);
    const auto points = [](const Observation& a, const Observation& g)
    { return "Административная сеть: " + summarize(a) + " · Гостевая сеть: " + summarize(g); };
    const bool adminSsh = admin.collected && admin.ssh.detail.startsWith("SSH-");
    const bool guestSsh = guest.collected && guest.ssh.detail.startsWith("SSH-");
    const bool refused = admin.collected && admin.ssh.state == "закрыт";
    const bool deny = p.ssh == "deny";
    const bool redirect = admin.http.state == "перенаправление";
    const bool strict = p.https == "https_only";
    const bool requireSsh = p.telnet == "require_ssh";
    const QString serviceName =
        service.port ? service.address.toString() + ":" + QString::number(service.port) + " · " : QString();
    vector<Rule> rules{
        assessment("ssh",
                   "Доступ по SSH",
                   p.ssh != "off",
                   guestSsh || (deny ? adminSsh : refused),
                   (deny ? refused : adminSsh) && guest.collected && guest.ssh.state == "закрыт",
                   deny ? "Отказ на TCP/22 из обеих сетей."
                        : "Приветствие SSH из административной сети и отказ из гостевой.",
                   points(admin.ssh, guest.ssh),
                   guestSsh ? "Ограничьте доступ гостей к интерфейсу управления."
                   : deny   ? "Проверьте запрет SSH в административной сети."
                            : "Проверьте доступ администраторов к SSH."),
        assessment(
            "https",
            "Защита веб-панели",
            p.https != "off",
            admin.collected &&
                (admin.http.state == "ответ HTTP" || (redirect && strict) ||
                 admin.https.state == "ошибка сертификата" || admin.https.state == "ошибка согласования TLS"),
            admin.collected && admin.https.state == "HTTPS подтверждён" &&
                (admin.http.state == "закрыт" || (redirect && !strict)),
            strict
                ? "HTTPS с проверкой сертификата и отказ на TCP/80."
                : "HTTPS с проверкой сертификата. Для HTTP допустим отказ или переход на HTTPS того же узла.",
            "HTTP: " + summarize(admin.http) + " · HTTPS: " + summarize(admin.https),
            admin.https.state == "ошибка сертификата"
                ? "Сверьте срок, цепочку доверия и IP-адрес в сертификате."
            : admin.https.state == "ошибка согласования TLS"
                ? "Проверьте совместимость настроек TLS клиента и сервера."
            : strict ? "Проверьте ограничение доступа по HTTP, включая перенаправления."
                     : "Проверьте перенаправление HTTP на защищённый адрес панели."),
        assessment("telnet",
                   "Доступ по Telnet",
                   p.telnet != "off",
                   admin.collected && admin.telnet.telnet,
                   admin.collected && admin.telnet.state == "закрыт" && (!requireSsh || adminSsh),
                   requireSsh ? "Отказ на TCP/23 и приветствие SSH в административной сети."
                              : "Отказ на TCP/23 в административной сети.",
                   "TCP/23: " + summarize(admin.telnet) +
                       (requireSsh ? " · SSH: " + summarize(admin.ssh) : QString()),
                   "Проверьте конфигурацию удалённого управления и исключите доступ по Telnet."),
        assessment("isolation",
                   "Изоляция сервиса",
                   p.isolation,
                   guest.collected && guest.service.state == "открыт",
                   admin.collected && guest.collected && admin.service.state == "открыт" &&
                       guest.service.state == "закрыт",
                   "Соединение из административной сети и явный отказ из гостевой.",
                   serviceName + points(admin.service, guest.service),
                   "Сверьте правила доступа между гостевой сетью и внутренним сервисом.")};
    for (auto& rule : rules)
    {
        if (rule.status != "Недостаточно данных")
            continue;
        if (!admin.collected)
            rule.advice = "Выполните проверку из административной сети.";
        else if ((rule.id == "ssh" || rule.id == "isolation") && !guest.collected)
            rule.advice = "Подключитесь к гостевой сети и выберите её в поле «Точка проверки».";
    }
    return rules;
}
