#include "policy/policy_widget.h"

void PolicyWidget::saveReport()
{
    const QString path =
        QFileDialog::getSaveFileName(this, "Сохранить отчёт", "security.json", "JSON (*.json)");
    if (path.isEmpty())
        return;
    QJsonArray rules;
    for (const Rule& rule : evaluate(admin, guest, service))
        rules.append(QJsonObject{{"rule", rule.name}, {"status", rule.status}, {"evidence", rule.detail}});
    const QJsonObject report{{"schema_version", 1},
                             {"management_ipv4", management->text().trimmed()},
                             {"service", internal->text().trimmed()},
                             {"admin_checked", admin.collected},
                             {"guest_checked", guest.collected},
                             {"admin_time", admin.time},
                             {"guest_time", guest.time},
                             {"rules", rules}};
    QSaveFile file(path);
    const QByteArray contents = QJsonDocument(report).toJson();
    if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size() || !file.commit())
        QMessageBox::warning(this, "Отчёт", "Не удалось сохранить файл.");
}

void PolicyWidget::compareReport()
{
    if (!admin.collected && !guest.collected)
    {
        QMessageBox::information(this, "Сравнение", "Сначала запустите текущую проверку.");
        return;
    }
    const QString path = QFileDialog::getOpenFileName(this, "Открыть прошлый отчёт", {}, "JSON (*.json)");
    if (path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 1024 * 1024)
    {
        QMessageBox::warning(this, "Сравнение", "Не удалось открыть отчёт.");
        return;
    }
    const QJsonObject previous = QJsonDocument::fromJson(file.readAll()).object();
    if (previous.value("schema_version").toInt() != 1 || !previous.value("rules").isArray() ||
        previous.value("management_ipv4").toString() != management->text().trimmed() ||
        previous.value("service").toString() != internal->text().trimmed())
    {
        QMessageBox::warning(this, "Сравнение", "Выберите отчёт защищённости с теми же целями.");
        return;
    }
    QStringList changes;
    const array<Rule, 4> rules = evaluate(admin, guest, service);
    for (const QJsonValue& item : previous.value("rules").toArray())
    {
        const QJsonObject rule = item.toObject();
        const QString name = rule.value("rule").toString();
        const QString oldStatus = rule.value("status").toString();
        for (const Rule& current : rules)
            if (name == current.name && !oldStatus.isEmpty() && oldStatus != current.status)
                changes << name + ": " + oldStatus + " → " + current.status;
    }
    QMessageBox result(this);
    result.setWindowTitle("Сравнение требований");
    result.setTextFormat(Qt::PlainText);
    result.setText(changes.isEmpty() ? "Изменений статусов нет." : changes.join('\n'));
    result.exec();
}
