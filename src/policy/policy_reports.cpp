#include "policy/policy_widget.h"
#include "reports/json_file.h"

using namespace std;

void PolicyWidget::saveReport()
{
    const QString path =
        QFileDialog::getSaveFileName(this, "Сохранить отчёт", "security.json", "JSON (*.json)");
    if (path.isEmpty())
        return;
    if (!saveJsonReport(path, report()))
        QMessageBox::warning(this, "Отчёт", "Не удалось записать файл.");
}

QJsonObject PolicyWidget::report() const
{
    QJsonArray rules;
    for (const Rule& rule : displayed)
        rules.append(QJsonObject{{"id", rule.id},
                                 {"rule", rule.name},
                                 {"priority", rule.priority},
                                 {"status", rule.status},
                                 {"expected", rule.expected},
                                 {"evidence", rule.detail},
                                 {"recommendation", rule.advice}});
    QJsonObject doc{{"schema_version", 2},
                    {"profile", policy.json()},
                    {"management_ipv4", policy.needsManagement() ? management->text().trimmed() : QString()},
                    {"service", policy.needsService() ? internal->text().trimmed() : QString()},
                    {"admin_checked", admin.collected},
                    {"guest_checked", guest.collected},
                    {"admin_time", admin.time},
                    {"guest_time", guest.time},
                    {"rules", rules}};
    if (policy.needsLocal())
    {
        doc["local_host"] = local.host;
        doc["local_time"] = local.time;
    }
    return doc;
}

void PolicyWidget::compareReport()
{
    if (!hasResults())
    {
        QMessageBox::information(this, "Сравнение", "Сначала запустите текущую проверку.");
        return;
    }
    const QString path = QFileDialog::getOpenFileName(this, "Открыть прошлый отчёт", {}, "JSON (*.json)");
    if (path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 16 * 1024 * 1024)
    {
        QMessageBox::warning(this, "Сравнение", "Не удалось открыть отчёт.");
        return;
    }
    const QJsonObject previous = QJsonDocument::fromJson(file.readAll()).object();
    QString error;
    const auto changes = comparePolicy(previous, report(), error);
    if (!error.isEmpty())
    {
        QMessageBox::warning(this, "Сравнение", error);
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle("Сравнение проверок");
    dialog.resize(740, 420);
    QVBoxLayout layout(&dialog);
    QPlainTextEdit text;
    text.setReadOnly(true);
    text.setPlainText(changes.isEmpty() ? "Статусы и наблюдения не изменились." : changes.join("\n\n"));
    layout.addWidget(&text);
    dialog.exec();
}
