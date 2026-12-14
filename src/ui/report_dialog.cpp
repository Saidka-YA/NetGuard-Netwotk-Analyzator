#include "ui/report_dialog.h"

ReportDialog::ReportDialog(QMainWindow* window, ResultTabs* tabs, const AuditEngine& engine)
    : QObject(window), window_(window), tabs_(tabs), engine_(engine)
{
}

void ReportDialog::addActions(QHBoxLayout* actions)
{
    QPushButton* save = new QPushButton("Экспорт JSON");
    QPushButton* compare = new QPushButton("Сравнить с прошлым отчётом");
    actions->addWidget(save);
    actions->addWidget(compare);
    connect(save, &QPushButton::clicked, this, &ReportDialog::saveAuditReport);
    connect(compare, &QPushButton::clicked, this, &ReportDialog::compareAuditReports);
}

void ReportDialog::saveAuditReport()
{
    const AuditSnapshot snapshot = engine_.snapshot();
    if (snapshot.config.interface_name.empty())
    {
        QMessageBox::information(window_, "Нет данных", "Сначала запустите аудит.");
        return;
    }

    const QString path =
        QFileDialog::getSaveFileName(window_, "Сохранить отчёт", "audit.json", "JSON (*.json)");
    if (path.isEmpty())
        return;
    writeAuditReport(snapshot, path);
}

void ReportDialog::writeAuditReport(const AuditSnapshot& snapshot, const QString& path)
{
    QFile file(path);
    const QByteArray content = QJsonDocument(report_object(snapshot)).toJson(QJsonDocument::Indented);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) || file.write(content) != content.size() ||
        !file.flush())
    {
        QMessageBox::warning(window_, "Ошибка", "Не удалось записать JSON-файл.");
        return;
    }
    window_->statusBar()->showMessage("Отчёт сохранён: " + path, 5000);
}

void ReportDialog::compareAuditReports()
{
    const AuditSnapshot snapshot = engine_.snapshot();
    if (snapshot.running || snapshot.total == 0)
    {
        QMessageBox::information(window_, "Сравнение", "Сначала дождитесь завершения текущего аудита.");
        return;
    }

    QJsonObject previous;
    if (!readPreviousReport(previous))
        return;
    const QJsonObject current = report_object(snapshot);
    if (!sameAuditScope(previous, current))
    {
        QMessageBox::warning(window_, "Ошибка", "Для сравнения нужен отчёт по тому же диапазону адресов.");
        return;
    }
    const QJsonArray changes = compare_reports(previous, current);
    tabs_->showAuditChanges(changes);
    window_->statusBar()->showMessage(QString("Сравнение завершено: %1 изменений").arg(changes.size()), 5000);
}

bool ReportDialog::readPreviousReport(QJsonObject& report)
{
    const QString path =
        QFileDialog::getOpenFileName(window_, "Выберите предыдущий отчёт", {}, "JSON (*.json)");
    if (path.isEmpty())
        return false;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
    {
        QMessageBox::warning(window_, "Ошибка", "Не удалось открыть предыдущий отчёт.");
        return false;
    }

    QJsonParseError error;
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll(), &error);
    if (error.error != QJsonParseError::NoError || !document.isObject() ||
        document.object().value("schema_version").toInt() != 1)
    {
        QMessageBox::warning(window_, "Ошибка", "Файл не является совместимым отчётом аудита.");
        return false;
    }
    report = document.object();
    return true;
}
