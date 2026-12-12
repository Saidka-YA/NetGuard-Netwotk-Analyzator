#include "main_window.h"

void MainWindow::connectReportSignals()
{
    connect(saveButton_, &QPushButton::clicked, this, &MainWindow::saveAuditReport);
    connect(compareButton_, &QPushButton::clicked, this, &MainWindow::compareAuditReports);
}

void MainWindow::saveAuditReport()
{
    const AuditSnapshot snapshot = engine_.snapshot();
    if (snapshot.config.interface_name.empty())
    {
        QMessageBox::information(this, "Нет данных", "Сначала запустите аудит.");
        return;
    }

    const QString path = QFileDialog::getSaveFileName(this, "Сохранить отчёт", "audit.json", "JSON (*.json)");
    if (path.isEmpty())
        return;
    writeAuditReport(snapshot, path);
}

void MainWindow::writeAuditReport(const AuditSnapshot& snapshot, const QString& path)
{
    QFile file(path);
    const QByteArray content = QJsonDocument(report_object(snapshot)).toJson(QJsonDocument::Indented);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) || file.write(content) != content.size() ||
        !file.flush())
    {
        QMessageBox::warning(this, "Ошибка", "Не удалось записать JSON-файл.");
        return;
    }
    statusBar()->showMessage("Отчёт сохранён: " + path, 5000);
}

void MainWindow::compareAuditReports()
{
    const AuditSnapshot snapshot = engine_.snapshot();
    if (snapshot.running || snapshot.total == 0)
    {
        QMessageBox::information(this, "Сравнение", "Сначала дождитесь завершения текущего аудита.");
        return;
    }

    QJsonObject previous;
    if (!readPreviousReport(previous))
        return;
    const QJsonObject current = report_object(snapshot);
    if (!sameAuditScope(previous, current))
    {
        QMessageBox::warning(this, "Ошибка", "Для сравнения нужен отчёт по тому же диапазону адресов.");
        return;
    }
    showAuditChanges(compare_reports(previous, current));
}

bool MainWindow::readPreviousReport(QJsonObject& report)
{
    const QString path = QFileDialog::getOpenFileName(this, "Выберите предыдущий отчёт", {}, "JSON (*.json)");
    if (path.isEmpty())
        return false;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
    {
        QMessageBox::warning(this, "Ошибка", "Не удалось открыть предыдущий отчёт.");
        return false;
    }

    QJsonParseError error;
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll(), &error);
    if (error.error != QJsonParseError::NoError || !document.isObject() ||
        document.object().value("schema_version").toInt() != 1)
    {
        QMessageBox::warning(this, "Ошибка", "Файл не является совместимым отчётом аудита.");
        return false;
    }
    report = document.object();
    return true;
}

bool MainWindow::sameAuditScope(const QJsonObject& previous, const QJsonObject& current) const
{
    const auto reportRange = [](const QJsonObject& report)
    {
        const QJsonObject config = report.value("config").toObject();
        return config.value("effective_cidr").toString(config.value("cidr").toString());
    };
    uint32_t oldNetwork = 0;
    uint32_t oldMask = 0;
    uint32_t newNetwork = 0;
    uint32_t newMask = 0;
    return parse_cidr(reportRange(previous).toStdString(), oldNetwork, oldMask) &&
           parse_cidr(reportRange(current).toStdString(), newNetwork, newMask) && oldNetwork == newNetwork &&
           oldMask == newMask;
}

void MainWindow::showAuditChanges(const QJsonArray& changes)
{
    changesTable_->setRowCount(changes.size());
    for (int row = 0; row < changes.size(); ++row)
    {
        const QJsonObject change = changes[row].toObject();
        cell(changesTable_, row, 0, change.value("ip").toString());
        cell(changesTable_, row, 1, change.value("event").toString());
        cell(changesTable_, row, 2, change.value("detail").toString());
    }
    tabs_->setCurrentWidget(changesTable_);
    statusBar()->showMessage(QString("Сравнение завершено: %1 изменений").arg(changes.size()), 5000);
}
