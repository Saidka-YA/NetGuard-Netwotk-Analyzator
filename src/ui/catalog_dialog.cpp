#include "ui/catalog_dialog.h"
#include "reports/report.h"
#include "ui/table_factory.h"
#include <QApplication>
#include <QFileDialog>
#include <QJsonDocument>
#include <QMessageBox>
#include <QVBoxLayout>

CatalogPage::CatalogPage(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(12);
    auto* title = new QLabel("Сверка с локальным каталогом CVE");
    title->setStyleSheet("font-weight:bold; color:#88d6d2;");
    layout->addWidget(title);
    auto* hint =
        new QLabel("Укажите подтверждённый идентификатор продукта с версией. Инвентаризация не формирует CPE "
                   "автоматически. Сверка выполняется локально по точному совпадению.");
    hint->setWordWrap(true);
    layout->addWidget(hint);
    auto* files = new QHBoxLayout;
    auto* choose = new QPushButton("Открыть каталог JSON…");
    fileName = new QLabel("Файл не выбран  ·  до 20 МБ");
    fileName->setTextFormat(Qt::PlainText);
    fileName->setWordWrap(true);
    files->addWidget(choose);
    files->addWidget(fileName, 1);
    layout->addLayout(files);
    auto* input = new QHBoxLayout;
    cpe = new QLineEdit;
    cpe->setPlaceholderText("CPE 2.3   ·   cpe:2.3:a:example:product:1.0:*:*:*:*:*:*:*");
    check = new QPushButton("Сверить");
    check->setObjectName("auditStart");
    input->addWidget(cpe, 1);
    input->addWidget(check);
    layout->addLayout(input);
    status = new QLabel;
    status->setWordWrap(true);
    layout->addWidget(status);
    results = TableFactory::create(this, {"Идентификатор CVE", "CVSS", "Источник"}, {215, 110, 610});
    results->horizontalHeader()->setStretchLastSection(true);
    layout->addWidget(results, 1);
    auto* note = new QLabel("Совпадение требует проверки по бюллетеню поставщика. Исправление может входить "
                            "в установленный пакет без изменения основной версии.");
    note->setWordWrap(true);
    layout->addWidget(note);
    connect(choose, &QPushButton::clicked, this, &CatalogPage::chooseFile);
    connect(cpe, &QLineEdit::textChanged, this, &CatalogPage::resetResults);
    connect(cpe, &QLineEdit::returnPressed, check, &QPushButton::click);
    connect(check, &QPushButton::clicked, this, &CatalogPage::showMatches);
    resetResults();
}

void CatalogPage::resetResults()
{
    results->setRowCount(0);
    const auto text = cpe->text().trimmed();
    const auto parts = text.split(QRegularExpression(R"((?<!\\):)"));
    const bool valid = parts.size() == 13 && text.startsWith("cpe:2.3:") &&
                       QStringList{"a", "o", "h"}.contains(parts[2]) && !parts.contains("") &&
                       parts[5] != "*" && parts[5] != "-";
    check->setEnabled(valid && !catalog.isEmpty());
    status->setText(!valid              ? "Укажите CPE 2.3 с конкретной версией продукта."
                    : catalog.isEmpty() ? "Выберите локальный каталог."
                                        : "Нажмите «Сверить» для поиска в выбранном каталоге.");
}

void CatalogPage::chooseFile()
{
    const auto path = QFileDialog::getOpenFileName(
        this, "Локальный каталог CVE", QApplication::applicationDirPath() + "/../data", "JSON (*.json)");
    if (path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 20 * 1024 * 1024)
    {
        QMessageBox::warning(this, "Сверка CVE", "Файл недоступен или больше 20 МБ.");
        return;
    }
    const auto entries = QJsonDocument::fromJson(file.readAll()).array();
    if (entries.isEmpty())
    {
        QMessageBox::warning(this, "Сверка CVE", "Ожидается непустой JSON-массив записей CVE.");
        return;
    }
    for (const auto& item : entries)
    {
        const auto row = item.toObject();
        if (!row["cpe"].toString().startsWith("cpe:2.3:") || !validCveId(row["cve"].toString()))
        {
            QMessageBox::warning(
                this, "Сверка CVE", "В каждой записи нужны поля cpe и cve. Каталог не изменён.");
            return;
        }
    }
    catalog = entries;
    fileName->setText(QFileInfo(path).fileName() + "   ·   Записей: " + QString::number(catalog.size()));
    fileName->setToolTip(path);
    resetResults();
}

void CatalogPage::showMatches()
{
    const auto rows = advisory_matches(catalog, cpe->text().trimmed());
    results->setRowCount(rows.size());
    int index = 0;
    for (const auto& row : rows)
    {
        setTableRow(results, index, {row.id, row.score, row.source});
        results->item(index++, 2)->setToolTip(row.source.toHtmlEscaped());
    }
    results->resizeRowsToContents();
    status->setText(
        rows.empty()
            ? "Точных совпадений в выбранном каталоге нет. Это не исключает уязвимостей."
            : QString("Совпадений в каталоге: %1. Проверьте применимость исправлений.").arg(rows.size()));
}
