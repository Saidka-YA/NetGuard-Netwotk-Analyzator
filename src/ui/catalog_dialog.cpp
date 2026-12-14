#include "ui/catalog_dialog.h"

void CatalogDialog::checkCveCatalog()
{
    const QString cpe = promptCpe();
    if (cpe.isEmpty())
        return;

    QJsonArray catalog;
    if (!readCveCatalog(catalog))
        return;
    showCveMatches(catalog, cpe);
}

QString CatalogDialog::promptCpe()
{
    bool accepted = false;
    const QString cpe = QInputDialog::getText(parent_,
                                              "Сверка CVE",
                                              "Введите точный CPE 2.3 из инвентаризации, включая версию.",
                                              QLineEdit::Normal,
                                              {},
                                              &accepted)
                            .trimmed();
    if (!accepted || !cpe.startsWith("cpe:2.3:"))
        return {};
    return cpe;
}

bool CatalogDialog::readCveCatalog(QJsonArray& catalog)
{
    const QString path = QFileDialog::getOpenFileName(parent_,
                                                      "Открыть локальный каталог CVE",
                                                      QApplication::applicationDirPath() + "/../data",
                                                      "JSON (*.json)");
    if (path.isEmpty())
        return false;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 20 * 1024 * 1024)
    {
        QMessageBox::warning(parent_, "Сверка CVE", "Каталог недоступен или больше 20 МБ.");
        return false;
    }
    const QJsonDocument document = QJsonDocument::fromJson(file.readAll());
    if (!document.isArray())
    {
        QMessageBox::warning(parent_, "Сверка CVE", "Ожидается JSON-массив записей cpe, cve, cvss и source.");
        return false;
    }
    catalog = document.array();
    return true;
}

void CatalogDialog::showCveMatches(const QJsonArray& catalog, const QString& cpe)
{
    const QStringList matches = advisory_matches(catalog, cpe);
    QMessageBox result(parent_);
    result.setWindowTitle("Сверка CVE");
    result.setTextFormat(Qt::PlainText);
    result.setText(matches.isEmpty() ? "В этом каталоге нет совпадений для данного CPE."
                                     : "Совпадения в каталоге: " + QString::number(matches.size()) +
                                           ". Сверьте исправления у поставщика.");
    result.setDetailedText(matches.join("\n\n"));
    result.exec();
}
