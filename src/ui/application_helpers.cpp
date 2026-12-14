#include "ui/application_helpers.h"

using namespace std;

QString qs(const string& text)
{
    return QString::fromStdString(text);
}

void cell(QTableWidget* table, int row, int column, const QString& text)
{
    QTableWidgetItem* item = new QTableWidgetItem(text);
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    table->setItem(row, column, item);
}
