#include "ui/application_helpers.h"

using namespace std;

QString qs(const string& text)
{
    return QString::fromStdString(text);
}

void setTableRow(QTableWidget* table, int row, initializer_list<QString> values)
{
    Q_ASSERT(int(values.size()) == table->columnCount());
    int column = 0;
    for (const QString& text : values)
    {
        QTableWidgetItem* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        table->setItem(row, column++, item);
    }
}
