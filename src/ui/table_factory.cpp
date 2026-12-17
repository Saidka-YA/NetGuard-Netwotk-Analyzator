#include "ui/table_factory.h"

using namespace std;

QTableWidget* TableFactory::create(QWidget* parent,
                                   const QStringList& headers,
                                   initializer_list<int> widths,
                                   QAbstractItemView::SelectionBehavior selection)
{
    QTableWidget* table = new QTableWidget(0, headers.size(), parent);
    table->setHorizontalHeaderLabels(headers);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(selection);
    table->setAlternatingRowColors(true);
    QHeaderView* header = table->horizontalHeader();
    header->setSectionResizeMode(QHeaderView::Interactive);
    header->setStretchLastSection(false);
    header->setMinimumSectionSize(40);
    header->setToolTip("Перетащите границу столбца для изменения ширины. Двойной щелчок — по содержимому.");
    table->verticalHeader()->setVisible(false);
    int column = 0;
    for (int width : widths)
        table->setColumnWidth(column++, width);
    return table;
}
