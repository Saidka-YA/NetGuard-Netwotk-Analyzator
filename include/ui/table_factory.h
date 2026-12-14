#pragma once

#include <QHeaderView>
#include <QTableWidget>
#include <initializer_list>

using namespace std;

class TableFactory
{
public:
    static QTableWidget*
    create(QWidget* parent,
           const QStringList& headers,
           initializer_list<int> widths,
           QAbstractItemView::SelectionBehavior selection = QAbstractItemView::SelectRows);
};
