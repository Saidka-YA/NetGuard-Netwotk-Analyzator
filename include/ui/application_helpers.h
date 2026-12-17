#pragma once

#include <QString>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <initializer_list>
#include <string>

using namespace std;

QString qs(const string& text);
void setTableRow(QTableWidget* table, int row, initializer_list<QString> values);
