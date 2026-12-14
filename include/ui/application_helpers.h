#pragma once

#include <QString>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <string>

using namespace std;

QString qs(const string& text);
void cell(QTableWidget* table, int row, int column, const QString& text);
