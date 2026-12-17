#pragma once
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>

class CatalogPage : public QWidget
{
public:
    explicit CatalogPage(QWidget* parent);

private:
    QJsonArray catalog;
    QLabel *fileName, *status;
    QTableWidget* results;
    QLineEdit* cpe;
    QPushButton* check;
    void chooseFile();
    void showMatches();
    void resetResults();
};
