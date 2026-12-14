#pragma once

#include "policy/policy_module.h"
#include <QApplication>
#include <QLabel>
#include <QLibrary>
#include <QTabWidget>
#include <QVBoxLayout>

class PolicyTab : public QWidget
{
public:
    explicit PolicyTab(QTabWidget* tabs);

private:
    void loadModule();
    QLibrary library_;
    QVBoxLayout* layout_;
    QLabel* error_;
    bool loaded_ = false;
};
