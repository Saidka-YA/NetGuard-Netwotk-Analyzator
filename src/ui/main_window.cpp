#include "ui/main_window.h"
#include <QTabBar>

MainWindow::MainWindow(const QStringList& arguments)
{
    setWindowTitle("NetGuard · Аудит сети");
    resize(1120, 760);

    auto* pages = new QTabWidget(this);
    pages->tabBar()->setObjectName("workspace");
    auto* center = new QWidget;
    pages->addTab(center, "Инвентаризация");
    auto* settings = new QWidget(center);
    auto* fields = new QVBoxLayout(settings);
    fields->setContentsMargins(0, 0, 0, 0);
    QVBoxLayout* layout = new QVBoxLayout(center);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(9);

    QHBoxLayout* actions = new QHBoxLayout;
    form_ = new AuditForm(this, engine_, arguments, fields, actions);
    layout->addWidget(settings);
    auto* toggle = new QPushButton("Скрыть параметры");
    toggle->setCheckable(true);
    connect(toggle,
            &QPushButton::toggled,
            settings,
            [settings, toggle](bool collapsed)
            {
                settings->setVisible(!collapsed);
                toggle->setText(collapsed ? "Показать параметры" : "Скрыть параметры");
            });
    layout->addLayout(actions);
    status_ = new AuditStatus(layout);

    // Layout добавит вкладки после кнопок, сохранив порядок переходов по Tab.
    tabs_ = new ResultTabs(nullptr, engine_);

    ReportDialog* reports = new ReportDialog(this, tabs_, engine_);
    reports->addActions(actions);
    addTools(actions);
    actions->addStretch();
    actions->addWidget(toggle);
    layout->addWidget(tabs_, 1);
    new PolicyTab(pages);
    pages->addTab(new CatalogPage(pages), "Сверка CVE");
    setCentralWidget(pages);

    connect(&refreshTimer_, &QTimer::timeout, this, &MainWindow::refreshUi);
    refreshTimer_.start(500);
}

void MainWindow::addTools(QHBoxLayout* actions)
{
    QPushButton* snmp = new QPushButton("SNMPv3");
    actions->addWidget(snmp);

    SnmpQuery* query = new SnmpQuery(this, snmp);
    connect(snmp,
            &QPushButton::clicked,
            this,
            [this, query] { query->run(tabs_->selectedAddress(), engine_.snapshot().effective_cidr); });
}

void MainWindow::refreshUi()
{
    const AuditSnapshot snapshot = engine_.snapshot();
    form_->refresh(snapshot.running);
    status_->refresh(snapshot);
    tabs_->refresh(snapshot);
}
