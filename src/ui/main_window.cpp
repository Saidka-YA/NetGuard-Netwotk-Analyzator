#include "ui/main_window.h"

MainWindow::MainWindow(const QStringList& arguments)
{
    setWindowTitle("NetGuard · Аудит сети");
    resize(1120, 760);

    QWidget* center = new QWidget(this);
    QVBoxLayout* layout = new QVBoxLayout(center);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(9);

    QHBoxLayout* actions = new QHBoxLayout;
    form_ = new AuditForm(this, engine_, arguments, layout, actions);
    layout->addLayout(actions);
    status_ = new AuditStatus(layout);

    // Layout добавит вкладки после кнопок, сохранив порядок переходов по Tab.
    tabs_ = new ResultTabs(nullptr, engine_);
    new PolicyTab(tabs_);

    ReportDialog* reports = new ReportDialog(this, tabs_, engine_);
    reports->addActions(actions);
    addTools(actions);
    actions->addStretch();
    layout->addWidget(tabs_, 1);
    setCentralWidget(center);

    connect(&refreshTimer_, &QTimer::timeout, this, &MainWindow::refreshUi);
    refreshTimer_.start(500);
}

void MainWindow::addTools(QHBoxLayout* actions)
{
    QPushButton* snmp = new QPushButton("SNMPv3");
    QPushButton* catalog = new QPushButton("Сверка CVE");
    actions->addWidget(snmp);
    actions->addWidget(catalog);

    SnmpQuery* query = new SnmpQuery(this, snmp);
    connect(snmp,
            &QPushButton::clicked,
            this,
            [this, query] { query->run(tabs_->selectedAddress(), engine_.snapshot().effective_cidr); });
    connect(catalog, &QPushButton::clicked, this, [this] { CatalogDialog(this).checkCveCatalog(); });
}

void MainWindow::refreshUi()
{
    const AuditSnapshot snapshot = engine_.snapshot();
    form_->refresh(snapshot.running);
    status_->refresh(snapshot);
    tabs_->refresh(snapshot);
}
