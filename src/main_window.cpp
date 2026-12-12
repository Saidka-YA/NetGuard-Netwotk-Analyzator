#include "main_window.h"

MainWindow::MainWindow(const QStringList& arguments) : arguments_(arguments)
{
    buildUi();
    setupCaptureMode();
    connectSignals();
    updateScopePreview();
    refreshTimer_.start(500);
}

MainWindow::~MainWindow()
{
    engine_.stop();
    if (permissionProcess_)
        permissionProcess_->disconnect(this);
    closeCaptureListener();
    releaseCaptureSocket();
}

void MainWindow::buildUi()
{
    setWindowTitle("NetGuard · Аудит сети");
    resize(1120, 760);

    auto* center = new QWidget(this);
    auto* layout = new QVBoxLayout(center);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(9);
    buildAuditControls(layout);
    buildActionBar(layout);
    buildResultTabs();
    buildPolicyTab();
    layout->addWidget(tabs_, 1);
    setCentralWidget(center);
}

void MainWindow::buildPolicyTab()
{
    policyPage_ = new QWidget(tabs_);
    policyLayout_ = new QVBoxLayout(policyPage_);
    policyTab_ = tabs_->addTab(policyPage_, "Защищённость");
    policyLibrary_ = new QLibrary(this);
    policyLibrary_->setLoadHints(QLibrary::PreventUnloadHint);
    policyLibrary_->setFileName(QApplication::applicationDirPath() + "/../modules/libnetguard-policy.so");

    policyError_ = new QLabel(policyPage_);
    policyError_->setWordWrap(true);
    policyLayout_->addWidget(policyError_);
}

QTableWidget* MainWindow::createTable(const QStringList& headers)
{
    auto* table = new QTableWidget(tabs_);
    table->setColumnCount(headers.size());
    table->setHorizontalHeaderLabels(headers);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setAlternatingRowColors(true);
    table->horizontalHeader()->setStretchLastSection(true);
    table->verticalHeader()->setVisible(false);
    return table;
}

QString MainWindow::argumentValue(const QString& name) const
{
    const int index = arguments_.indexOf(name);
    if (index < 0 || index + 1 >= arguments_.size())
        return {};
    return arguments_.at(index + 1);
}

void MainWindow::connectSignals()
{
    connectCaptureHandlers();
    connectAuditSignals();
    connectReportSignals();
    connectToolSignals();
    connect(tabs_, &QTabWidget::currentChanged, this, &MainWindow::loadPolicyModule);
    connect(&refreshTimer_, &QTimer::timeout, this, &MainWindow::refreshUi);
}

void MainWindow::loadPolicyModule(int index)
{
    if (index != policyTab_ || policyLoaded_)
        return;

    const auto create = reinterpret_cast<CreatePolicyWidget>(policyLibrary_->resolve("create_policy_widget"));
    if (!create)
    {
        policyError_->setText("Не удалось загрузить модуль проверки защищённости. " +
                              policyLibrary_->errorString());
        return;
    }

    policyLoaded_ = true;
    policyError_->hide();
    policyLayout_->addWidget(create(policyPage_));
}
