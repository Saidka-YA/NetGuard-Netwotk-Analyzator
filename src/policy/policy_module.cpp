#include "policy/policy_widget.h"

PolicyWidget::PolicyWidget(QWidget* parent) : QWidget(parent)
{
    QVBoxLayout* layout = new QVBoxLayout(this);
    buildForm(layout);
    QHBoxLayout* actions = new QHBoxLayout;
    start = new QPushButton("Проверить требования");
    save = new QPushButton("Сохранить отчёт о защищённости");
    actions->addWidget(start);
    actions->addWidget(save);
    QPushButton* compare = new QPushButton("Сравнить с прошлой проверкой");
    actions->addWidget(compare);
    actions->addStretch();
    layout->addLayout(actions);
    summary = new QLabel;
    layout->addWidget(summary);
    buildTable(layout);
    connect(management, &QLineEdit::textChanged, this, &PolicyWidget::resetEvidence);
    connect(internal, &QLineEdit::textChanged, this, &PolicyWidget::resetEvidence);
    connect(start, &QPushButton::clicked, this, &PolicyWidget::runCheck);
    connect(save, &QPushButton::clicked, this, &PolicyWidget::saveReport);
    connect(compare, &QPushButton::clicked, this, &PolicyWidget::compareReport);
    updateTable();
}

void PolicyWidget::buildForm(QVBoxLayout* layout)
{
    QFormLayout* form = new QFormLayout;
    management = new QLineEdit;
    management->setPlaceholderText("Например, 192.168.1.1");
    internal = new QLineEdit;
    internal->setPlaceholderText("Например, 192.168.1.20:445");
    point = new QComboBox;
    point->addItems({"Административная сеть", "Гостевая сеть"});
    form->addRow("IPv4 сетевого оборудования", management);
    form->addRow("Внутренний сервис (IPv4:порт)", internal);
    form->addRow("Точка проверки", point);
    layout->addLayout(form);
    QLabel* note = new QLabel(
        "Подключитесь к выбранному сегменту и запустите проверку. "
        "Повторите её из второго сегмента. При изменении адресов сетевые наблюдения сбрасываются.");
    note->setWordWrap(true);
    layout->addWidget(note);
}

void PolicyWidget::buildTable(QVBoxLayout* layout)
{
    table = TableFactory::create(
        this, {"Требование", "Результат", "Доказательство"}, {310, 210, 620}, QAbstractItemView::SelectItems);
    table->setRowCount(4);
    layout->addWidget(table, 1);
}

void PolicyWidget::resetEvidence()
{
    admin = Evidence{};
    guest = Evidence{};
    service = Target{};
    updateTable();
}

void PolicyWidget::runCheck()
{
    Target endpoint;
    if (!parseTarget(management->text() + ":22", endpoint) || !parseTarget(internal->text(), service))
    {
        QMessageBox::information(
            this, "Адреса проверки", "Укажите локальный IPv4 оборудования и внутренний сервис.");
        return;
    }
    const bool fromAdmin = point->currentIndex() == 0;
    const Target checkedService = service;
    shared_ptr<Evidence> result = make_shared<Evidence>();
    start->setEnabled(false);
    save->setEnabled(false);
    management->setEnabled(false);
    internal->setEnabled(false);
    point->setEnabled(false);
    summary->setText("Идёт проверка выбранной точки…");
    QThread* worker = QThread::create(
        [endpoint, checkedService, result, fromAdmin]
        {
            result->ssh = tcp(endpoint, true);
            result->service = tcp(checkedService);
            if (fromAdmin)
            {
                result->http = plainHttp(endpoint.address);
                result->https = secureHttp(endpoint.address);
                result->telnet = tcp({endpoint.address, 23}, true);
            }
            result->time = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
            result->collected = true;
        });
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);
    connect(worker,
            &QThread::finished,
            this,
            [this, result, fromAdmin]
            {
                if (fromAdmin)
                    admin = *result;
                else
                    guest = *result;
                start->setEnabled(true);
                management->setEnabled(true);
                internal->setEnabled(true);
                point->setEnabled(true);
                updateTable();
            });
    worker->start();
}

void PolicyWidget::updateTable()
{
    int passed = 0, failed = 0;
    const array<Rule, 4> rules = evaluate(admin, guest, service);
    for (size_t i = 0; i < rules.size(); ++i)
    {
        const Rule& rule = rules[i];
        passed += rule.status == "Выполнено";
        failed += rule.status == "Нарушено";
        table->setItem(int(i), 0, new QTableWidgetItem(rule.name));
        QTableWidgetItem* status = new QTableWidgetItem(rule.status);
        if (rule.status == "Выполнено")
            status->setBackground(QColor("#173b3b"));
        if (rule.status == "Нарушено")
            status->setBackground(QColor("#603139"));
        table->setItem(int(i), 1, status);
        QTableWidgetItem* detail = new QTableWidgetItem(rule.detail);
        detail->setToolTip(rule.detail);
        table->setItem(int(i), 2, detail);
    }
    table->resizeRowsToContents();
    summary->setText(QString("Выполнено: %1   Нарушено: %2   Недостаточно данных: %3")
                         .arg(passed)
                         .arg(failed)
                         .arg(int(rules.size()) - passed - failed));
    save->setEnabled(admin.collected || guest.collected);
}

extern "C" Q_DECL_EXPORT QWidget* create_policy_widget(QWidget* parent)
{
    return new PolicyWidget(parent);
}
