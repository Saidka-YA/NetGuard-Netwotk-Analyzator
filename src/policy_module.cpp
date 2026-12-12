#include "policy_module.h"

using namespace std;

namespace
{
class PolicyWidget : public QWidget
{
public:
    explicit PolicyWidget(QWidget* parent);

private:
    QLineEdit *management, *internal;
    QComboBox* point;
    QTableWidget* table;
    QLabel* summary;
    QPushButton *start, *save;
    Evidence admin, guest;
    Target service;
    void runCheck();
    void updateTable();
    void saveReport();
    void compareReport();
};

PolicyWidget::PolicyWidget(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    auto* form = new QFormLayout;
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
    auto* note = new QLabel(
        "Подключитесь к выбранному сегменту и запустите проверку. "
        "Повторите её из второго сегмента. При изменении адресов сетевые наблюдения сбрасываются.");
    note->setWordWrap(true);
    layout->addWidget(note);
    auto* actions = new QHBoxLayout;
    start = new QPushButton("Проверить требования");
    save = new QPushButton("Сохранить отчёт о защищённости");
    actions->addWidget(start);
    actions->addWidget(save);
    auto* compare = new QPushButton("Сравнить с прошлой проверкой");
    actions->addWidget(compare);
    actions->addStretch();
    layout->addLayout(actions);
    summary = new QLabel;
    layout->addWidget(summary);
    table = new QTableWidget(4, 3);
    table->setHorizontalHeaderLabels({"Требование", "Результат", "Доказательство"});
    table->setColumnWidth(0, 310);
    table->setColumnWidth(1, 175);
    table->horizontalHeader()->setStretchLastSection(true);
    table->verticalHeader()->setVisible(false);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setAlternatingRowColors(true);
    layout->addWidget(table, 1);
    auto reset = [this]
    {
        admin = Evidence{};
        guest = Evidence{};
        service = Target{};
        updateTable();
    };
    connect(management, &QLineEdit::textChanged, this, reset);
    connect(internal, &QLineEdit::textChanged, this, reset);
    connect(start, &QPushButton::clicked, this, [this] { runCheck(); });
    connect(save, &QPushButton::clicked, this, [this] { saveReport(); });
    connect(compare, &QPushButton::clicked, this, [this] { compareReport(); });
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
    auto result = make_shared<Evidence>();
    start->setEnabled(false);
    save->setEnabled(false);
    management->setEnabled(false);
    internal->setEnabled(false);
    point->setEnabled(false);
    summary->setText("Идёт проверка выбранной точки…");
    auto* worker = QThread::create(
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
    const auto rules = evaluate(admin, guest, service);
    for (size_t i = 0; i < rules.size(); ++i)
    {
        const auto& rule = rules[i];
        passed += rule.status == "Выполнено";
        failed += rule.status == "Нарушено";
        table->setItem(int(i), 0, new QTableWidgetItem(rule.name));
        auto* status = new QTableWidgetItem(rule.status);
        if (rule.status == "Выполнено")
            status->setBackground(QColor("#173b3b"));
        if (rule.status == "Нарушено")
            status->setBackground(QColor("#603139"));
        table->setItem(int(i), 1, status);
        auto* detail = new QTableWidgetItem(rule.detail);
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

void PolicyWidget::saveReport()
{
    const auto path = QFileDialog::getSaveFileName(this, "Сохранить отчёт", "security.json", "JSON (*.json)");
    if (path.isEmpty())
        return;
    QJsonArray rules;
    for (const auto& rule : evaluate(admin, guest, service))
        rules.append(QJsonObject{{"rule", rule.name}, {"status", rule.status}, {"evidence", rule.detail}});
    const QJsonObject report{{"schema_version", 1},
                             {"management_ipv4", management->text().trimmed()},
                             {"service", internal->text().trimmed()},
                             {"admin_checked", admin.collected},
                             {"guest_checked", guest.collected},
                             {"admin_time", admin.time},
                             {"guest_time", guest.time},
                             {"rules", rules}};
    QSaveFile file(path);
    const auto contents = QJsonDocument(report).toJson();
    if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size() || !file.commit())
        QMessageBox::warning(this, "Отчёт", "Не удалось сохранить файл.");
}
void PolicyWidget::compareReport()
{
    if (!admin.collected && !guest.collected)
    {
        QMessageBox::information(this, "Сравнение", "Сначала запустите текущую проверку.");
        return;
    }
    const auto path = QFileDialog::getOpenFileName(this, "Открыть прошлый отчёт", {}, "JSON (*.json)");
    if (path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 1024 * 1024)
    {
        QMessageBox::warning(this, "Сравнение", "Не удалось открыть отчёт.");
        return;
    }
    const auto previous = QJsonDocument::fromJson(file.readAll()).object();
    if (previous.value("schema_version").toInt() != 1 || !previous.value("rules").isArray() ||
        previous.value("management_ipv4").toString() != management->text().trimmed() ||
        previous.value("service").toString() != internal->text().trimmed())
    {
        QMessageBox::warning(this, "Сравнение", "Выберите отчёт защищённости с теми же целями.");
        return;
    }
    QStringList changes;
    const auto rules = evaluate(admin, guest, service);
    for (const auto& item : previous.value("rules").toArray())
    {
        const auto rule = item.toObject();
        const auto name = rule.value("rule").toString();
        const auto oldStatus = rule.value("status").toString();
        for (const auto& current : rules)
            if (name == current.name && !oldStatus.isEmpty() && oldStatus != current.status)
                changes << name + ": " + oldStatus + " → " + current.status;
    }
    QMessageBox result(this);
    result.setWindowTitle("Сравнение требований");
    result.setTextFormat(Qt::PlainText);
    result.setText(changes.isEmpty() ? "Изменений статусов нет." : changes.join('\n'));
    result.exec();
}

} // namespace

extern "C" Q_DECL_EXPORT QWidget* create_policy_widget(QWidget* parent)
{
    return new PolicyWidget(parent);
}
