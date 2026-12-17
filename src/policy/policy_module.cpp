#include "policy/policy_widget.h"
#include "reports/json_file.h"
#include <QApplication>
#include <QDialogButtonBox>
#include <QSignalBlocker>
#include <QSplitter>

using namespace std;

PolicyWidget::PolicyWidget(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(5, 5, 5, 5);
    auto* profiles = new QHBoxLayout;
    profileName = new QLabel;
    profileName->setTextFormat(Qt::PlainText);
    profileName->setWordWrap(true);
    profileName->setStyleSheet("font-weight:bold; color:#88d6d2;");
    load = new QPushButton("Загрузить JSON…");
    restore = new QPushButton("Стандартная политика");
    profiles->addWidget(profileName, 1);
    profiles->addWidget(load);
    edit = new QPushButton("Редактор JSON");
    profiles->addWidget(edit);
    profiles->addWidget(restore);
    connect(edit, &QPushButton::clicked, this, &PolicyWidget::editProfile);
    layout->addLayout(profiles);
    buildForm(layout);
    auto* actions = new QHBoxLayout;
    start = new QPushButton("Проверить сеть");
    start->setObjectName("auditStart");
    save = new QPushButton("Сохранить отчёт");
    compare = new QPushButton("Сравнить с прошлой проверкой");
    checkLocal = new QPushButton("Проверить этот ПК");
    actions->addWidget(checkLocal);
    connect(checkLocal,
            &QPushButton::clicked,
            this,
            [this]
            {
                local = collectLocal(policy.inputs);
                updateTable();
                for (int i = 0; i < int(displayed.size()); ++i)
                    if (displayed[i].localCheck)
                    {
                        table->setCurrentCell(i, 0);
                        break;
                    }
            });
    actions->addWidget(start);
    actions->addWidget(save);
    actions->addWidget(compare);
    actions->addStretch();
    layout->addLayout(actions);
    summary = new QLabel;
    summary->setWordWrap(true);
    layout->addWidget(summary);
    buildTable(layout);
    connect(load, &QPushButton::clicked, this, &PolicyWidget::loadProfile);
    connect(restore, &QPushButton::clicked, this, [this] { applyProfile(standardPolicy(), false); });
    connect(management, &QLineEdit::textChanged, this, &PolicyWidget::resetEvidence);
    connect(internal, &QLineEdit::textChanged, this, &PolicyWidget::resetEvidence);
    connect(start, &QPushButton::clicked, this, &PolicyWidget::runCheck);
    connect(save, &QPushButton::clicked, this, &PolicyWidget::saveReport);
    connect(compare, &QPushButton::clicked, this, &PolicyWidget::compareReport);
    applyProfile(policy, false);
}

void PolicyWidget::loadProfile()
{
    const auto path = QFileDialog::getOpenFileName(
        this, "Выберите профиль", QApplication::applicationDirPath() + "/../data", "JSON (*.json)");
    if (path.isEmpty())
        return;
    QFile file(path);
    QString error;
    Policy candidate;
    if (!file.open(QIODevice::ReadOnly) || file.size() > 65536)
        error = "Не удалось открыть профиль до 64 КБ.";
    else if (readPolicy(file.read(65537), candidate, error))
    {
        applyProfile(candidate, true);
        return;
    }
    QMessageBox box(QMessageBox::Warning, "Профиль не изменён", QString(), QMessageBox::Ok, this);
    box.setTextFormat(Qt::PlainText);
    box.setText(error);
    box.exec();
}

void PolicyWidget::editProfile()
{
    QDialog dialog(this);
    dialog.setWindowTitle("Редактор политики");
    dialog.resize(850, 640);
    QVBoxLayout layout(&dialog);
    auto* label =
        new QLabel("Редактируйте копию профиля. «Пример» откроет сетевой шаблон, «Этот ПК» — локальный. "
                   "Сохранение файла и применение выполняются отдельно.");
    label->setWordWrap(true);
    layout.addWidget(label);
    auto* editor = new QPlainTextEdit;
    const QJsonDocument document(policy.json());
    const auto formatted = document.toJson();
    editor->setPlainText(
        QString::fromUtf8(formatted.size() > 65536 ? document.toJson(QJsonDocument::Compact) : formatted));
    editor->setTabChangesFocus(true);
    layout.addWidget(editor);
    auto* message = new QLabel;
    message->setMaximumHeight(65);
    message->setTextFormat(Qt::PlainText);
    message->setWordWrap(true);
    layout.addWidget(message);
    QDialogButtonBox buttons;
    auto* help = buttons.addButton("Справка", QDialogButtonBox::HelpRole);
    connect(help,
            &QPushButton::clicked,
            &dialog,
            [&]
            {
                QDialog guide(&dialog);
                guide.setWindowTitle("Условия и признаки");
                guide.resize(740, 500);
                QVBoxLayout box(&guide);
                auto* text = new QPlainTextEdit(policyHelp());
                text->setReadOnly(true);
                box.addWidget(text);
                guide.exec();
            });
    auto* example = buttons.addButton("Пример", QDialogButtonBox::ActionRole);
    auto* localExample = buttons.addButton("Этот ПК", QDialogButtonBox::ActionRole);
    auto* saveAs = buttons.addButton("Сохранить как…", QDialogButtonBox::ActionRole);
    auto* apply = buttons.addButton("Применить", QDialogButtonBox::AcceptRole);
    buttons.addButton("Закрыть", QDialogButtonBox::RejectRole);
    layout.addWidget(&buttons);
    Policy candidate;
    const auto validate = [&]
    {
        QString error;
        const bool valid = readPolicy(editor->toPlainText().toUtf8(), candidate, error);
        apply->setEnabled(valid);
        saveAs->setEnabled(valid);
        message->setText(valid ? QString("Профиль корректен. Правил: %1")
                                     .arg(candidate.rules.isEmpty() ? 4 : candidate.rules.size())
                               : error.left(220));
    };
    connect(editor, &QPlainTextEdit::textChanged, &dialog, validate);
    const auto insertExample = [&](const QString& name)
    {
        QFile file(QApplication::applicationDirPath() + "/../data/" + name);
        if (!file.open(QIODevice::ReadOnly))
        {
            message->setText("Не удалось открыть пример.");
            return;
        }
        editor->selectAll();
        editor->insertPlainText(QString::fromUtf8(file.read(65537)));
        editor->moveCursor(QTextCursor::Start);
    };
    connect(example, &QPushButton::clicked, &dialog, [&] { insertExample("policy-rules.json"); });
    connect(localExample, &QPushButton::clicked, &dialog, [&] { insertExample("policy-local.json"); });
    connect(saveAs,
            &QPushButton::clicked,
            &dialog,
            [&]
            {
                const auto path = QFileDialog::getSaveFileName(
                    &dialog, "Сохранить политику", "policy.json", "JSON (*.json)");
                if (!path.isEmpty())
                    message->setText(saveJsonBytes(path, editor->toPlainText().toUtf8())
                                         ? "Сохранено: " + path
                                         : "Ошибка сохранения файла.");
            });
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    validate();
    if (dialog.exec() == QDialog::Accepted && apply->isEnabled())
        applyProfile(candidate, true);
}

void PolicyWidget::applyProfile(const Policy& profile, bool custom)
{
    const bool changed = profile.json() != policy.json();
    if (hasResults() && changed &&
        QMessageBox::question(this,
                              "Смена политики",
                              "Сбросить текущие результаты и применить профиль?",
                              QMessageBox::Yes | QMessageBox::No,
                              QMessageBox::No) != QMessageBox::Yes)
        return;
    policy = profile;
    customProfile = custom;
    profileName->setText((custom ? "Своя  ·  " : "Политика  ·  ") + policy.name + "   /   " + policy.version);
    restore->setEnabled(custom);
    edit->setEnabled(true);
    checkLocal->setVisible(policy.needsLocal());
    checkLocal->setEnabled(true);
    management->setEnabled(policy.needsManagement());
    internal->setEnabled(policy.needsService());
    const bool a = policy.needsPoint(true), g = policy.needsPoint(false);
    start->setVisible(a || g);
    if (policy.needsLocal())
        note->setText(
            (a || g ? QString("Выберите сеть вручную. ") : QString()) +
            "«Проверить этот ПК» читает настройки Linux и локальные сокеты. Доступ извне не проверяется.");
    else
        note->setText(
            "Подключитесь к выбранной сети вручную. При смене цели или политики результаты сбрасываются.");

    form->setRowVisible(management, policy.needsManagement());
    form->setRowVisible(internal, policy.needsService());
    form->setRowVisible(point, a || g);
    if (!a || !g)
        point->setCurrentIndex(g ? 1 : 0);
    point->setEnabled(a && g);
    if (changed)
    {
        local = {};
        resetEvidence();
    }
    else
        updateTable();
}

void PolicyWidget::buildForm(QVBoxLayout* layout)
{
    form = new QFormLayout;
    management = new QLineEdit;
    management->setPlaceholderText("Например, 192.168.1.1");
    internal = new QLineEdit;
    internal->setPlaceholderText("Например, 192.168.1.20:445");
    point = new QComboBox;
    point->addItems({"Административная сеть", "Гостевая сеть"});
    form->addRow("IPv4 оборудования", management);
    form->addRow("Внутренний сервис (IPv4:порт)", internal);
    form->addRow("Точка проверки", point);
    layout->addLayout(form);
    note = new QLabel(
        "Подключитесь к выбранной сети вручную. При смене цели или политики результаты сбрасываются.");
    note->setWordWrap(true);
    layout->addWidget(note);
}

void PolicyWidget::buildTable(QVBoxLayout* layout)
{
    auto* splitter = new QSplitter(Qt::Vertical);
    table = TableFactory::create(this, {"Требование", "Результат", "Ожидаемое состояние"}, {220, 205, 490});
    table->horizontalHeader()->setStretchLastSection(true);
    connect(table->horizontalHeader(),
            &QHeaderView::sectionResized,
            table,
            [this] { table->resizeRowsToContents(); });
    table->setSelectionMode(QAbstractItemView::SingleSelection);

    details = new QPlainTextEdit;
    details->setReadOnly(true);
    splitter->addWidget(table);
    splitter->addWidget(details);
    splitter->setSizes({235, 145});
    splitter->setChildrenCollapsible(false);
    layout->addWidget(splitter, 1);
    connect(table, &QTableWidget::currentCellChanged, this, &PolicyWidget::showDetails);
}

bool PolicyWidget::hasResults() const
{
    return admin.collected || guest.collected || !local.results.isEmpty();
}

void PolicyWidget::resetEvidence()
{
    admin = {};
    guest = {};
    service = {};
    updateTable();
}

void PolicyWidget::runCheck()
{
    Target endpoint;
    if ((policy.needsManagement() && !parseTarget(management->text().trimmed() + ":22", endpoint)) ||
        (policy.needsService() && !parseTarget(internal->text().trimmed(), service)))
    {
        QMessageBox::information(
            this,
            "Адреса проверки",
            "Заполните активные поля. Допустимы частные IPv4 и loopback, порт от 1 до 65535.");
        return;
    }
    const bool fromAdmin = point->currentIndex() == 0;
    checkLocal->setEnabled(false);
    auto result = make_shared<Evidence>();
    for (auto* button : {load, edit, restore, start, save, compare})
        button->setEnabled(false);
    management->setEnabled(false);
    internal->setEnabled(false);
    point->setEnabled(false);
    summary->setText("Идёт проверка выбранной точки…");
    auto* worker = QThread::create(
        [endpoint, checkedService = service, p = policy, result, fromAdmin]
        {
            if (p.uses(fromAdmin ? "admin.ssh" : "guest.ssh"))
                result->ssh = tcp(endpoint, true);
            if (p.uses(fromAdmin ? "admin.service" : "guest.service"))
                result->service = tcp(checkedService);
            if (fromAdmin && p.uses("admin.http"))
                result->http = plainHttp(endpoint.address);
            if (fromAdmin && p.uses("admin.https"))
                result->https = secureHttp(endpoint.address);
            if (fromAdmin && p.uses("admin.telnet"))
                result->telnet = tcp({endpoint.address, 23}, true);
            result->time = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
            result->collected = true;
        });
    connect(worker, &QThread::finished, worker, &QObject::deleteLater);
    connect(worker,
            &QThread::finished,
            this,
            [this, result, fromAdmin, custom = customProfile]
            {
                (fromAdmin ? admin : guest) = *result;
                start->setEnabled(true);
                load->setEnabled(true);
                applyProfile(policy, custom);
            });
    worker->start();
}

void PolicyWidget::updateTable()
{
    int passed = 0, failed = 0, unknown = 0;
    displayed = evaluate(admin, guest, service, policy, local);
    const QSignalBlocker blocker(table);
    table->setRowCount(int(displayed.size()));
    const bool extended = !policy.rules.isEmpty();
    if (table->columnCount() != (extended ? 4 : 3))
    {
        table->setColumnCount(extended ? 4 : 3);
        if (extended)
        {
            table->setHorizontalHeaderLabels({"Требование", "Результат", "Приоритет", "Ожидаемое состояние"});
            table->setColumnWidth(2, 135);
        }
        else
        {
            table->setHorizontalHeaderLabels({"Требование", "Результат", "Ожидаемое состояние"});
        }
    }
    for (size_t i = 0; i < displayed.size(); ++i)
    {
        const Rule& r = displayed[i];
        passed += r.status == "Выполнено";
        failed += r.status == "Нарушено";
        unknown += r.status == "Недостаточно данных";
        table->setItem(i, 0, new QTableWidgetItem(r.name));
        auto* status = new QTableWidgetItem(r.status);
        if (r.status == "Выполнено")
            status->setBackground(QColor("#173b3b"));
        if (r.status == "Нарушено")
            status->setBackground(QColor("#603139"));
        table->setItem(i, 1, status);
        auto* item = new QTableWidgetItem(r.expected);
        item->setToolTip(r.expected);
        if (extended)
            table->setItem(i, 2, new QTableWidgetItem(r.priority));
        table->setItem(i, extended ? 3 : 2, item);
    }
    table->resizeRowsToContents();
    if (table->currentRow() < 0)
        table->setCurrentCell(0, 0);
    showDetails();
    summary->setText(
        QString("Выполнено: %1     Нарушено: %2     Недостаточно данных: %3     Не применяется: %4")
            .arg(passed)
            .arg(failed)
            .arg(unknown)
            .arg(int(displayed.size()) - passed - failed - unknown));
    save->setEnabled(hasResults());
    compare->setEnabled(save->isEnabled());
}

void PolicyWidget::showDetails()
{
    const int row = table->currentRow();

    if (row < 0 || row >= int(displayed.size()))
        return;
    const auto& rule = displayed[row];
    const QString stamp = !rule.localCheck || local.time.isEmpty()
                              ? QString()
                              : "\nПоследняя локальная проверка: " + local.host + " · " + local.time;
    details->setPlainText(rule.id + "  ·  " + rule.name + "   /   " + rule.status + "\n" + rule.detail +
                          "\n\nРекомендация: " + rule.advice + stamp);
}

extern "C" Q_DECL_EXPORT QWidget* create_policy_widget(QWidget* parent)
{
    return new PolicyWidget(parent);
}
