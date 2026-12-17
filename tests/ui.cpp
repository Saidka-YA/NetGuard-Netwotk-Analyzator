#include "ui/main_window.h"
#include <QApplication>
#include <QFileDialog>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QTimer>
#include <cassert>
#include <iostream>

using namespace std;

static void testActionOrder(MainWindow& window, QTabWidget* tabs)
{
    const QStringList expected{
        "Начать аудит", "Остановить", "Экспорт JSON", "Сравнить с прошлым отчётом", "SNMPv3"};
    QStringList buttons;
    QWidget* current = window.nextInFocusChain();
    while (current != &window && current != tabs)
    {
        QPushButton* button = qobject_cast<QPushButton*>(current);
        if (button && expected.contains(button->text()))
            buttons.append(button->text());
        current = current->nextInFocusChain();
    }
    assert(current == tabs && buttons == expected);
}

static QPushButton* buttonByText(QWidget* page, const QString& text)
{
    for (auto* button : page->findChildren<QPushButton*>())
        if (button->text() == text)
            return button;
    assert(false);
    return nullptr;
}

static QString chooseExample(QWidget* page, const QString& label, const QString& filename)
{
    const auto path = QFileInfo(filename).isAbsolute()
                          ? filename
                          : QApplication::applicationDirPath() + "/../data/" + filename;
    assert(QFileInfo::exists(path));
    QTimer::singleShot(0,
                       [path]
                       {
                           auto* dialog = qobject_cast<QFileDialog*>(QApplication::activeModalWidget());
                           assert(dialog);
                           dialog->selectFile(path);
                           static_cast<QDialog*>(dialog)->accept();
                       });
    buttonByText(page, label)->click();
    return path;
}

static void testPolicyTab(QTabWidget* tabs)
{
    const QStringList titles{"Устройства",
                             "Наблюдаемые связи",
                             "Порты и баннеры",
                             "Находки и корреляция",
                             "Изменения между аудитами"};
    assert(tabs->count() == titles.size());
    for (int i = 0; i < tabs->count(); ++i)
        assert(tabs->tabText(i) == titles[i]);

    auto* workspace = qobject_cast<QTabWidget*>(tabs->window()->findChild<QTabWidget*>());
    assert(workspace && workspace->count() == 3 && workspace->tabText(1) == "Защищённость" &&
           workspace->tabText(2) == "Сверка CVE");
    QWidget* policy = workspace->widget(1);
    assert(!policy->findChild<QTableWidget*>());
    workspace->setCurrentIndex(1);
    QTableWidget* table = policy->findChild<QTableWidget*>();
    assert(table && table->rowCount() == 9 && table->columnCount() == 4);
    workspace->setCurrentIndex(0);
    workspace->setCurrentIndex(1);
    assert(policy->findChildren<QTableWidget*>().size() == 1);
    assert(policy->findChild<QTableWidget*>() == table);
    assert(policy->findChild<QPlainTextEdit*>()->toPlainText().contains("Рекомендация"));
    const auto defaultText = table->item(1, 2)->text();
    chooseExample(policy, "Загрузить JSON…", "policy-example.json");
    assert(table->item(1, 2)->text() != defaultText);
    buttonByText(policy, "Стандартная политика")->click();
    assert(table->item(1, 2)->text() == defaultText);
    QTemporaryDir directory;
    const auto saved = directory.filePath("custom.json");
    QTimer::singleShot(
        0,
        [&]
        {
            auto* dialog = QApplication::activeModalWidget();
            auto* editor = dialog->findChild<QPlainTextEdit*>();
            auto* apply = buttonByText(dialog, "Применить");
            editor->setPlainText("{}");
            assert(!apply->isEnabled());
            buttonByText(dialog, "Пример")->click();
            assert(apply->isEnabled());
            QTimer::singleShot(0,
                               [&]
                               {
                                   auto* file = qobject_cast<QFileDialog*>(QApplication::activeModalWidget());
                                   assert(file);
                                   file->selectFile(saved);
                                   static_cast<QDialog*>(file)->accept();
                               });
            buttonByText(dialog, "Сохранить как…")->click();
            QFile file(saved);
            assert(file.open(QIODevice::ReadOnly) && file.readAll() == editor->toPlainText().toUtf8());
            apply->click();
        });
    buttonByText(policy, "Редактор JSON")->click();
    assert(table->rowCount() == 5 && table->columnCount() == 4);
    assert(table->item(3, 2)->text() == "Критический");
    table->setCurrentCell(4, 0);
    buttonByText(policy, "Стандартная политика")->click();
    assert(table->rowCount() == 9 && table->columnCount() == 4);
    chooseExample(policy, "Загрузить JSON…", saved);
    assert(table->rowCount() == 5);
    chooseExample(policy, "Загрузить JSON…", "policy-local.json");
    assert(buttonByText(policy, "Проверить сеть")->isHidden());
    buttonByText(policy, "Проверить этот ПК")->click();
    assert(buttonByText(policy, "Сохранить отчёт")->isEnabled());
    assert(policy->findChild<QPlainTextEdit*>()->toPlainText().contains("UDP/53"));
    workspace->setCurrentIndex(2);
    auto* page = workspace->widget(2);
    assert(page->findChild<QTableWidget*>()->columnCount() == 3);
    auto* field = page->findChild<QLineEdit*>();
    field->setText("cpe:2.3:a:example:device:1.2:*:*:*:*:*:*:*");
    auto* check = page->findChild<QPushButton*>("auditStart");
    assert(!check->isEnabled());
    QFile catalog(chooseExample(page, "Открыть каталог JSON…", "cve-demo.json"));
    assert(catalog.open(QIODevice::ReadOnly));
    const auto first = QJsonDocument::fromJson(catalog.readAll()).array().first().toObject();
    field->setText(first["cpe"].toString());
    assert(check->isEnabled());
    check->click();
    auto* matches = page->findChild<QTableWidget*>();
    assert(matches->rowCount() == 1 && matches->item(0, 0)->text() == first["cve"].toString());
    field->clear();
    assert(matches->rowCount() == 0 && !check->isEnabled());
    workspace->setCurrentIndex(0);
}

static void testInventory()
{
    AuditEngine engine;
    ResultTabs tabs(nullptr, engine);
    AuditSnapshot snapshot;
    Device device;
    device.ip = "192.0.2.10";
    device.name = "printer";
    device.ports[80] = {80, "открыт", "HTTP"};
    snapshot.devices.push_back(device);
    Neighbor neighbor;
    neighbor.protocol = "LLDP";
    neighbor.chassis = "switch";
    snapshot.neighbors.push_back(neighbor);
    snapshot.findings.push_back({device.ip, "Информация", "Проверка", "HTTP"});
    tabs.refresh(snapshot);

    QTableWidget* table = tabs.widget(0)->findChild<QTableWidget*>();
    QPlainTextEdit* card = tabs.widget(0)->findChild<QPlainTextEdit*>();
    assert(table && card && table->rowCount() == 1);
    assert(table->item(0, 6)->text() == "80");
    QTableWidget* neighbors = tabs.widget(1)->findChild<QTableWidget*>();
    assert(neighbors && neighbors->item(0, 1)->text() == "switch");
    QTableWidget* ports = qobject_cast<QTableWidget*>(tabs.widget(2));
    assert(ports && ports->item(0, 3)->text() == "HTTP");
    assert(!(ports->item(0, 3)->flags() & Qt::ItemIsEditable));
    QTableWidget* findings = qobject_cast<QTableWidget*>(tabs.widget(3));
    assert(findings && findings->item(0, 2)->text() == "Проверка");
    table->setCurrentCell(0, 0);
    tabs.refresh(snapshot);
    assert(tabs.selectedAddress() == "192.0.2.10");
    assert(card->toPlainText().contains("Проверка"));
    tabs.refresh(AuditSnapshot{});
    assert(tabs.selectedAddress().isEmpty() && card->toPlainText().isEmpty());

    tabs.showAuditChanges(QJsonArray{QJsonObject{{"ip", "192.0.2.10"}, {"event", "Изменилось имя"}}});
    assert(tabs.currentIndex() == 4);
    QTableWidget* changes = qobject_cast<QTableWidget*>(tabs.currentWidget());
    assert(changes && changes->item(0, 1)->text() == "Изменилось имя");
}

int main(int argc, char* argv[])
{
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    app.setStyle("Fusion");
    MainWindow window(app.arguments());
    window.show();
    app.processEvents();
    QTabWidget* tabs = qobject_cast<QTabWidget*>(window.centralWidget())->widget(0)->findChild<QTabWidget*>();
    assert(tabs);
    testActionOrder(window, tabs);
    testPolicyTab(tabs);
    testInventory();
    cout << "UI tests passed\n";
}
