#include "ui/main_window.h"
#include <QApplication>
#include <cassert>
#include <iostream>

using namespace std;

static void testActionOrder(MainWindow& window, QTabWidget* tabs)
{
    const QStringList expected{
        "Начать аудит", "Остановить", "Экспорт JSON", "Сравнить с прошлым отчётом", "SNMPv3", "Сверка CVE"};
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

static void testPolicyTab(QTabWidget* tabs)
{
    const QStringList titles{"Устройства",
                             "Наблюдаемые связи",
                             "Порты и баннеры",
                             "Находки и корреляция",
                             "Изменения между аудитами",
                             "Защищённость"};
    assert(tabs->count() == titles.size());
    for (int i = 0; i < tabs->count(); ++i)
        assert(tabs->tabText(i) == titles[i]);

    QWidget* policy = tabs->widget(5);
    assert(!policy->findChild<QTableWidget*>());
    tabs->setCurrentIndex(5);
    QTableWidget* table = policy->findChild<QTableWidget*>();
    assert(table && table->rowCount() == 4 && table->columnCount() == 3);
    tabs->setCurrentIndex(0);
    tabs->setCurrentIndex(5);
    assert(policy->findChildren<QTableWidget*>().size() == 1);
    assert(policy->findChild<QTableWidget*>() == table);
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
    snapshot.findings.push_back({device.ip, "Информация", "Проверка", "HTTP"});
    tabs.refresh(snapshot);

    QTableWidget* table = tabs.widget(0)->findChild<QTableWidget*>();
    QPlainTextEdit* card = tabs.widget(0)->findChild<QPlainTextEdit*>();
    assert(table && card && table->rowCount() == 1);
    assert(table->item(0, 6)->text() == "80");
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
    QApplication app(argc, argv);
    app.setStyle("Fusion");
    MainWindow window(app.arguments());
    window.show();
    app.processEvents();
    QTabWidget* tabs = window.findChild<QTabWidget*>();
    assert(tabs);
    testActionOrder(window, tabs);
    testPolicyTab(tabs);
    testInventory();
    cout << "UI tests passed\n";
}
