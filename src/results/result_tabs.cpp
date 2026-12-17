#include "results/result_tabs.h"

ResultTabs::ResultTabs(QWidget* parent, const AuditEngine& engine) : QTabWidget(parent)
{
    inventory_ = new DeviceInventory(this, engine);
    portsTable_ = TableFactory::create(
        this, {"IP", "TCP-порт", "Состояние", "Баннер или первый ответ"}, {180, 115, 230, 510});
    findingsTable_ =
        TableFactory::create(this, {"IP", "Уровень", "Находка", "Основание"}, {135, 115, 250, 550});
    changesTable_ = TableFactory::create(this, {"IP", "Изменение", "Пояснение"}, {180, 255, 710});

    addTab(inventory_, "Устройства");
    buildNeighborTab();
    addTab(portsTable_, "Порты и баннеры");
    addTab(findingsTable_, "Находки и корреляция");
    addTab(changesTable_, "Изменения между аудитами");
}

void ResultTabs::buildNeighborTab()
{
    neighborsTable_ = TableFactory::create(this,
                                           {"Протокол",
                                            "Устройство",
                                            "Удалённый порт",
                                            "Описание / модель",
                                            "Управляющий IP",
                                            "Версия из объявления",
                                            "MAC отправителя"},
                                           {});
    neighborsTable_->horizontalHeader()->setDefaultSectionSize(210);
    QWidget* page = new QWidget(this);
    QVBoxLayout* layout = new QVBoxLayout(page);
    QLabel* hint =
        new QLabel("Каждая строка — объявление соседа, полученное через выбранный интерфейс.", page);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    layout->addWidget(neighborsTable_);
    addTab(page, "Наблюдаемые связи");
}

void ResultTabs::showAuditChanges(const QJsonArray& changes)
{
    changesTable_->setRowCount(changes.size());
    for (int row = 0; row < changes.size(); ++row)
    {
        const QJsonObject change = changes[row].toObject();
        setTableRow(changesTable_,
                    row,
                    {change.value("ip").toString(),
                     change.value("event").toString(),
                     change.value("detail").toString()});
    }
    setCurrentWidget(changesTable_);
}

QString ResultTabs::selectedAddress() const
{
    return inventory_->selectedAddress();
}
