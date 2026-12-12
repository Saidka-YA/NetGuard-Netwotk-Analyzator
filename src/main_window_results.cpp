#include "main_window.h"

void MainWindow::buildResultTabs()
{
    tabs_ = new QTabWidget(this);
    devicesTable_ = createTable({"IP", "MAC", "Имя", "ARP", "TCP-ответ", "LLDP/CDP", "Открытые порты"});
    portsTable_ = createTable({"IP", "TCP-порт", "Состояние", "Баннер или первый ответ"});
    neighborsTable_ = createTable({"Протокол",
                                   "Устройство",
                                   "Удалённый порт",
                                   "Описание / модель",
                                   "Управляющий IP",
                                   "Версия из объявления",
                                   "MAC отправителя"});
    findingsTable_ = createTable({"IP", "Уровень", "Находка", "Основание"});
    changesTable_ = createTable({"IP", "Изменение", "Пояснение"});

    devicesTable_->setColumnWidth(0, 125);
    devicesTable_->setColumnWidth(1, 155);
    devicesTable_->setColumnWidth(2, 145);
    devicesTable_->setColumnWidth(3, 165);
    devicesTable_->setColumnWidth(4, 105);
    devicesTable_->setColumnWidth(5, 100);
    portsTable_->setColumnWidth(0, 135);
    portsTable_->setColumnWidth(1, 115);
    portsTable_->setColumnWidth(2, 140);
    findingsTable_->setColumnWidth(0, 135);
    findingsTable_->setColumnWidth(1, 115);
    findingsTable_->setColumnWidth(2, 250);
    buildInventoryTab();
    buildNeighborTab();
    tabs_->addTab(portsTable_, "Порты и баннеры");
    tabs_->addTab(findingsTable_, "Находки и корреляция");
    tabs_->addTab(changesTable_, "Изменения между аудитами");
}

void MainWindow::buildInventoryTab()
{
    auto* inventory = new QWidget(tabs_);
    auto* layout = new QVBoxLayout(inventory);
    deviceCard_ = new QPlainTextEdit(inventory);
    deviceCard_->setReadOnly(true);
    deviceCard_->setMaximumHeight(190);
    deviceCard_->setPlaceholderText("Выберите устройство, чтобы увидеть источники данных и находки.");
    layout->addWidget(devicesTable_, 1);
    layout->addWidget(deviceCard_);
    tabs_->addTab(inventory, "Устройства");
}

void MainWindow::buildNeighborTab()
{
    auto* page = new QWidget(tabs_);
    auto* layout = new QVBoxLayout(page);
    auto* hint = new QLabel("Каждая строка — объявление соседа, полученное через выбранный интерфейс.", page);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    layout->addWidget(neighborsTable_);
    tabs_->addTab(page, "Наблюдаемые связи");
}

void MainWindow::refreshUi()
{
    const AuditSnapshot snapshot = engine_.snapshot();
    refreshStatus(snapshot);
    updateCaptureNote(snapshot);
    refreshDeviceTable(snapshot);
    refreshPortTable(snapshot);
    refreshNeighborTable(snapshot);
    refreshFindingTable(snapshot);
    updateDeviceCard(snapshot);
}

void MainWindow::refreshStatus(const AuditSnapshot& snapshot)
{
    const bool authorizing = permissionProcess_->state() != QProcess::NotRunning;
    startButton_->setEnabled(!snapshot.running && !authorizing && updateScopePreview());
    stopButton_->setEnabled(snapshot.running);
    interfaceBox_->setEnabled(!snapshot.running && !authorizing);
    cidrInput_->setEnabled(!snapshot.running);
    portsInput_->setEnabled(!snapshot.running);
    durationInput_->setEnabled(!snapshot.running);
    icmpCheck_->setEnabled(!snapshot.running);
    savePcapCheck_->setEnabled(captureAvailable_ && !snapshot.running);
    enableCaptureButton_->setEnabled(!snapshot.running && !authorizing);

    summaryLabel_->setText(qs(snapshot.status) +
                           QString("  |  Проверено адресов: %1/%2  |  Устройств: %3  |  Находок: %4")
                               .arg(snapshot.scanned)
                               .arg(snapshot.total)
                               .arg(snapshot.devices.size())
                               .arg(snapshot.findings.size()));
    progressBar_->setVisible(snapshot.running || snapshot.total > 0);
    progressBar_->setRange(0, 1000);
    progressBar_->setValue(snapshot.total ? int(snapshot.scanned * 1000 / snapshot.total) : 0);
}

void MainWindow::updateCaptureNote(const AuditSnapshot& snapshot)
{
    if (!snapshot.capture_message.empty())
        captureNote_->setText(qs(snapshot.capture_message));
    else if (!snapshot.running && snapshot.total > 0 && snapshot.passive_enabled &&
             snapshot.neighbors.empty())
        captureNote_->setText("Захват работал, но объявлений LLDP/CDP на этом интерфейсе не было видно. "
                              "Это не ошибка сканирования.");
    else
        captureNote_->clear();
}

void MainWindow::refreshDeviceTable(const AuditSnapshot& snapshot)
{
    devicesTable_->setRowCount(int(snapshot.devices.size()));
    for (int row = 0; row < int(snapshot.devices.size()); ++row)
    {
        const Device& device = snapshot.devices[size_t(row)];
        cell(devicesTable_, row, 0, qs(device.ip));
        cell(devicesTable_, row, 1, qs(device.mac));
        cell(devicesTable_, row, 2, qs(device.name));
        cell(devicesTable_, row, 3, arpSources(device));
        cell(devicesTable_, row, 4, device.active_reply ? "Да" : "Нет");
        cell(devicesTable_, row, 5, device.lldp_seen ? "LLDP" : device.cdp_seen ? "CDP" : "—");
        cell(devicesTable_, row, 6, openPorts(device));
    }
}

QString MainWindow::arpSources(const Device& device) const
{
    QStringList sources;
    if (device.arp_probe_reply)
        sources << "Ответ на запрос";
    if (device.passive_arp_seen)
        sources << "Фоновый ARP";
    if (device.arp_seen && sources.isEmpty())
        sources << "Наблюдался";
    return sources.isEmpty() ? "—" : sources.join("; ");
}

QString MainWindow::openPorts(const Device& device) const
{
    QStringList ports;
    for (const auto& [number, result] : device.ports)
        if (result.state == "открыт")
            ports << QString::number(number);
    return ports.isEmpty() ? "—" : ports.join("; ");
}

void MainWindow::refreshPortTable(const AuditSnapshot& snapshot)
{
    int rows = 0;
    for (const Device& device : snapshot.devices)
        rows += int(device.ports.size());
    portsTable_->setRowCount(rows);

    int row = 0;
    for (const Device& device : snapshot.devices)
    {
        for (const auto& [number, result] : device.ports)
        {
            cell(portsTable_, row, 0, qs(device.ip));
            cell(portsTable_, row, 1, QString::number(number));
            cell(portsTable_, row, 2, qs(result.state));
            cell(portsTable_, row, 3, qs(result.banner));
            ++row;
        }
    }
}

void MainWindow::refreshNeighborTable(const AuditSnapshot& snapshot)
{
    neighborsTable_->setRowCount(int(snapshot.neighbors.size()));
    for (int row = 0; row < int(snapshot.neighbors.size()); ++row)
    {
        const Neighbor& neighbor = snapshot.neighbors[size_t(row)];
        cell(neighborsTable_, row, 0, qs(neighbor.protocol));
        cell(neighborsTable_, row, 1, qs(neighbor.name.empty() ? neighbor.chassis : neighbor.name));
        cell(neighborsTable_, row, 2, qs(neighbor.port));
        cell(neighborsTable_, row, 3, qs(neighbor.platform));
        cell(neighborsTable_, row, 4, qs(neighbor.management_ip));
        cell(neighborsTable_, row, 5, qs(neighbor.software));
        cell(neighborsTable_, row, 6, qs(neighbor.source_mac));
    }
}

void MainWindow::refreshFindingTable(const AuditSnapshot& snapshot)
{
    findingsTable_->setRowCount(int(snapshot.findings.size()));
    for (int row = 0; row < int(snapshot.findings.size()); ++row)
    {
        const Finding& finding = snapshot.findings[size_t(row)];
        cell(findingsTable_, row, 0, qs(finding.ip));
        cell(findingsTable_, row, 1, qs(finding.severity));
        cell(findingsTable_, row, 2, qs(finding.title));
        cell(findingsTable_, row, 3, qs(finding.evidence));
        colorFindingSeverity(row, finding.severity);
    }
}

void MainWindow::colorFindingSeverity(int row, const string& severity)
{
    auto* item = findingsTable_->item(row, 1);
    if (!item)
        return;
    if (severity == "Высокий")
        item->setBackground(QColor("#603139"));
    else if (severity == "Средний")
        item->setBackground(QColor("#574323"));
}
