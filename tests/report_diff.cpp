#include "reports/report.h"
#include <cassert>
#include <iostream>

using namespace std;

static void testReportFormat()
{
    AuditSnapshot snapshot;
    snapshot.config.cidr = "192.168.0.0/16";
    snapshot.effective_cidr = "192.168.0.0/24";
    snapshot.config.ports = {80};
    Device device;
    device.ip = "192.168.0.10";
    device.observed_names["DHCP"] = "printer";
    device.ports[80] = {80, "открыт", "HTTP/1.1"};
    snapshot.devices.push_back(device);
    snapshot.findings.push_back({device.ip, "Информация", "Проверка", "HTTP"});
    const QJsonObject report = report_object(snapshot);
    assert(report.value("schema_version").toInt() == 1);
    const QJsonObject config = report.value("config").toObject();
    assert(config.value("cidr") == "192.168.0.0/16");
    assert(config.value("effective_cidr") == "192.168.0.0/24");
    assert(config.value("ports").toArray() == QJsonArray{80});
    const QJsonObject item = report.value("devices").toArray().first().toObject();
    assert(item.value("observed_names").toObject().value("DHCP") == "printer");
    const QJsonObject port = item.value("ports").toArray().first().toObject();
    assert(port.value("port").toInt() == 80 && port.value("banner") == "HTTP/1.1");
    assert(report.value("findings").toArray().first().toObject().value("evidence") == "HTTP");
    assert(compare_reports(report, report).isEmpty());

    QJsonObject previous;
    previous["config"] = QJsonObject{{"cidr", "192.168.0.4/24"}};
    assert(sameAuditScope(previous, report));
    previous["config"] = QJsonObject{{"cidr", "192.168.0.0/16"}};
    assert(!sameAuditScope(previous, report));
    assert(!sameAuditScope(QJsonObject(), report));
}

int main()
{
    testReportFormat();
    QJsonObject old_device{{"ip", "192.168.0.1"},
                           {"name", "router"},
                           {"ports", QJsonArray{QJsonObject{{"port", 80}, {"state", "открыт"}}}}};
    QJsonObject new_device{{"ip", "192.168.0.1"},
                           {"name", "router"},
                           {"ports", QJsonArray{QJsonObject{{"port", 443}, {"state", "открыт"}}}}};
    QJsonObject old_report{{"devices", QJsonArray{old_device}}};
    QJsonObject new_report{{"devices", QJsonArray{new_device}}};
    QJsonArray changes = compare_reports(old_report, new_report);
    assert(changes.size() == 2);
    assert(changes[0].toObject().value("event").toString() == "Новый открытый порт");
    assert(changes[1].toObject().value("event").toString() == "Порт не подтверждён");
    const QJsonArray catalog{QJsonObject{
        {"cpe", "cpe:2.3:a:example:device:1.2:*:*:*:*:*:*:*"}, {"cve", "CVE-2099-1000"}, {"cvss", 8.1}}};
    assert(advisory_matches(catalog, "cpe:2.3:a:example:device:1.2:*:*:*:*:*:*:*").size() == 1);
    assert(advisory_matches(catalog, "cpe:2.3:a:example:device:1.20:*:*:*:*:*:*:*").isEmpty());
    cout << "report diff tests passed\n";
}
