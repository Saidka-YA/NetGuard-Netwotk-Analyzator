#include "../include/report.h"
#include <cassert>
#include <iostream>
using namespace std;

int main() {
    QJsonObject old_device{{"ip","192.168.0.1"},{"name","router"},
                           {"ports",QJsonArray{QJsonObject{{"port",80},{"state","открыт"}}}}};
    QJsonObject new_device{{"ip","192.168.0.1"},{"name","router"},
                           {"ports",QJsonArray{QJsonObject{{"port",443},{"state","открыт"}}}}};
    QJsonObject old_report{{"devices",QJsonArray{old_device}}};
    QJsonObject new_report{{"devices",QJsonArray{new_device}}};
    QJsonArray changes = compare_reports(old_report,new_report);
    assert(changes.size()==2);
    assert(changes[0].toObject().value("event").toString()=="Новый открытый порт");
    assert(changes[1].toObject().value("event").toString()=="Порт не подтверждён");
    const QJsonArray catalog{QJsonObject{{"cpe", "cpe:2.3:a:example:device:1.2:*:*:*:*:*:*:*"},
        {"cve", "CVE-2099-1000"}, {"cvss", 8.1}}};
    assert(advisory_matches(catalog, "cpe:2.3:a:example:device:1.2:*:*:*:*:*:*:*").size() == 1);
    assert(advisory_matches(catalog, "cpe:2.3:a:example:device:1.20:*:*:*:*:*:*:*").isEmpty());
    cout << "report diff tests passed\n";
}
