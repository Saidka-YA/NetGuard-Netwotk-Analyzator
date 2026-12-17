#pragma once

#include "audit/audit.h"
#include "ui/application_helpers.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QMap>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>
#include <arpa/inet.h>
#include <cstdint>

QJsonObject report_object(const AuditSnapshot& snapshot);
bool sameAuditScope(const QJsonObject& previous, const QJsonObject& current);
QJsonArray compare_reports(const QJsonObject& previous, const QJsonObject& current);
struct Advisory
{
    QString id, score, source;
};
bool validCveId(const QString& id);
QList<Advisory> advisory_matches(const QJsonArray& database, const QString& cpe);
