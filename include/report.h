#pragma once

#include "application_helpers.h"
#include "audit.h"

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
QJsonArray compare_reports(const QJsonObject& previous, const QJsonObject& current);
QStringList advisory_matches(const QJsonArray& database, const QString& cpe);
