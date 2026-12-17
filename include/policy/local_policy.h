#pragma once

#include <QMap>
#include <QSet>
#include <QString>
#include <optional>

using namespace std;

struct LocalResult
{
    optional<bool> value;
    QString detail;
};

struct LocalEvidence
{
    QMap<QString, LocalResult> results;
    QString host, time;
};

QString localLabel(const QString& key);
QStringList localHelp();
LocalEvidence collectLocal(const QSet<QString>& inputs, const QString& root = "/proc");
