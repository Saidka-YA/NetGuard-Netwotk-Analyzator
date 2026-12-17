#pragma once

#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>

inline bool saveJsonBytes(const QString& path, const QByteArray& data)
{
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly))
        return false;

    return file.write(data) == data.size() && file.commit();
}

inline bool saveJsonReport(const QString& path, const QJsonObject& report)
{
    return saveJsonBytes(path, QJsonDocument(report).toJson());
}
