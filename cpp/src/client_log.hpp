#pragma once
// Журнал клиента: кольцо строк в памяти, файл с ротацией, метки UTC.
// Метки пишутся в UTC, потому что на время подключения клиент меняет часовой
// пояс ПК; местное время считается при показе (utcStampToLocal).
#include "client_types.hpp"

QString activeLogPath();
qint64 activeLogMax();
QString utcStampNow();
QString utcStampToLocal(const QString& line);
QString utcShortStampToLocal(const QString& stamp);

// Записать строку в журнал: кольцо в State и файл activeLogPath().
void logm(const QString& m);

// Журнал до создания State (сторож прокси, снимки) — пишет только в файл.
void proxyLog(const QString& m);
void maskLog(const QString& m);
