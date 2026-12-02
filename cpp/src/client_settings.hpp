#pragma once
// Настройки и состояние клиента: settings.json, config.json (серверы и
// цепочки), каталог данных. Разбор JSON — через mpx::J (json.hpp).
#include "client_types.hpp"

// Каталог данных клиента: %APPDATA%/myproxy.
QString dataDir();

// Файлы настроек могут быть сохранены редактором с BOM — разборщик JSON
// такой префикс не понимает.
QByteArray withoutBom(QByteArray raw);

struct AppSettings {
    bool autostart = false;
    bool connectOnStart = false;
    bool allowBypass = true;
    bool allowBypassSet = false;
    int reannounce = 60;
    bool reannounceSet = false;
    QString pingHost = "1.1.1.1";
    QString timeProfile = "native";
    bool maskLocale = true;
    bool maskBrowsers = true;
    bool maskEnv = true;
    QString logPath;
    qint64 logMaxBytes = 1024 * 1024;
};

extern AppSettings GSettings;
extern std::mutex settingsMu;

QString settingsPath();
void loadAppSettings();
void saveAppSettings();

// Хелперы разбора/записи config.json.
QStringList jstrings(const mpx::J* v);
QStringList jlines(const mpx::J* v);
mpx::J jlist(const QStringList& xs);

// config.json: серверы, цепочки, id, настройки сети.
void save_state();
void load_state();

// «Перезапускать клиент при сбое» (config.json, по умолчанию включено).
bool restartOnCrash();
void setRestartOnCrash(bool on);

// То же, но чтением файла: сторож прокси работает без State и настроек.
bool restartOnCrashFromConfig();

ServerInfo server_from_text(const QString& text);
void upsert_server(ServerInfo info);
