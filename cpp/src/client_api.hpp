#pragma once
// Локальный API клиента: HTTP-сервер на 127.0.0.1 для внешних программ
// (панель, скрипты) — состояние, подключение, импорт серверов. Доступ по
// ключу из client-api.key; listener поднимает startLocalApi().
#include "client_types.hpp"

// Нормализация строки правила обхода (программа/домен/адрес).
QString ruleToken(const QString& raw);
// Непустые строки из редактора правил.
QStringList textLines(QPlainTextEdit* e);

QString clientApiKey();
// JSON-снимок состояния для /v1/state.
QString stateJson();
ServerInfo info_from_json(const mpx::J& s);
// Разобрать текст (config.json, список серверов, ссылка) и добавить серверы.
int importLoose(const QString& text, QString& why);

void startLocalApi();
