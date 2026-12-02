#pragma once
// Системный прокси Windows: снимок прежнего состояния реестра, установка
// нашего прокси, восстановление и сторож, который возвращает реестр после
// аварийного завершения клиента.
#include "client_types.hpp"

// Прежнее состояние системного прокси. Храним ровно те значения, которые
// меняем, в том числе отдельно — были ли они вообще в реестре.
struct ProxyState {
    bool enable = false;
    QString server, override_, autoconfig;
    bool overridePresent = false;
    bool autoconfigPresent = false;
    int owner = 0;  // pid процесса, который взял прокси; 0 — старый формат
};

// Слушает ли наш локальный прокси (его поднимает ProxyThread в client_flows).
extern std::atomic<bool> g_localProxyListening;

QString proxyBackupPath();
bool proxyIsOurs(const QString& server);
bool readSystemProxy(ProxyState& st);
bool writeSystemProxy(const ProxyState& st);
bool loadProxySnapshot(ProxyState& st);
bool saveProxySnapshot(const ProxyState& st);
bool snapshotOwnedByLiveOther(const ProxyState& st, unsigned long selfPid);

// Смена сети: сбросить состояние и переобъявить цепочки.
void noteNetworkChange();
void watchNetwork();
void ensureProxyGuard();

// Включение/выключение захвата системного прокси.
bool installCaptureProxy();
bool restoreSystemProxy(bool removeBackup = true);
void repairCaptureProxy();
void releaseCaptureProxy();
bool dropOurProxyIfAny();
bool localProxyListening();

// Сторож: дождаться исчезновения основного процесса и вернуть прокси.
// restartArgs — аргументы GUI, с которыми его надо поднять после аварии;
// canRestart — окно ли это (консольный режим не перезапускается).
int proxyGuard(unsigned long pid, const QStringList& restartArgs, bool canRestart);

// Запомнить аргументы запуска GUI: сторож передаёт их перезапускаемому клиенту.
// Консольный режим (--console) не вызывает: его перезапускать не нужно.
void setRestartArgs(int argc, char** argv);

// Штатный выход: поставить флаг, чтобы сторож не принял его за аварию.
void markCleanExit();
