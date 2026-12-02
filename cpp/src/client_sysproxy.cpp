#include "client_common.hpp"
#include "client_sysproxy.hpp"
#include "client_log.hpp"
#include "client_settings.hpp"
#include "client_chains.hpp"
#include "client_mask.hpp"

#ifdef _WIN32
void restoreSavedTime();
void ensureProxyGuard();

// --- аварийный перезапуск клиента ----------------------------------------
// GUI и служба TUN связаны каналом: смерть процесса GUI рвёт канал (WSA 10054),
// служба гасит режим и откатывает сеть. Сторож возвращает прокси, а если смерть
// была аварийной — поднимает клиент заново с прежними аргументами (включая
// --tun-on), чтобы туннель вернулся без участия пользователя.
// Причина обрыва и замер — docs/журнал/crash-loop.md.

static const int kMaxRestartAttempts = 3;     // попыток подряд
static const qint64 kRestartWindowSec = 600;  // окно, за которое они считаются
static const int kRestartDelayMs = 2500;      // пауза перед запуском

QString cleanExitFlagPath() { return dataDir() + "/clean-exit.flag"; }
QString restartAttemptsPath() { return dataDir() + "/restart-attempts.txt"; }

// Аргументы GUI для перезапуска. Parse argv делает desktop.cpp, дальше они
// живут здесь, пока ensureProxyGuard не передаст их сторожу.
static QStringList g_guardArgs;
// Перезапускать ли этот запуск вовсе. Ставится только окном: консольный режим
// (--console) и восстановление по снимку сторож не перезапускает.
static bool g_restartAllowed = false;

void setRestartArgs(int argc, char** argv) {
    g_guardArgs.clear();
    for (int i = 1; i < argc; i++) g_guardArgs << QString::fromLocal8Bit(argv[i]);
    // Окно без аргументов (двойной щелчок по ярлыку) — тоже окно, его
    // перезапускать нужно, поэтому признак передаётся отдельно от списка args.
    g_restartAllowed = true;
    // Новый запуск начинается с чистого листа: флаг от прошлого выхода сюда
    // относиться не может, иначе он подавил бы перезапуск после аварии.
    QFile::remove(cleanExitFlagPath());
}

// Штатный выход: флаг пишется в aboutToQuit раньше остальной уборки. Сторож по
// нему отличает «пользователь закрыл приложение» от аварийной смерти процесса.
void markCleanExit() {
    QDir().mkpath(dataDir());
    QFile f(cleanExitFlagPath());
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write("clean\n");
    // Попытки считаются только подряд: после штатного выхода счётчик не нужен.
    QFile::remove(restartAttemptsPath());
}

// Прочитать и снять флаг: он относится ровно к одному завершению процесса.
static bool takeCleanExitFlag() {
    if (!QFile::exists(cleanExitFlagPath())) return false;
    QFile::remove(cleanExitFlagPath());
    return true;
}

// Сколько перезапусков уже было за окно. Метки лежат в файле: каждый
// перезапуск — это новый процесс, память сторожа между ними не переживает.
static int recentRestartAttempts() {
    QFile f(restartAttemptsPath());
    if (!f.open(QIODevice::ReadOnly)) return 0;
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    int n = 0;
    for (const QString& line : QString::fromUtf8(f.readAll()).split('\n')) {
        bool ok = false;
        const qint64 t = line.trimmed().toLongLong(&ok);
        if (ok && now - t >= 0 && now - t < kRestartWindowSec) n++;
    }
    return n;
}

static void addRestartAttempt() {
    QDir().mkpath(dataDir());
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    QStringList keep;
    QFile in(restartAttemptsPath());
    if (in.open(QIODevice::ReadOnly)) {
        for (const QString& line : QString::fromUtf8(in.readAll()).split('\n')) {
            const QString s = line.trimmed();
            bool ok = false;
            const qint64 t = s.toLongLong(&ok);
            if (ok && now - t >= 0 && now - t < kRestartWindowSec) keep << QString::number(t);
        }
        in.close();
    }
    keep << QString::number(now);
    QFile out(restartAttemptsPath());
    if (out.open(QIODevice::WriteOnly | QIODevice::Truncate))
        out.write(keep.join('\n').toUtf8() + '\n');
}

// Работает ли уже окно клиента (кроме этого сторожа). Если пользователь успел
// запустить приложение сам, второй экземпляр не нужен.
static bool otherClientAlive(unsigned long selfPid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(snap, &pe)) {
        do {
            if ((unsigned long)pe.th32ProcessID == selfPid) continue;
            if (QString::fromWCharArray(pe.szExeFile).compare("myproxy.exe", Qt::CaseInsensitive) != 0) continue;
            found = true;
            break;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static const wchar_t* kInetSettings = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

QString proxyBackupPath() { return dataDir() + "/proxy-backup.txt"; }

QString regString(HKEY key, const wchar_t* name) {
    wchar_t buf[2048] = {};
    DWORD n = sizeof(buf), typ = 0;
    if (RegQueryValueExW(key, name, nullptr, &typ, (BYTE*)buf, &n) != ERROR_SUCCESS) return {};
    if (typ != REG_SZ && typ != REG_EXPAND_SZ) return {};
    return QString::fromWCharArray(buf);
}

bool regValuePresent(HKEY key, const wchar_t* name) {
    DWORD n = 0, typ = 0;
    return RegQueryValueExW(key, name, nullptr, &typ, nullptr, &n) == ERROR_SUCCESS;
}

bool proxyIsOurs(const QString& server) {
    return server.contains("127.0.0.1:1080");
}

// Прежнее состояние системного прокси. Храним ровно те значения, которые
// меняем, в том числе отдельно — были ли они вообще в реестре.

bool readSystemProxy(ProxyState& st) {
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kInetSettings, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    st = ProxyState();
    DWORD en = 0, n = sizeof(en), typ = 0;
    if (RegQueryValueExW(key, L"ProxyEnable", nullptr, &typ, (BYTE*)&en, &n) == ERROR_SUCCESS && typ == REG_DWORD)
        st.enable = en != 0;
    st.server = regString(key, L"ProxyServer");
    st.override_ = regString(key, L"ProxyOverride");
    st.autoconfig = regString(key, L"AutoConfigURL");
    st.overridePresent = regValuePresent(key, L"ProxyOverride");
    st.autoconfigPresent = regValuePresent(key, L"AutoConfigURL");
    RegCloseKey(key);
    return true;
}

void publishProxy() {
    InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
    InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
}

bool writeSystemProxy(const ProxyState& st) {
    HKEY key;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, kInetSettings, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &key);
    if (rc != ERROR_SUCCESS) {
        proxyLog(QString("Прокси: ключ реестра не открылся, код %1.").arg((int)rc));
        return false;
    }
    auto note = [&](const wchar_t* what, LONG r) {
        if (r != ERROR_SUCCESS)
            proxyLog(QString("Прокси: %1 не записался, код %2.").arg(QString::fromWCharArray(what)).arg((int)r));
        return r == ERROR_SUCCESS;
    };
    DWORD en = st.enable ? 1 : 0;
    bool ok = note(L"ProxyEnable", RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD, (BYTE*)&en, sizeof(en)));
    auto put = [&](const wchar_t* name, const QString& v) {
        std::wstring w = v.toStdWString();
        return note(name, RegSetValueExW(key, name, 0, REG_SZ, (BYTE*)w.c_str(), DWORD((w.size() + 1) * 2)));
    };
    auto putOrDrop = [&](const wchar_t* name, bool present, const QString& v) {
        if (present) return put(name, v);
        LONG rc2 = RegDeleteValueW(key, name);
        if (rc2 == ERROR_SUCCESS || rc2 == ERROR_FILE_NOT_FOUND) return true;
        return note(name, rc2);
    };
    ok = put(L"ProxyServer", st.server) && ok;
    ok = putOrDrop(L"ProxyOverride", st.overridePresent, st.override_) && ok;
    ok = putOrDrop(L"AutoConfigURL", st.autoconfigPresent, st.autoconfig) && ok;
    RegCloseKey(key);
    if (ok) publishProxy();
    return ok;
}

// Запасной крючок на случай, когда при выключении Windows убивают и окно,
// и сторожа: при следующем входе RunOnce сам вызовет тихое восстановление.
const wchar_t* kRunOnceValue = L"LazeykaProxyRestore";
void setRestoreRunOnce(bool on) {
    HKEY key;
    if (on) {
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0,
                            nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
            return;
        std::wstring cmd = L"\"" +
            QDir::toNativeSeparators(QCoreApplication::applicationFilePath()).toStdWString() +
            L"\" --restore-proxy";
        RegSetValueExW(key, kRunOnceValue, 0, REG_SZ, (BYTE*)cmd.c_str(), DWORD((cmd.size() + 1) * 2));
    } else {
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0,
                          KEY_SET_VALUE, &key) != ERROR_SUCCESS)
            return;
        RegDeleteValueW(key, kRunOnceValue);
    }
    RegCloseKey(key);
}

// Снимок пишется одним атомарным файлом: недописанный файл не должен
// считаться сохранённым состоянием.
bool loadProxySnapshot(ProxyState& st) {
    QFile f(proxyBackupPath());
    if (!f.open(QIODevice::ReadOnly)) return false;
    QByteArray raw = f.readAll();
    f.close();
    if (raw.isEmpty()) return false;
    st = ProxyState();
    bool haveEnable = false;
    bool sawOverridePresent = false, sawAutoconfigPresent = false;
    bool sawOverride = false, sawAutoconfig = false;
    for (const QString& line : QString::fromUtf8(raw).split('\n')) {
        QString s = line;
        if (s.endsWith('\r')) s.chop(1);
        if (s.startsWith("enable=")) { st.enable = s.mid(7).trimmed() == "1"; haveEnable = true; }
        else if (s.startsWith("server=")) st.server = s.mid(7);
        else if (s.startsWith("owner=")) st.owner = s.mid(6).trimmed().toInt();
        else if (s.startsWith("override_present=")) { st.overridePresent = s.mid(17).trimmed() == "1"; sawOverridePresent = true; }
        else if (s.startsWith("autoconfig_present=")) { st.autoconfigPresent = s.mid(19).trimmed() == "1"; sawAutoconfigPresent = true; }
        else if (s.startsWith("autoconfig=")) { st.autoconfig = s.mid(11); sawAutoconfig = true; }
        else if (s.startsWith("override=")) { st.override_ = s.mid(9); sawOverride = true; }
    }
    // Файл старой версии: значения писались всегда, признаков наличия не было.
    if (!sawOverridePresent) st.overridePresent = sawOverride;
    if (!sawAutoconfigPresent) st.autoconfigPresent = sawAutoconfig;
    if (!haveEnable) return false;                            // файл обрезан или это не наш снимок
    if (proxyIsOurs(st.server)) return false;                 // свой прокси сохранять нельзя
    if (st.enable && st.server.trimmed().isEmpty()) return false;  // так система останется без сети
    return true;
}

bool saveProxySnapshot(const ProxyState& st) {
    QDir().mkpath(dataDir());
    QSaveFile f(proxyBackupPath());
    if (!f.open(QIODevice::WriteOnly)) return false;
    QStringList lines;
    lines << "myproxy-proxy-backup 2";
    lines << QString("enable=%1").arg(st.enable ? 1 : 0);
    lines << "server=" + st.server;
    lines << QString("owner=%1").arg(st.owner);
    lines << QString("override_present=%1").arg(st.overridePresent ? 1 : 0);
    lines << "override=" + st.override_;
    lines << QString("autoconfig_present=%1").arg(st.autoconfigPresent ? 1 : 0);
    lines << "autoconfig=" + st.autoconfig;
    if (f.write(lines.join('\n').toUtf8() + '\n') < 0) {
        f.cancelWriting();
        return false;
    }
    if (!f.commit()) return false;
    ProxyState check;
    return loadProxySnapshot(check) && check.enable == st.enable && check.server == st.server;
}

// Живой ли процесс, которому принадлежит снимок. Чужой живой экземпляр
// приложения означает, что прокси занят им, и вмешиваться нельзя.
bool snapshotOwnedByLiveOther(const ProxyState& st, unsigned long selfPid) {
    if (st.owner <= 0) return false;
    if ((unsigned long)st.owner == selfPid) return false;
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)st.owner);
    if (!h) return false;
    DWORD code = 0;
    bool alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    return alive;
}

void noteNetworkChange() {
    if (!S) return;
#ifdef _WIN32
    static std::atomic<unsigned long long> lastKick{0};
    unsigned long long now = GetTickCount64();
    unsigned long long prev = lastKick.load();
    if (now - prev < 1500) return;
    if (!lastKick.compare_exchange_strong(prev, now)) return;
    using Flush = BOOL (WINAPI*)();
    HMODULE dns = GetModuleHandleW(L"dnsapi.dll");
    if (!dns) dns = LoadLibraryW(L"dnsapi.dll");
    if (dns)
        if (auto flush = reinterpret_cast<Flush>(GetProcAddress(dns, "DnsFlushResolverCache"))) flush();
#endif
    // Смена сети — редкое событие: сразу переобъявляем, но по общим правилам
    // (интервалы и backoff цепочек сохраняются).
    announceSoon();
    logm("Сеть изменилась, восстанавливаю соединения.");
}

void watchNetwork() {
#ifdef _WIN32
    std::thread([] {
        while (true) {
            if (NotifyAddrChange(nullptr, nullptr) == NO_ERROR) noteNetworkChange();
            else Sleep(2000);
        }
    }).detach();
#else
    if (QNetworkInformation::loadDefaultBackend()) {
        if (auto* net = QNetworkInformation::instance())
            QObject::connect(net, &QNetworkInformation::reachabilityChanged, QCoreApplication::instance(), [](auto) { noteNetworkChange(); });
    }
#endif
}

void ensureProxyGuard() {
    static bool guard = false;
    if (guard) return;
    guard = true;
    // Сторож получает PID и аргументы запуска: по ним он поднимет клиент после
    // аварии (включая --tun-on, если туннель был включён). Метка --restart-args
    // говорит «это окно, перезапускай», даже когда аргументов нет вовсе.
    QStringList args{"--proxy-guard", QString::number(GetCurrentProcessId())};
    if (g_restartAllowed) args << "--restart-args" << g_guardArgs;
    QProcess::startDetached(QCoreApplication::applicationFilePath(), args);
}

std::atomic<bool> g_localProxyListening{false};
bool localProxyListening() {
    for (int i = 0; i < 40 && !g_localProxyListening.load(); i++) QThread::msleep(50);
    return g_localProxyListening.load();
}

// Если в реестре остался наш мёртвый прокси, а прежнее состояние неизвестно,
// убираем только свой адрес: сеть не должна упираться в закрытый порт.
// true — в реестре больше нет нашего адреса (или его и не было).
bool dropOurProxyIfAny() {
    ProxyState cur;
    if (!readSystemProxy(cur) || !proxyIsOurs(cur.server)) return true;
    cur.enable = false;
    cur.server.clear();
    bool ok = writeSystemProxy(cur);
    if (ok) proxyLog("Убрал оставшийся мёртвый прокси 127.0.0.1:1080, прежнее состояние неизвестно; сеть идёт напрямую.");
    else proxyLog("Не удалось убрать оставшийся прокси 127.0.0.1:1080.");
    return ok;
}

// Взять системный прокси под себя. true — только если в реестре теперь наш
// рабочий прокси; иначе реестр остаётся прежним (никаких мёртвых адресов).
bool installCaptureProxy() {
    QDir().mkpath(dataDir());
    QFile::remove(dataDir() + "/route.pac");
    ProxyState current;
    if (!readSystemProxy(current)) {
        proxyLog("Настройки прокси Windows недоступны; системный прокси не меняю.");
        return false;
    }
    ProxyState snapshot;
    QString savedOverride;
    bool freshSnapshot = false;
    if (proxyIsOurs(current.server)) {
        if (!loadProxySnapshot(snapshot)) {
            proxyLog("Наш прокси уже включён, но прежнее состояние не сохранено; прокси не трогаю.");
            return false;
        }
        if (snapshotOwnedByLiveOther(snapshot, GetCurrentProcessId())) {
            proxyLog("Системный прокси занят другим экземпляром приложения; не трогаю.");
            return false;
        }
        savedOverride = snapshot.override_;
    } else {
        snapshot = current;
        snapshot.owner = (int)GetCurrentProcessId();
        if (!saveProxySnapshot(snapshot)) {
            proxyLog("Не удалось сохранить прежнее состояние прокси; системный прокси не меняю.");
            return false;
        }
        savedOverride = snapshot.override_;
        freshSnapshot = true;
    }
    if (!localProxyListening()) {
        if (freshSnapshot) QFile::remove(proxyBackupPath());
        proxyLog("Локальный прокси 127.0.0.1:1080 не слушает; системный прокси не меняю.");
        return false;
    }
    ProxyState next;
    next.enable = true;
    next.server = "127.0.0.1:1080";
    next.overridePresent = true;
    next.autoconfigPresent = false;  // исходный PAC лежит в снимке и вернётся при отключении
    // Список исключений без повторов: раньше адреса серверов дописывались каждый
    // раз заново, и ProxyOverride разрастался («llight3d.ru» по четыре раза).
    QStringList skip;
    const auto addSkip = [&skip](const QString& raw) {
        QString v = raw.trimmed();
        // Пустые элементы Windows понимает как «исключений нет» и может
        // применить прокси ко всему — их не пишем.
        if (v.isEmpty()) return;
        for (const QString& had : skip)
            if (had.compare(v, Qt::CaseInsensitive) == 0) return;
        skip << v;
    };
    for (const QString& part : savedOverride.split(';', Qt::SkipEmptyParts)) addSkip(part);
    addSkip("<local>");
    addSkip("localhost");
    addSkip("127.0.0.1");
    if (S) {
        std::lock_guard<std::mutex> g(S->mu);
        for (const auto& s : S->servers) {
            for (const QString& d : s.domains) addSkip(d);
            addSkip(s.connect_ip);
        }
        for (const auto& c : S->chains)
            for (const auto& h : c.hops) {
                addSkip(h.domain);
                for (const auto& ch : h.choices) addSkip(ch.domain);
            }
    }
    next.override_ = skip.join(";");
    // Крючок восстановления ставим до записи прокси: если процесс убьют в этот
    // момент, при следующем входе RunOnce вернёт прежнее состояние.
    setRestoreRunOnce(true);
    if (!writeSystemProxy(next)) {
        proxyLog("Не удалось включить системный прокси.");
        ProxyState saved;
        if (loadProxySnapshot(saved) && writeSystemProxy(saved)) {
            QFile::remove(proxyBackupPath());
            setRestoreRunOnce(false);
        }
        return false;
    }
    ensureProxyGuard();
    return true;
}

// Вернуть ровно то состояние, что записано в снимке. Без снимка чужой прокси
// не трогаем; свой мёртвый адрес убираем, чтобы не остаться без сети.
bool restoreSystemProxy(bool removeBackup) {
    ProxyState snapshot;
    if (!loadProxySnapshot(snapshot)) {
        bool safe = dropOurProxyIfAny();
        if (safe) setRestoreRunOnce(false);
        if (removeBackup && safe) QFile::remove(proxyBackupPath());
        return false;
    }
    if (snapshotOwnedByLiveOther(snapshot, GetCurrentProcessId())) {
        proxyLog("Системный прокси принадлежит другому экземпляру приложения; не трогаю.");
        return false;
    }
    if (!writeSystemProxy(snapshot)) return false;  // снимок и крючок оставляем на следующую попытку
    setRestoreRunOnce(false);
    if (removeBackup) QFile::remove(proxyBackupPath());
    return true;
}

// При старте (и в режиме --restore-proxy): если в реестре остался наш прокси
// после падения или выключения, вернуть прежнее состояние по снимку.
// Нормальный (чужой) прокси не трогаем.
void repairCaptureProxy() {
    bool hasFile = QFile::exists(proxyBackupPath());
    ProxyState snapshot;
    bool valid = hasFile && loadProxySnapshot(snapshot);
    bool otherOwner = valid && snapshotOwnedByLiveOther(snapshot, GetCurrentProcessId());
    ProxyState current;
    bool ours = readSystemProxy(current) && proxyIsOurs(current.server);
    if (!ours) {
        // Прокси уже вернули или сменили вручную. Снимок другого живого
        // экземпляра приложения не удаляем.
        if (otherOwner) return;
        if (hasFile) QFile::remove(proxyBackupPath());
        setRestoreRunOnce(false);
        return;
    }
    if (!valid) {
        if (dropOurProxyIfAny()) setRestoreRunOnce(false);
        QFile::remove(proxyBackupPath());
        return;
    }
    if (otherOwner) return;
    if (writeSystemProxy(snapshot)) {
        setRestoreRunOnce(false);
        QFile::remove(proxyBackupPath());
    } else if (dropOurProxyIfAny()) {
        setRestoreRunOnce(false);
    }
}

void releaseCaptureProxy() {
    ProxyState snapshot;
    if (loadProxySnapshot(snapshot) && snapshotOwnedByLiveOther(snapshot, GetCurrentProcessId())) {
        // Прокси взял другой живой экземпляр приложения — его состояние не наше.
        proxyLog("Системный прокси принадлежит другому экземпляру приложения; не трогаю.");
        restoreSavedTime();
        return;
    }
    restoreSystemProxy(true);
    dropOurProxyIfAny();  // страховка: мёртвый 1080 не должен остаться включённым
    restoreSavedTime();
}

// Сторож: ждёт, пока основной процесс исчезнет, и возвращает системный прокси
// к сохранённому состоянию. Если снимка нет, чужие настройки не трогает.
// Аварийную смерть (флага штатного выхода нет) он лечит перезапуском клиента.
// canRestart — окно ли это (консольный режим не перезапускается).
int proxyGuard(unsigned long pid, const QStringList& restartArgs, bool canRestart) {
    HANDLE ph = nullptr;
    for (int i = 0; i < 100 && !ph; i++) {
        // Кроме ожидания нужно право на чтение кода выхода: без него в журнал
        // попадёт «код неизвестен» вместо настоящего 0xc0000602.
        ph = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
        if (!ph) ph = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
        if (ph) break;
        // Ждём, пока основной процесс появится в доступе; если его уже нет —
        // OpenProcess вернёт ERROR_INVALID_PARAMETER.
        if (GetLastError() == ERROR_INVALID_PARAMETER) break;
        Sleep(100);
    }
    DWORD exitCode = 0;
    bool haveExitCode = false;
    if (ph) {
        WaitForSingleObject(ph, INFINITE);
        // Код нужен только для журнала: аварию отличает флаг штатного выхода,
        // потому что падение потока Qt завершает процесс не всегда с нулём.
        haveExitCode = GetExitCodeProcess(ph, &exitCode) != 0;
        CloseHandle(ph);
    }
    // Флаг снимаем сразу после смерти процесса: он относится к этому запуску.
    const bool cleanExit = takeCleanExitFlag();
    ProxyState snapshot;
    ProxyState current;
    bool valid = loadProxySnapshot(snapshot);
    bool readable = readSystemProxy(current);
    bool ours = readable && proxyIsOurs(current.server);
    if (valid && snapshotOwnedByLiveOther(snapshot, pid)) {
        // Прокси уже занят новым экземпляром приложения — не мешаем ему.
        return 0;
    }
    if (ours) {
        if (valid) {
            if (writeSystemProxy(snapshot)) {
                setRestoreRunOnce(false);
                QFile::remove(proxyBackupPath());
            } else proxyLog("Сторож не смог вернуть прежний прокси.");
        } else {
            if (dropOurProxyIfAny()) setRestoreRunOnce(false);  // мёртвый 1080 без снимка не оставляем
            QFile::remove(proxyBackupPath());
        }
    } else {
        // Прокси уже не наш: снимок и крючок больше не нужны, чужие настройки не трогаем.
        if (valid) QFile::remove(proxyBackupPath());
        setRestoreRunOnce(false);
    }
    restoreSavedTime();

    // Прокси возвращён. Теперь решаем, поднимать ли клиент заново.
    const QString codeText = haveExitCode ? QString("код 0x%1").arg(exitCode, 8, 16, QChar('0'))
                                          : QString("код неизвестен");
    if (cleanExit) {
        // Штатный выход: пользователь сам закрыл приложение.
        return 0;
    }
    if (GetSystemMetrics(SM_SHUTTINGDOWN) != 0) {
        proxyLog(QString("Клиент завершился (%1) при завершении работы Windows; перезапуск не нужен.").arg(codeText));
        return 0;
    }
    if (!restartOnCrashFromConfig()) {
        proxyLog(QString("Клиент завершился аварийно (%1), перезапуск при сбое выключен в настройках.").arg(codeText));
        return 0;
    }
    if (!canRestart) {
        // Консольный режим (--console) и восстановление по снимку: это не окно
        // клиента, перезапускать нечего.
        proxyLog(QString("Клиент завершился аварийно (%1), этот режим запуска не перезапускается.").arg(codeText));
        return 0;
    }
    if (otherClientAlive(GetCurrentProcessId())) {
        proxyLog(QString("Клиент завершился аварийно (%1), но окно клиента уже открыто заново; перезапуск не нужен.").arg(codeText));
        return 0;
    }
    const int done = recentRestartAttempts();
    if (done >= kMaxRestartAttempts) {
        // Постоянно падающий клиент не должен дать вечный цикл перезапусков.
        proxyLog(QString("Перезапуск отменён: исчерпаны попытки (%1 из %2 за %3 минут).")
                     .arg(done).arg(kMaxRestartAttempts).arg(kRestartWindowSec / 60));
        return 0;
    }
    const QString exe = QCoreApplication::applicationFilePath();
    if (exe.isEmpty()) {
        proxyLog("Перезапуск отменён: не удалось определить путь к программе.");
        return 0;
    }
    proxyLog(QString("Клиент завершился аварийно (%1), перезапускаю (попытка %2 из %3).")
                 .arg(codeText).arg(done + 1).arg(kMaxRestartAttempts));
    addRestartAttempt();
    // Пауза: служба должна успеть погасить режим и откатить сеть по закрытому
    // каналу, иначе новый клиент застанет сеанс ещё живым.
    QThread::msleep(kRestartDelayMs);
    if (!QProcess::startDetached(exe, restartArgs))
        proxyLog("Не удалось перезапустить клиент.");
    return 0;
}
#endif  // _WIN32
