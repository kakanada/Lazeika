#pragma once
// TUN-контроллер Windows-клиента: служба LazeykaTun, userspace-стек и провод
// потоков через цепочку. TUN в обычном режиме не включается: только по кнопке
// и только поверх уже объявленной цепочки.
//
// Модуль Windows-only: использует Win32 API (IP Helper, службы) и wintun.
#include "client_types.hpp"
#include "client_chains.hpp"

#ifdef _WIN32

// Состояние режима для UI: та же структура, что g_tunRun, но снимком.
struct TunRunView {
    bool starting = false;
    // Адаптер уже включён, но рабочий цикл ещё не пошёл (подготовка: проверка
    // сети, выбор цепочки, DNS-соединение, init стека). Сторож в этом
    // состоянии не меряет застой обычным порогом в 10 с.
    bool preparing = false;
    quint64 prepareSinceMs = 0;  // GetTickCount64 начала подготовки
    bool on = false;
    bool stopping = false;
    QString adapter;
    QString error;
    QString serviceState;
    uint64_t onSinceMs = 0;
    uint64_t pktIn = 0;
    uint64_t pktOut = 0;
};

// Один узел-кандидат первого звена (маршруты-исключения мимо TUN).
struct TunServerHint {
    QString connect_ip;
    QString domain;
    QString live_ip;
};

// Цепочка, выбранная для TUN (fallback или первая готовая).
struct TunChainRef {
    bool ok = false;
    int uid = 0;
    std::array<uint8_t, 16> chain{};
    mpx::Bytes session;
    // Группа общих соединений цепочки: поток берёт любое живое по кругу.
    std::shared_ptr<MuxGroup> pool;
    // Профиль провода (TLS-отпечаток и размеры записей) этой цепочки.
    WireProfile wire;
    bool udp_ok = false;
    // Параметры первого узла: нужны, чтобы поднять отдельное соединение для
    // DNS (см. tunDnsPoolFor) — общий пул занят пользовательским трафиком.
    ServerInfo srv;
    QString domain;
    bool insecure = true;
    // Отдельное H2-соединение только для DNS. Пустой, если поднять не удалось:
    // тогда resolveDns работает через общий пул, как раньше.
    std::shared_ptr<mpx::H2Mux> dnsPool;
};

// Снимок адаптера TUN для клиентской проверки сети без прав администратора.
struct TunAdapterView {
    bool present = false;
    QString alias;
    NET_IFINDEX index = 0;
    NET_LUID luid{};
    IF_OPER_STATUS oper = IfOperStatusUnknown;
    NET_IF_MEDIA_CONNECT_STATE media = MediaConnectStateUnknown;
    NET_IF_ADMIN_STATUS admin = NET_IF_ADMIN_STATUS_DOWN;
};

// Снимок диагностики TUN-потока для сторожа окна (checkTunWatchdog).
struct TunDiagView {
    quint64 beatMs = 0;     // GetTickCount64 последнего прогресса
    int cbId = -1;          // текущий колбэк стека или -1
    quint64 cbStartMs = 0;
    bool forcedError = false;  // режим погашен аварийно
    bool threadRunning = false;
};

std::chrono::steady_clock::time_point tunNow();
QString helperExePath();
int runHelperElevated(const QStringList& args, std::wstring* error);
bool tunServiceStatus(lazeyka_tun::Status* out, bool force);

TunRunView tunRunView();
void tunStateStarting();
void tunStateRunning(const QString& adapter);
// Подготовка закончена (стек запущен, рабочий цикл отмечает heartbeat):
// только с этого момента сторож меряет застой обычным порогом.
void tunStatePrepared();
void tunStateStopping();
void tunStateOff();
void tunStateError(const QString& text);
void tunStateCounters(uint64_t in, uint64_t out);
void tunStateService(const QString& text);

void tunBeat();
void tunResetCallbackCounters();
void tunResetPacketDiag();
void tunCancelThreadIo();
void tunEmergencyRestore();

bool tunChainHints(std::vector<TunServerHint>* out, QString* why);
void tunDnsProbeStart();

// Управление режимом из UI.
bool tunBusy();
bool tunStopAsync();
void tunStopSync(int timeoutMs);
void tunMaybeRestoreProxy();

// Служебные ответы для окна: поток TUN жив, слот можно освободить и т. п.
bool tunThreadRunning();
void tunPruneThreadSlot();
TunDiagView tunDiagView();
void tunSetForcedError(bool on);

// Запустить сеанс TUN: снять системный прокси (если он наш), поднять поток,
// по завершении вызвать onFinished в потоке owner (queued connection).
bool tunStartSession(const std::vector<TunServerHint>& hints, QObject* owner,
                     const std::function<void()>& onFinished);

#endif  // _WIN32
