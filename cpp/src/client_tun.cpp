#include "client_common.hpp"
#include "client_tun.hpp"
#include "client_log.hpp"
#include "client_settings.hpp"
#include "client_chains.hpp"
#include "client_sysproxy.hpp"
#include "client_flows.hpp"
#include "client_api.hpp"

#ifdef _WIN32
// ---------------------------------------------------------------------------
// туннель: служба LazeykaTun + userspace-стек + цепочка.
//
// Здесь связываются три готовых части: lazeyka_tun::Client (команды и статус
// по named pipe к myproxy-tun.exe + отдельный TCP-канал для IP-пакетов),
// lazeyka_tun::Stack (TCP/UDP/DNS на lwIP) и обычный пул цепочки v2
// (mpx::H2Mux). Поток TUN один: он читает пакеты из TCP-канала службы, кормит
// их стеку, забирает готовые ответы и отправляет назад; все колбэки стека
// вызываются из этого же потока под его мьютексом, поэтому общее состояние
// колбэков не требует отдельной блокировки.
//
// Что важно помнить:
//   * системный прокси на время TUN снимается (двойной туннель не нужен), а
//     при выключении возвращается, если обычный режим остаётся включённым;
//   * выход из режима всегда идёт через Client::stop — служба сама вернёт
//     маршруты/DNS; если остановка не подтвердилась, сначала даём службе
//     закончить её собственный откат и только потом зовём аварийный --restore
//     через UAC (страховка от «сети без маршрутов»; откат всегда один);
//   * TUN не включается сам при старте приложения и не переключает обычный
//     режим: только по кнопке и только поверх уже готовой цепочки.
// ---------------------------------------------------------------------------
#ifdef _WIN32
extern std::atomic<uint64_t> trafficUp;
extern std::atomic<uint64_t> trafficDown;
// Прямые потоки выборочной маршрутизации используют обычные UDP-сокеты.
#include <QUdpSocket>


// Настройки DNS-резолва через цепочку. Сервер выбран один и тот же для UDP и
// TCP (1.1.1.1:53): меньше вариантов — проще журнал, и оба пути проверяемы.
// Суммарный бюджет одного resolveDns — жёсткий: UDP-попытка + TCP-повтор не
// должны держать поток стека (и TUN-поток) дольше 4 с. Бюджет намеренно
// поднят с 2 с: при 1200 мс UDP + 700 мс TCP живой маршрут с всплеском
// трафика не укладывался, самодиагностика падала и гасила рабочий туннель.
// 4 с — ещё меньше порога «обработка дольше 5 с» в TunCbScope, поэтому
// медленный DNS не выглядит зависанием.
const char kDnsTarget[] = "1.1.1.1:53";
constexpr int kDnsUdpTimeoutMs = 2500;
constexpr int kDnsTcpTimeoutMs = 1200;
constexpr int kDnsTotalBudgetMs = 4000;
// После серии неудачных резолвов не тратим полный бюджет на каждый запрос:
// иначе очередь DNS-пакетов из TUN держит поток минутами.
constexpr int kDnsQuickBudgetMs = 600;
constexpr int kDnsQuickAfterFails = 3;
constexpr int kUdpIdleSecs = 45;       // как у сервера: поток без датаграмм
constexpr size_t kUdpMaxPayload = 1400;  // предел сервера для одной датаграммы

std::chrono::steady_clock::time_point tunNow() { return std::chrono::steady_clock::now(); }

// ---- доступ к myproxy-tun.exe и кеш состояния службы ----------------------
QString helperExePath() {
QString local = QCoreApplication::applicationDirPath() + "/myproxy-tun.exe";
if (QFileInfo::exists(local)) return local;
QString pf = qEnvironmentVariable("ProgramFiles");
if (!pf.isEmpty()) {
    QString installed = pf + "/Lazeyka/myproxy-tun.exe";
    if (QFileInfo::exists(installed)) return installed;
}
return local;
}

// Запуск myproxy-tun.exe с повышением прав (UAC) и ожидание завершения.
// Возвращает код выхода процесса (0 — успех, 5 — пользователь отменил UAC,
// -1 — запустить не удалось). Публичные InstallHelper()/StartHelperService()
// из tun_helper.cpp перезапускают текущий exe (ExePath()), а нам нужен именно
// myproxy-tun.exe, поэтому вызываем помощник напрямую с теми же аргументами.
int runHelperElevated(const QStringList& args, std::wstring* error) {
QString exe = helperExePath();
if (!QFileInfo::exists(exe)) {
    if (error) *error = L"не найден myproxy-tun.exe рядом с myproxy.exe";
    return -1;
}
std::wstring wargs;
for (const QString& a : args) {
    if (!wargs.empty()) wargs += L' ';
    wargs += a.toStdWString();
}
std::wstring wexe = exe.toStdWString();
SHELLEXECUTEINFOW sei{};
sei.cbSize = sizeof(sei);
sei.fMask = SEE_MASK_NOCLOSEPROCESS;
sei.lpVerb = L"runas";
sei.lpFile = wexe.c_str();
sei.lpParameters = wargs.empty() ? nullptr : wargs.c_str();
sei.nShow = SW_SHOWNORMAL;
if (!ShellExecuteExW(&sei)) {
    DWORD e = GetLastError();
    if (error)
        *error = e == ERROR_CANCELLED ? L"отменено пользователем"
                                      : L"не удалось запустить помощник";
    return -1;
}
int rc = -1;
if (sei.hProcess != nullptr) {
    WaitForSingleObject(sei.hProcess, 600000);
    DWORD ec = (DWORD)-1;
    if (GetExitCodeProcess(sei.hProcess, &ec)) rc = (int)ec;
    CloseHandle(sei.hProcess);
}
if (rc == 5 && error) *error = L"отменено пользователем";
else if (rc != 0 && error && error->empty())
    *error = L"помощник завершился с кодом " + std::to_wstring(rc);
return rc;
}

struct TunServiceCache {
std::mutex mu;
lazeyka_tun::Status st;
bool valid = false;
};
TunServiceCache g_tunSvc;

bool tunServiceStatus(lazeyka_tun::Status* out, bool force) {
static std::chrono::steady_clock::time_point last{};
auto now = tunNow();
bool stale = last.time_since_epoch().count() == 0 || now - last >= std::chrono::seconds(4);
if (!force && !stale) {
    std::lock_guard<std::mutex> g(g_tunSvc.mu);
    if (g_tunSvc.valid) {
        if (out) *out = g_tunSvc.st;
        return true;
    }
}
lazeyka_tun::Status st;
if (!lazeyka_tun::QueryStatus(&st)) return false;
last = now;
{
    std::lock_guard<std::mutex> g(g_tunSvc.mu);
    g_tunSvc.st = st;
    g_tunSvc.valid = true;
}
if (out) *out = st;
return true;
}

// ---- состояние фонового потока TUN ---------------------------------------
struct TunRunState {
std::mutex mu;
bool starting = false;
// Адаптер служба уже включила (on=true), но рабочий цикл ещё не пошёл:
// идёт проверка сети, выбор цепочки, DNS-соединение и init стека. В этом
// состоянии heartbeat отмечает поток подготовки, а не рабочий цикл, поэтому
// сторож не должен мерить застой обычным порогом в 10 с. Чтобы «вечный»
// heartbeat не маскировал настоящее зависание, у подготовки есть жёсткий
// срок от prepareSinceMs.
bool preparing = false;
bool on = false;
bool stopping = false;
QString adapter;
QString error;
QString serviceState;   // «служба: работает» и т. п. для heartbeat
uint64_t onSinceMs = 0;  // GetTickCount64 момента включения
uint64_t prepareSinceMs = 0;  // GetTickCount64 начала подготовки
uint64_t pktIn = 0;
uint64_t pktOut = 0;
};
TunRunState g_tunRun;


TunRunView tunRunView() {
TunRunView v;
std::lock_guard<std::mutex> g(g_tunRun.mu);
v.starting = g_tunRun.starting;
v.preparing = g_tunRun.preparing;
v.prepareSinceMs = g_tunRun.prepareSinceMs;
v.on = g_tunRun.on;
v.stopping = g_tunRun.stopping;
v.adapter = g_tunRun.adapter;
v.error = g_tunRun.error;
v.serviceState = g_tunRun.serviceState;
v.onSinceMs = g_tunRun.onSinceMs;
v.pktIn = g_tunRun.pktIn;
v.pktOut = g_tunRun.pktOut;
return v;
}

void tunStateStarting() {
std::lock_guard<std::mutex> g(g_tunRun.mu);
g_tunRun.starting = true;
g_tunRun.preparing = false;
g_tunRun.on = false;
g_tunRun.stopping = false;
g_tunRun.adapter.clear();
g_tunRun.error.clear();
}

void tunStateRunning(const QString& adapter) {
std::lock_guard<std::mutex> g(g_tunRun.mu);
// starting снимаем (кнопку снова можно нажать), но взводим preparing:
// адаптер уже включён, а рабочий цикл ещё не пошёл — впереди проверка сети,
// выбор цепочки, подъём DNS-соединения и init стека. Пока флаг стоит, сторож
// не должен мерить застой обычным порогом (10 с). Снимает его
// tunStatePrepared() — сразу после первого heartbeat рабочего цикла.
g_tunRun.starting = false;
g_tunRun.preparing = true;
g_tunRun.prepareSinceMs = GetTickCount64();
g_tunRun.on = true;
g_tunRun.stopping = false;
g_tunRun.adapter = adapter;
g_tunRun.error.clear();
g_tunRun.onSinceMs = GetTickCount64();
}

// Подготовка туннеля закончена: стек запущен, рабочий цикл отмечает heartbeat.
// Только с этого момента действует обычный порог сторожа (kTunStallMs).
void tunStatePrepared() {
std::lock_guard<std::mutex> g(g_tunRun.mu);
g_tunRun.preparing = false;
g_tunRun.prepareSinceMs = 0;
}

void tunStateStopping() {
std::lock_guard<std::mutex> g(g_tunRun.mu);
if (!g_tunRun.on) g_tunRun.starting = false;
g_tunRun.preparing = false;
g_tunRun.prepareSinceMs = 0;
g_tunRun.stopping = true;
}

void tunStateOff() {
std::lock_guard<std::mutex> g(g_tunRun.mu);
g_tunRun.starting = false;
g_tunRun.preparing = false;
g_tunRun.prepareSinceMs = 0;
g_tunRun.on = false;
g_tunRun.stopping = false;
g_tunRun.adapter.clear();
}

void tunStateError(const QString& text) {
{
    std::lock_guard<std::mutex> g(g_tunRun.mu);
    g_tunRun.starting = false;
    g_tunRun.preparing = false;
    g_tunRun.prepareSinceMs = 0;
    g_tunRun.on = false;
    g_tunRun.stopping = false;
    g_tunRun.adapter.clear();
    g_tunRun.error = text;
}
logm("Туннель: " + text);
}

void tunStateCounters(uint64_t in, uint64_t out) {
std::lock_guard<std::mutex> g(g_tunRun.mu);
g_tunRun.pktIn = in;
g_tunRun.pktOut = out;
}

void tunStateService(const QString& text) {
std::lock_guard<std::mutex> g(g_tunRun.mu);
g_tunRun.serviceState = text;
}

// ---- heartbeat и диагностика TUN-потока -----------------------------------
// TUN-поток застревает в синхронных колбэках стека (openTcp/openUdp/
// resolveDns): пока идёт колбэк, пакеты из TCP-канала не читаются, а UI не
// может отличить «нет трафика» от «поток встал». Поэтому поток отмечает
// прогресс (beat) и текущий колбэк; UI-сторож (checkTunWatchdog) видит застой
// и гасит режим штатно, не дожидаясь аварийного таймаута службы.
enum TunCbId {
kCbOpenTcp = 0,
kCbTcpRead,
kCbTcpWrite,
kCbTcpClose,
kCbOpenUdp,
kCbUdpRead,
kCbUdpWrite,
kCbUdpClose,
kCbDns,
kCbCount
};

const char* tunCbName(int id) {
static const char* names[kCbCount] = {
    "openTcp", "tcpRead", "tcpWrite", "tcpClose",
    "openUdp", "udpRead", "udpWrite", "udpClose", "resolveDns"};
return id >= 0 && id < kCbCount ? names[id] : "?";
}

struct TunDiag {
std::atomic<uint64_t> beat{0};      // растёт на каждой итерации и в колбэках
std::atomic<uint64_t> beatMs{0};    // GetTickCount64 последнего прогресса
std::atomic<int> cbId{-1};          // текущий колбэк или -1
std::atomic<uint64_t> cbStartMs{0};
std::atomic<uint64_t> cbCalls{0};
std::atomic<uint64_t> cbSlow{0};    // вызовов дольше 5 с
std::atomic<uint64_t> cbMaxMs{0};
std::atomic<uint64_t> cbBy[kCbCount];
std::atomic<int> pool{0};           // 1 — живо общее соединение цепочки
std::atomic<int> stackTcp{0};
std::atomic<int> stackUdp{0};
std::atomic<uint64_t> pktIn{0};
std::atomic<uint64_t> pktOut{0};

// ---- диагностика входа из TUN --------------------------------------
// По этим счётчикам видно, что реально приходит из адаптера: IPv6 стек
// молча выбрасывает, и «10 пакетов, 0 колбэков» — это обычно именно он.
std::atomic<uint64_t> inIpv4{0};
std::atomic<uint64_t> inIpv6{0};
std::atomic<uint64_t> inTcp{0};
std::atomic<uint64_t> inUdp{0};
std::atomic<uint64_t> inIcmp{0};
std::atomic<uint64_t> inIpv4Other{0};
std::atomic<uint64_t> inShort{0};
std::atomic<int> samplesLogged{0};   // сколько первых пакетов уже в журнале
std::atomic<uint64_t> firstPacketMs{0};
TunDiag() {
    for (auto& n : cbBy) n.store(0);
}
};
TunDiag g_tun;

void tunBeat() {
g_tun.beat.fetch_add(1, std::memory_order_relaxed);
g_tun.beatMs.store(GetTickCount64(), std::memory_order_relaxed);
}

// Heartbeat на время подготовки туннеля. После START служба уже включает
// адаптер (tunStateRunning), но TUN-поток ещё занят проверкой сети, выбором
// цепочки, подъёмом DNS-соединения и init стека — свой рабочий цикл он ещё не
// крутит и отметиться не успевает. UI-сторож в это время считает возраст
// heartbeat, поэтому подготовка обязана «подавать признаки жизни» не реже
// раза в 1–2 с. Отдельный лёгкий поток держит heartbeat свежим, а
// tunStatePrepared() снимает стартовый порог только после первого heartbeat
// рабочего цикла. Живёт строго на участке подготовки: в рабочем цикле
// heartbeat отмечает сам цикл, и зависание колбэка сторож должен видеть.
class TunPrepareBeat {
public:
TunPrepareBeat() {
worker_ = std::thread([this] {
    while (!stop_.load(std::memory_order_relaxed)) {
        tunBeat();
        for (int i = 0; i < 5 && !stop_.load(std::memory_order_relaxed); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
});
}
~TunPrepareBeat() { stop(); }
// Подготовка закончена: дальше heartbeat отмечает только рабочий цикл (и
// колбэки стека), иначе зависание колбэка сторож бы не увидел.
void stop() {
if (stop_.exchange(true, std::memory_order_relaxed)) return;
if (worker_.joinable()) worker_.join();
}
TunPrepareBeat(const TunPrepareBeat&) = delete;
TunPrepareBeat& operator=(const TunPrepareBeat&) = delete;

private:
std::atomic<bool> stop_{false};
std::thread worker_;
};

// Сброс счётчиков колбэков: самодиагностика вызывает те же колбэки, и её
// вызовы не должны выглядеть как реальный трафик в heartbeat.
void tunResetCallbackCounters() {
g_tun.cbCalls.store(0, std::memory_order_relaxed);
g_tun.cbSlow.store(0, std::memory_order_relaxed);
g_tun.cbMaxMs.store(0, std::memory_order_relaxed);
g_tun.cbId.store(-1, std::memory_order_relaxed);
for (auto& n : g_tun.cbBy) n.store(0, std::memory_order_relaxed);
tunBeat();
}

// Сброс клиентской диагностики входа — на старте каждой попытки.
void tunResetPacketDiag() {
g_tun.inIpv4.store(0, std::memory_order_relaxed);
g_tun.inIpv6.store(0, std::memory_order_relaxed);
g_tun.inTcp.store(0, std::memory_order_relaxed);
g_tun.inUdp.store(0, std::memory_order_relaxed);
g_tun.inIcmp.store(0, std::memory_order_relaxed);
g_tun.inIpv4Other.store(0, std::memory_order_relaxed);
g_tun.inShort.store(0, std::memory_order_relaxed);
g_tun.samplesLogged.store(0, std::memory_order_relaxed);
g_tun.firstPacketMs.store(0, std::memory_order_relaxed);
}

QString tunIpText(const uint8_t* b) {
return QString("%1.%2.%3.%4").arg((int)b[0]).arg((int)b[1]).arg((int)b[2]).arg((int)b[3]);
}

// Подробный разбор пакета из TUN для журнала: первые 30 пакетов печатаем
// целиком (family/proto/src/dst/len), дальше — только счётчики по типам.
void tunDiagPacket(const std::vector<uint8_t>& pkt) {
if (g_tun.firstPacketMs.load(std::memory_order_relaxed) == 0)
    g_tun.firstPacketMs.store(GetTickCount64(), std::memory_order_relaxed);
if (pkt.size() < 20) {
    g_tun.inShort.fetch_add(1, std::memory_order_relaxed);
    return;
}
const uint8_t version = (uint8_t)(pkt[0] >> 4);
if (version == 6) {
    g_tun.inIpv6.fetch_add(1, std::memory_order_relaxed);
} else if (version == 4) {
    g_tun.inIpv4.fetch_add(1, std::memory_order_relaxed);
    switch (pkt[9]) {
    case 6: g_tun.inTcp.fetch_add(1, std::memory_order_relaxed); break;
    case 17: g_tun.inUdp.fetch_add(1, std::memory_order_relaxed); break;
    case 1: g_tun.inIcmp.fetch_add(1, std::memory_order_relaxed); break;
    default: g_tun.inIpv4Other.fetch_add(1, std::memory_order_relaxed); break;
    }
} else {
    g_tun.inShort.fetch_add(1, std::memory_order_relaxed);
}
// Счётчики ведутся всегда; в журнал — одна понятная строка, что трафик
// действительно пошёл через туннель.
const int no = g_tun.samplesLogged.fetch_add(1, std::memory_order_relaxed);
if (no == 0) logm("Туннель: трафик пошёл.");
}

// ---- клиентская проверка фактической сети TUN ----------------------------
// Клиент читает таблицу маршрутов и состояние адаптера без прав
// администратора, поэтому проверка работает и со службой старой версии.
// Если адаптер Down или 0/1+128/1 не на TUN, включать самодиагностику
// бессмысленно: трафик в туннель не пойдёт, режим надо гасить сразу.

QString tunOperText(IF_OPER_STATUS s) {
switch (s) {
case IfOperStatusUp: return "Up";
case IfOperStatusDown: return "Down";
case IfOperStatusTesting: return "Testing";
case IfOperStatusDormant: return "Dormant";
case IfOperStatusNotPresent: return "NotPresent";
case IfOperStatusLowerLayerDown: return "LowerLayerDown";
default: return "Unknown";
}
}

QString tunMediaText(NET_IF_MEDIA_CONNECT_STATE m) {
switch (m) {
case MediaConnectStateConnected: return "Connected";
case MediaConnectStateDisconnected: return "Disconnected";
default: return "Unknown";
}
}

bool tunAdapterView(const QString& alias, TunAdapterView* out) {
if (!out) return false;
*out = TunAdapterView{};
PMIB_IF_TABLE2 table = nullptr;
if (GetIfTable2(&table) != NO_ERROR || !table) return false;
bool ok = false;
for (ULONG i = 0; i < table->NumEntries; i++) {
    const MIB_IF_ROW2& row = table->Table[i];
    const QString rowAlias = QString::fromWCharArray(row.Alias);
    if (!alias.isEmpty()) {
        if (QString::compare(rowAlias, alias, Qt::CaseInsensitive) != 0)
            continue;
    } else {
        // Имя от службы не пришло — ищем наш Wintun-адаптер по описанию.
        const QString desc = QString::fromWCharArray(row.Description);
        if (!desc.contains("wintun", Qt::CaseInsensitive)) continue;
    }
    out->present = true;
    out->alias = rowAlias;
    out->index = row.InterfaceIndex;
    out->luid = row.InterfaceLuid;
    out->oper = row.OperStatus;
    out->media = row.MediaConnectState;
    out->admin = row.AdminStatus;
    ok = true;
    break;
}
FreeMibTable(table);
return ok;
}

bool tunRouteOnLuid(const uint8_t dst[4], int prefix, const NET_LUID& luid,
                MIB_IPFORWARD_ROW2* rowOut) {
PMIB_IPFORWARD_TABLE2 table = nullptr;
if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR || !table) return false;
bool ok = false;
for (ULONG i = 0; i < table->NumEntries; i++) {
    const MIB_IPFORWARD_ROW2& row = table->Table[i];
    if (row.InterfaceLuid.Value != luid.Value) continue;
    if (row.DestinationPrefix.PrefixLength != (UINT8)prefix) continue;
    if (row.DestinationPrefix.Prefix.si_family != AF_INET) continue;
    if (std::memcmp(&row.DestinationPrefix.Prefix.Ipv4.sin_addr, dst, 4) != 0)
        continue;
    if (rowOut) *rowOut = row;
    ok = true;
    break;
}
FreeMibTable(table);
return ok;
}

// Возвращает true, если сеть действительно заворачивает IPv4 в TUN.
// summary — строка для журнала (пишется всегда), failText — причина отказа.
bool tunVerifyNetwork(const QString& adapterName, QString* failText,
                  QString* summary) {
if (failText) failText->clear();
if (summary) summary->clear();
TunAdapterView a;
if (!tunAdapterView(adapterName, &a)) {
    if (failText) {
        *failText = "Сетевой адаптер туннеля не найден после включения "
                    "туннеля. Трафик не сможет идти через туннель.";
    }
    return false;
}
static const uint8_t kZero[4] = {0, 0, 0, 0};
static const uint8_t kHigh[4] = {128, 0, 0, 0};
MIB_IPFORWARD_ROW2 r0{};
MIB_IPFORWARD_ROW2 r128{};
const bool has0 = tunRouteOnLuid(kZero, 1, a.luid, &r0);
const bool has128 = tunRouteOnLuid(kHigh, 1, a.luid, &r128);
if (summary) {
    // В журнал — одна понятная строка: включился ли адаптер и направлен
    // ли в него трафик по умолчанию. Коды Windows пользователю не нужны.
    const bool routed = has0 && has128;
    *summary = QString("Туннель: сетевой адаптер «%1» %2, трафик по умолчанию %3.")
                   .arg(a.alias)
                   .arg(a.oper == IfOperStatusUp ? "включён" : "не включён")
                   .arg(routed ? "идёт в туннель" : "идёт мимо туннеля");
}
if (a.oper != IfOperStatusUp) {
    if (failText) {
        *failText = QString("Сетевой адаптер туннеля «%1» не включился (состояние: %2) — "
                            "трафик пойдёт мимо туннеля.")
                        .arg(a.alias)
                        .arg(tunOperText(a.oper));
    }
    return false;
}
if (a.admin == NET_IF_ADMIN_STATUS_DOWN ||
    a.media == MediaConnectStateDisconnected) {
    if (failText) {
        *failText = QString("Сетевой адаптер туннеля «%1» отключён (состояние: %2) — "
                            "трафик пойдёт мимо туннеля.")
                        .arg(a.alias)
                        .arg(tunMediaText(a.media));
    }
    return false;
}
if (!has0 || !has128) {
    if (failText) {
        *failText = QString("Настройки сети не направляют трафик в туннель "
                            "(%1, %2) — трафик "
                            "компьютера идёт мимо туннеля")
                        .arg(has0 ? "есть" : "нет")
                        .arg(has128 ? "есть" : "нет");
    }
    return false;
}
return true;
}

// Отметка «поток вошёл в колбэк / вышел из него». Публикует имя колбэка для
// сторожа и считает статистику; о вызове дольше 5 с пишет аварийный лог.
struct TunCbScope {
int id_;
uint64_t t0_;
explicit TunCbScope(int id) : id_(id), t0_(GetTickCount64()) {
    g_tun.cbId.store(id);
    g_tun.cbStartMs.store(t0_);
    g_tun.cbCalls.fetch_add(1, std::memory_order_relaxed);
    g_tun.cbBy[id].fetch_add(1, std::memory_order_relaxed);
}
~TunCbScope() {
    uint64_t dt = GetTickCount64() - t0_;
    uint64_t prev = g_tun.cbMaxMs.load(std::memory_order_relaxed);
    while (dt > prev &&
           !g_tun.cbMaxMs.compare_exchange_weak(prev, dt, std::memory_order_relaxed)) {
    }
    g_tun.cbId.store(-1);
    if (dt >= 5000) {
        g_tun.cbSlow.fetch_add(1, std::memory_order_relaxed);
        logm(QString("Туннель: обработка заняла %1 мс — маршрут отвечает слишком "
                     "медленно.")
                 .arg(dt));
    }
    tunBeat();
}
};

// Поток туннеля: нужен, чтобы сторож мог отменить его возможные блокирующие
// синхронные вызовы (CancelSynchronousIo). Пакетный канал TCP читается с
// таймаутом 1–2 мс, поэтому надолго в нём поток не застревает.
std::atomic<HANDLE> g_tunThreadHandle{nullptr};

void tunCancelThreadIo() {
HANDLE h = g_tunThreadHandle.load();
if (h) CancelSynchronousIo(h);
}

// ---- аварийное восстановление сети (UAC) ----------------------------------
// Сеть возвращают двое: служба после STOP/обрыва pipe (RollbackNetwork в
// TeardownTunSession) и клиент — аварийным `--restore` через UAC, который
// сначала останавливает службу и откатывает сеть по тому же снимку. Если оба
// работают одновременно, они трогают одни и те же маршруты, DNS и адаптер:
// второй откат может снять уже возвращённое и лишний раз поднять UAC. Поэтому
// владелец отката один: он сначала ждёт, пока служба сама закончит откат
// (снимет dirty-флаг), и только если сеть так и осталась изменённой, поднимает
// UAC. Второй вызов откат не запускает.
std::atomic<bool> g_tunRestoreBusy{false};
// Сколько ждать штатный откат службы. Teardown сессии службы укладывается в
// ~10 с, но dirty-флаг снимается сразу после отката.
constexpr int kTunRollbackWaitMs = 5000;
// То же из UI-сторожа: он и так выждал 10 с после просьбы о выключении, так что
// обычно откат уже закончился, а поток окна не должен замирать надолго.
constexpr int kTunRollbackWaitUiMs = 2000;
// true только в TUN-потоке: он владеет откатом и ждёт службу дольше.
thread_local bool g_inTunThread = false;

// Сеть в обычном состоянии: служба не держит туннель и грязного флага нет.
bool tunNetworkClean() {
lazeyka_tun::Status st;
return lazeyka_tun::QueryStatus(&st) && !st.dirty && !st.tunnel_active;
}

// Ждём, пока служба сама вернёт сеть: снимется dirty-флаг и погаснет
// tunnel_active. true — сеть в обычном состоянии, откатывать нечего.
// QueryStatus читает SCM и файлы состояния напрямую: кеш tunServiceStatus
// здесь не годится, решение об UAC нельзя принимать по устаревшему статусу.
bool tunWaitServiceRollback(int timeoutMs) {
const auto deadline = tunNow() + std::chrono::milliseconds(timeoutMs > 0 ? timeoutMs : 1);
for (;;) {
    lazeyka_tun::Status st;
    const bool valid = lazeyka_tun::QueryStatus(&st);
    if (valid && !st.dirty && !st.tunnel_active) return true;
    // Служба не запущена и не останавливается: своего отката от неё уже не
    // будет, ждать нечего — откатывать придётся самим (UAC).
    if (valid && !st.running && !st.stop_pending) return false;
    if (tunNow() >= deadline) return false;
    // В TUN-потоке heartbeat не должен замирать: иначе UI-сторож решит, что
    // режим завис, и попробует запустить свой откат.
    if (g_inTunThread) tunBeat();
    Sleep(200);
}
}

void tunEmergencyRestore() {
// Один владелец: второй вызов (из UI-сторожа или из другой ветки TUN-потока)
// не запускает свой откат параллельно — работу сделает первый.
bool expected = false;
if (!g_tunRestoreBusy.compare_exchange_strong(expected, true)) {
    logm("Туннель: восстановление сети уже идёт — второй откат не запускаю.");
    return;
}
struct BusyGuard {
    ~BusyGuard() { g_tunRestoreBusy.store(false); }
} busyGuard;
// Сеть уже в обычном состоянии — откатывать нечего.
if (tunNetworkClean()) {
    logm("Туннель: настройки сети уже в обычном состоянии — аварийный откат не нужен.");
    return;
}
// Служба после STOP откатывает сеть сама и снимает dirty-флаг. Даём ей время
// закончить и только потом поднимаем UAC: иначе второй откат снимет маршруты,
// которые служба только что вернула.
const int waitMs = g_inTunThread ? kTunRollbackWaitMs : kTunRollbackWaitUiMs;
if (tunWaitServiceRollback(waitMs)) {
    logm("Туннель: служба сама вернула настройки сети — аварийный откат не нужен.");
    return;
}
logm("Туннель: настройки сети могли остаться изменёнными — возвращаю их автоматически.");
std::wstring err;
int rc = runHelperElevated({"--restore"}, &err);
if (rc == 0) logm("Туннель: настройки сети восстановлены.");
else logm("Туннель: не удалось восстановить настройки сети: " +
          QString::fromStdWString(err.empty() ? L"неизвестная ошибка" : err));
}

// Текстовка ошибки, если режим погасил сторож по зависанию: TUN-поток
// обязан показать её вместо «выключено», иначе пользователь не поймёт, что
// сеть вернули принудительно.
const char kTunWatchdogError[] =
"Туннель завис: обычные настройки сети возвращены. Посмотрите журнал и попробуйте включить ещё раз.";
std::atomic<bool> g_tunForcedError{false};

// Системный прокси снят на время TUN — вернуть его после выключения.
bool g_tunProxyRemoved = false;

// ---- выбор цепочки для TUN ------------------------------------------------
// TUN не знает процесс/домен приложения, поэтому берём «остальной трафик»
// (fallback-цепочку), а если её нет — первую готовую цепочку. Правила входа
// (по программам/сайтам) здесь не применяются: весь ПК идёт одним путём.

bool tunChainReady(const ChainCfg& c) {
return c.enabled && c.ready && c.proto == 2 && c.session.size() == 32 && !c.hops.empty();
}

// Что туннель заберёт, а что пустит напрямую (см. logmTunRouteMode ниже).
void logmTunRouteMode();

// Готовое соединение (пул) для конкретной цепочки. Отдельная функция, потому
// что в TUN-режиме цепочка теперь выбирается правилом маршрута (см.
// tunChooseRoute), а не одна на весь туннель.
bool tunRefFromChain(const ChainCfg& pick, const std::vector<ServerInfo>& servers,
                     bool insecure, TunChainRef* out) {
    if (!out || !tunChainReady(pick)) return false;
    const ChainCfg::Hop& hop = pick.hops[0];
    const ServerInfo* srv = nullptr;
    for (const auto& s : servers)
        if (s.id == hop.server_id && (hop.slot.isEmpty() || s.slot == hop.slot)) { srv = &s; break; }
    if (!srv) return false;
    QString domain = hop.domain;
    if (domain.isEmpty() && !srv->domains.isEmpty()) domain = srv->domains.first();
    if (domain.isEmpty()) return false;
    std::shared_ptr<MuxGroup> pool = muxGet(pick.uid, muxKeyFor(pick.live, *srv, domain));
    if (!pool || pool->aliveCount() == 0) return false;
    *out = TunChainRef{};
    out->ok = true;
    out->uid = pick.uid;
    out->chain = pick.live;
    out->session = pick.session;
    out->pool = pool;
    out->wire = wireProfileFor(pick.profile);
    out->udp_ok = pick.udp_ok;
    out->srv = *srv;
    out->domain = domain;
    out->insecure = insecure;
    return true;
}

// Снимок «uid → соединение» для всех готовых цепочек: по нему колбэки стека
// берут ту, которую выбрало правило маршрута.
std::vector<std::pair<int, TunChainRef>> tunChainRefsSnapshot() {
    std::vector<std::pair<int, TunChainRef>> out;
    std::vector<ChainCfg> chains;
    std::vector<ServerInfo> servers;
    bool insecure = true;
    {
        std::lock_guard<std::mutex> g(S->mu);
        chains = S->chains;
        servers = S->servers;
        insecure = S->insecure;
    }
    for (const auto& c : chains) {
        if (!c.enabled) continue;
        TunChainRef ref;
        if (tunRefFromChain(c, servers, insecure, &ref))
            out.push_back({c.uid, ref});
    }
    return out;
}

bool tunPickChain(TunChainRef* out) {
if (!out) return false;
*out = TunChainRef{};
std::vector<ChainCfg> chains;
std::vector<ServerInfo> servers;
bool on = false;
bool insecure = true;
{
    std::lock_guard<std::mutex> g(S->mu);
    on = S->enabled;
    insecure = S->insecure;
    chains = S->chains;
    servers = S->servers;
}
if (!on) return false;
// Сначала «остальной трафик», затем остальные готовые цепочки. Если у
// выбранной цепочки общее соединение ещё не зарегистрировано, пробуем
// следующую: на одном лишь отсутствии пула не останавливаемся.
std::vector<const ChainCfg*> order;
for (const auto& c : chains)
    if (c.fallback && tunChainReady(c)) order.push_back(&c);
for (const auto& c : chains)
    if (!c.fallback && tunChainReady(c)) order.push_back(&c);
for (const ChainCfg* pick : order)
    if (tunRefFromChain(*pick, servers, insecure, out)) return true;
return false;
}

// ---- отдельное соединение для DNS -----------------------------------------
// Почему отдельное: DNS-запрос — это kControl + kData в общем H2-соединении
// цепочки, и они встают в очередь сокета за пользовательским трафиком. При
// старте клиента (и при включении TUN) прокси одновременно заливает всплеск
// данных; первый DNS-запрос после старта ждал 0,5–1,2 с и упирался в прежний
// бюджет 1200 мс (UDP) + 700 мс (TCP) — приложение получало SERVFAIL, TUN-
// самодиагностика падала. Отдельное H2-соединение к тому же первому узлу
// цепочки везёт только DNS: цепочка на узле уже объявлена, и потоки с её
// идентификатором принимаются на любом соединении (сервер ищет цепочку по
// кадру, а не по соединению).
std::mutex g_tunDnsMu;
struct TunDnsPoolState {
int uid = -1;
std::array<uint8_t, 16> chain{};
QString domain;
std::shared_ptr<mpx::H2Mux> mux;
std::chrono::steady_clock::time_point nextTry{};
// Фоновое поднятие соединения уже идёт: второй раз не запускаем и в
// H2Mux::open не ждём (там блокирующее ожидание до 10 с). pendingGen —
// поколение этого подъёма: завершившийся устаревший поток не должен снимать
// флаг у более нового.
bool pending = false;
uint64_t pendingGen = 0;
// Поколение: сброс (выключение TUN, смена цепочки) его увеличивает, и
// незавершённый подъём видит, что его результат уже не нужен. Счётчик только
// растёт, поэтому старый поток не может «совпасть» с новым поколением.
uint64_t gen = 0;
};
TunDnsPoolState g_tunDnsPool;

// Поднять отдельное H2-соединение для DNS. Блокирует до 10 с внутри
// H2Mux::open (TLS-хендшейк), поэтому вызывать только не из TUN-потока.
std::shared_ptr<mpx::H2Mux> tunDnsPoolCreate(const TunChainRef& ref) {
if (!ref.ok || ref.domain.isEmpty() || ref.srv.id.isEmpty()) return {};
auto mux = std::make_shared<mpx::H2Mux>();
ServerInfo s = ref.srv;
QString domain = ref.domain;
bool insecure = ref.insecure;
WireProfile wp = ref.wire;
mpx::H2Mux::DialFn dial = [s, domain, insecure, wp]() -> mpx::BytePipe* {
    auto* p = new ClientPipe;
    if (!dialServer(*p, s, domain, insecure, wp)) {
        delete p;
        return nullptr;
    }
    return p;
};
if (!mux->open(dial, domain.toStdString(), "/api/v1/sync", "application/json")) {
    mux->close();
    return {};
}
return mux;
}

// Живое DNS-соединение для этой цепочки. Никогда не блокирует: подъём идёт
// отдельным потоком (tunDnsPoolKick), здесь только выдаётся уже готовое. Так
// старт туннеля не ждёт TLS-хендшейк: внутри H2Mux::open стоит wait_for(10 с),
// и недоступный узел держал TUN-поток всё окно UI-сторожа (10 с) — живой
// туннель гасился как «зависший» ещё до запуска рабочего цикла.
std::shared_ptr<mpx::H2Mux> tunDnsPoolFor(const TunChainRef& ref) {
if (!ref.ok) return {};
std::lock_guard<std::mutex> g(g_tunDnsMu);
if (g_tunDnsPool.mux && g_tunDnsPool.uid == ref.uid &&
    g_tunDnsPool.chain == ref.chain && g_tunDnsPool.mux->alive())
    return g_tunDnsPool.mux;
return {};
}

// Запустить подъём DNS-соединения в фоне, не блокируя вызывающего. Возвращает
// true, если подъём запущен этим вызовом (повторно, пока идёт, не запускаем —
// и после неудачи выдерживаем паузу 5 с, чтобы недоступный узел не дёргать
// TLS-хендшейком каждый круг TUN-потока).
bool tunDnsPoolKick(const TunChainRef& ref) {
if (!ref.ok || ref.domain.isEmpty() || ref.srv.id.isEmpty()) return false;
uint64_t gen = 0;
{
    std::lock_guard<std::mutex> g(g_tunDnsMu);
    if (g_tunDnsPool.pending) return false;
    if (g_tunDnsPool.mux && g_tunDnsPool.uid == ref.uid &&
        g_tunDnsPool.chain == ref.chain && g_tunDnsPool.mux->alive())
        return false;
    const auto now = tunNow();
    if (g_tunDnsPool.nextTry.time_since_epoch().count() != 0 &&
        now < g_tunDnsPool.nextTry)
        return false;
    g_tunDnsPool.pending = true;
    g_tunDnsPool.pendingGen = g_tunDnsPool.gen;
    gen = g_tunDnsPool.gen;
}
// H2Mux::open внутри ждёт TLS-рукопожатие до 10 с — это единственный блокирующий
// участок, и он должен идти вне TUN-потока. Этот поток ничего не делает с Qt:
// QSslSocket создаётся в потоке-насосе самого H2Mux (см. h2client.cpp: worker ->
// dial), как и у общих соединений цепочки, а здесь только ждём готовности и
// кладём результат под мьютекс. Detached: при сбросе (tunDnsPoolReset) он
// увидит смену поколения и выбросит результат, ничего не трогая.
std::thread([ref, gen] {
    std::shared_ptr<mpx::H2Mux> mux = tunDnsPoolCreate(ref);
    std::shared_ptr<mpx::H2Mux> old;
    {
        std::lock_guard<std::mutex> g(g_tunDnsMu);
        if (g_tunDnsPool.gen != gen) {
            // Пока поднимали, туннель выключили или сменилась цепочка:
            // результат уже никому не нужен. Флаг pending снимаем только если
            // он наш — у более нового подъёма он свой (pendingGen).
            if (g_tunDnsPool.pending && g_tunDnsPool.pendingGen == gen)
                g_tunDnsPool.pending = false;
            mux.reset();
            return;
        }
        g_tunDnsPool.pending = false;
        old = std::move(g_tunDnsPool.mux);
        g_tunDnsPool.mux = mux;
        g_tunDnsPool.uid = mux ? ref.uid : -1;
        g_tunDnsPool.chain = ref.chain;
        g_tunDnsPool.domain = mux ? ref.domain : QString();
        g_tunDnsPool.nextTry = mux ? std::chrono::steady_clock::time_point{}
                                   : tunNow() + std::chrono::seconds(5);
    }
    if (mux) logm("Туннель: отдельное соединение для DNS поднято в фоне.");
    if (old && old != mux) old->close();
}).detach();
return true;
}

// Закрыть DNS-соединение (выключение TUN, ошибка самодиагностики).
void tunDnsPoolReset() {
std::shared_ptr<mpx::H2Mux> old;
{
    std::lock_guard<std::mutex> g(g_tunDnsMu);
    old = std::move(g_tunDnsPool.mux);
    const uint64_t gen = g_tunDnsPool.gen + 1;
    g_tunDnsPool = TunDnsPoolState{};
    // Новое поколение: подъём, начатый до сброса, свой результат выбросит и
    // pending не тронет (см. tunDnsPoolKick). pending здесь сбрасывается:
    // следующий подъём должен стартовать свободно.
    g_tunDnsPool.gen = gen;
}
if (old) old->close();
}

// Подсказки для Client::start: службе нужны постоянные /32-маршруты мимо TUN
// до IPv4 ВСЕХ узлов, которые могут оказаться первым звеном цепочки, а не
// только до текущего. Ротация/переобъявление переключают цепочку на другой
// сервер; если его IP не получил /32-обход, его TCP уходит в TUN (петля),
// цепочка умирает, и ПК остаётся без сети.
//
// Поэтому перечисляем все серверы из конфига (connect_ip), живые адреса
// звеньев (live_ip) и варианты выбора звеньев (choices), а домены без
// известного IP резолвим до включения TUN, пока системный DNS жив.
// Нераспознанные домены пропускаются с предупреждением в журнал: блокировать
// включение из-за одного недоступного имени нельзя.

bool tunChainHints(std::vector<TunServerHint>* out, QString* why) {
std::vector<ChainCfg> chains;
std::vector<ServerInfo> servers;
bool on = false;
{
    std::lock_guard<std::mutex> g(S->mu);
    on = S->enabled;
    chains = S->chains;
    servers = S->servers;
}
if (!on) {
    *why = "Сначала нажмите «Подключить»: туннель работает через маршрут.";
    return false;
}
bool ready = false;
for (const auto& c : chains)
    if (tunChainReady(c)) { ready = true; break; }
if (!ready) {
    *why = chains.empty()
               ? QString("Маршрута нет. Сначала нажмите «Подключить» и дождитесь надписи «Маршрут готов».")
               : QString("Маршрут ещё не готов. Дождитесь надписи «Маршрут готов» и повторите.");
    return false;
}
auto serverFor = [&](const QString& id, const QString& slot) -> const ServerInfo* {
    for (const auto& s : servers)
        if (s.id == id && (slot.isEmpty() || s.slot == slot)) return &s;
    return nullptr;
};
auto add = [&](const QString& connectIp, const QString& domain, const QString& liveIp) {
    TunServerHint h;
    h.connect_ip = connectIp.trimmed();
    h.domain = domain.trimmed();
    h.live_ip = liveIp.trimmed();
    if (h.connect_ip.isEmpty() && h.domain.isEmpty() && h.live_ip.isEmpty()) return;
    for (const auto& have : *out)
        if (have.connect_ip == h.connect_ip && have.domain == h.domain &&
            have.live_ip == h.live_ip)
            return;
    out->push_back(h);
};
// 1. Все серверы конфига. Если задан connect_ip, домены не нужны: TCP идёт
//    именно на этот адрес. Иначе резолвим домены.
for (const auto& s : servers) {
    if (!s.connect_ip.trimmed().isEmpty()) {
        add(s.connect_ip, QString(), QString());
        continue;
    }
    for (const QString& d : s.domains) add(QString(), d, QString());
}
// 2. Звенья и варианты выбора всех включённых цепочек, включая те, на
//    которые цепочка переключится при следующей ротации.
for (const auto& c : chains) {
    if (!c.enabled) continue;
    for (const auto& h : c.hops) {
        const ServerInfo* srv = serverFor(h.server_id, h.slot);
        QString domain = h.domain;
        if (domain.isEmpty() && srv && !srv->domains.isEmpty())
            domain = srv->domains.first();
        if (srv && !srv->connect_ip.trimmed().isEmpty())
            add(srv->connect_ip, QString(), h.live_ip);
        else
            add(QString(), domain, h.live_ip);
        for (const auto& ch : h.choices) {
            if (ch.server_id == h.server_id && ch.domain == h.domain) continue;
            if (ch.server_id.isEmpty() && ch.domain.isEmpty()) continue;
            const ServerInfo* cs = serverFor(ch.server_id, ch.slot);
            QString cd = ch.domain;
            if (cd.isEmpty() && cs && !cs->domains.isEmpty())
                cd = cs->domains.first();
            if (cs && !cs->connect_ip.trimmed().isEmpty())
                add(cs->connect_ip, QString(), QString());
            else
                add(QString(), cd, QString());
        }
    }
}
if (out->empty()) {
    *why = "В настройках нет серверов с известным адресом.";
    return false;
}
return true;
}

bool tunResolveHints(const std::vector<TunServerHint>& hints,
                 std::vector<std::wstring>* ips, QString* why) {
int skipped = 0;
auto addIp = [&](const QString& ip) {
    QHostAddress check(ip);
    if (check.protocol() != QAbstractSocket::IPv4Protocol) return;
    std::wstring w = ip.toStdWString();
    if (std::find(ips->begin(), ips->end(), w) == ips->end()) ips->push_back(w);
};
for (const auto& h : hints) {
    if (ips->size() >= lazeyka_tun::kMaxServerIps) break;
    QString ip = h.connect_ip.trimmed();
    if (ip.isEmpty()) ip = h.live_ip.trimmed();
    QHostAddress a(ip);
    if (ip.isEmpty() || a.protocol() != QAbstractSocket::IPv4Protocol) {
        ip.clear();
        // Домен может отдавать несколько A-записей (CDN/балансировщик):
        // обход нужен для всех, иначе часть подключений уйдёт в туннель.
        if (!h.domain.isEmpty()) {
            QHostInfo info = QHostInfo::fromName(h.domain);
            bool got4 = false;
            for (const QHostAddress& x : info.addresses()) {
                if (x.protocol() != QAbstractSocket::IPv4Protocol) continue;
                addIp(x.toString());
                got4 = true;
                if (ips->size() >= lazeyka_tun::kMaxServerIps) break;
            }
            if (got4 || ips->size() >= lazeyka_tun::kMaxServerIps) continue;
        }
        // Один нераспознанный узел не должен блокировать включение TUN:
        // без /32 его трафик просто пойдёт в туннель, а не мимо.
        ++skipped;
        QString label = !h.domain.isEmpty() ? h.domain
                      : !h.connect_ip.isEmpty() ? h.connect_ip : h.live_ip;
        logm(QString("Туннель: не удалось определить адрес «%1» — пропускаю "
                     "(соединение с ним пойдёт через туннель).")
                 .arg(label));
        continue;
    }
    addIp(ip);
}
if (ips->empty()) {
    *why = "не удалось определить адреса серверов маршрута";
    return false;
}
if (skipped > 0) {
    logm(QString("Туннель: не удалось определить адреса %1 серверов — "
                 "их соединения пойдут через туннель.")
             .arg(skipped));
}
return true;
}

// ===========================================================================
//  Выборочная маршрутизация в TUN: что через маршрут, что напрямую
// ===========================================================================
//
// В обычном режиме правила маршрута видит локальный прокси: он знает имя
// сайта из CONNECT/Host и процесс по таблице соединений. В TUN стек
// терминирует пакеты и отдаёт нам только адрес назначения. Поэтому:
//   * имя сайта берём из DNS-ответов, которые стек и так получает через
//     цепочку (см. TunCallbacks::resolveDns) — карта «адрес → имя» ниже;
//   * процесс определить нельзя, правила по программам в TUN не работают
//     (это ограничение, о нём честно сказано в журнале при включении);
//   * решение принимается теми же правилами, что и в обычном режиме
//     (ruleMatches из client_flows.cpp): имя сайта и сам адрес.
// Поток, не прошедший правила, ведётся напрямую: TUN-стек принимает TCP,
// а клиент открывает обычный сокет с этого компьютера. Чтобы такие пакеты
// не попали обратно в TUN, служба ставит на адрес маршрут /32 через
// физический шлюз (см. lazeyka_tun::Client::bypass_ipv4) — тогда сайт видит
// обычный IP пользователя.
// ---------------------------------------------------------------------------

// Адрес в сетевом порядке → «a.b.c.d».
QString tunIpText(uint32_t be) {
    return QString("%1.%2.%3.%4")
        .arg(be & 0xFF)
        .arg((be >> 8) & 0xFF)
        .arg((be >> 16) & 0xFF)
        .arg((be >> 24) & 0xFF);
}

// «a.b.c.d» → адрес в сетевом порядке. false — это не числовой IPv4
// (например, имя хоста).
bool tunParseIpText(const QString& text, uint32_t* outBe) {
    const QStringList parts = text.split('.');
    if (parts.size() != 4) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        bool ok = false;
        const int n = parts[i].toInt(&ok);
        if (!ok || n < 0 || n > 255) return false;
        v |= (uint32_t)n << (8 * i);
    }
    if (outBe) *outBe = v;
    return true;
}

// Карта «адрес → имя» из DNS-ответов. Живёт один сеанс TUN, чистится при
// переполнении: имена всё равно вернутся следующими запросами.
struct TunDnsNames {
    std::mutex mu;
    std::unordered_map<uint32_t, std::pair<QString,
        std::chrono::steady_clock::time_point>> byIp;

    void remember(const QString& name, uint32_t ipBe) {
        if (name.isEmpty() || ipBe == 0) return;
        std::lock_guard<std::mutex> g(mu);
        if (byIp.size() > 8192) byIp.clear();
        byIp[ipBe] = {name.toLower(), tunNow()};
    }
    QString find(uint32_t ipBe) {
        std::lock_guard<std::mutex> g(mu);
        auto it = byIp.find(ipBe);
        return it == byIp.end() ? QString() : it->second.first;
    }
    void clear() {
        std::lock_guard<std::mutex> g(mu);
        byIp.clear();
    }
};
TunDnsNames g_tunNames;

// Разбор DNS-ответа: имя из вопроса и IPv4 из A-записей. Всё, что не
// разобралось, просто даёт пустой результат — это только подсказка для
// правил, на передачу данных разбор не влияет.
bool tunDnsParseAnswer(const uint8_t* m, int len, QString* name,
                       std::vector<uint32_t>* ips) {
    if (!m || len < 12) return false;
    auto u16 = [](const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); };
    if ((u16(m + 2) & 0x8000) == 0) return false;  // это не ответ
    const int an = u16(m + 6);
    if (u16(m + 4) < 1 || an < 1) return false;
    size_t off = 12;
    QString label;
    for (int guard = 0; guard < 128 && off < (size_t)len; ++guard) {
        const uint8_t b = m[off];
        if (b == 0) { ++off; break; }
        if ((b & 0xC0) != 0 || off + 1 + b > (size_t)len) return false;
        if (!label.isEmpty()) label += '.';
        label += QString::fromLatin1(reinterpret_cast<const char*>(m + off + 1), b);
        off += 1 + b;
    }
    if (off + 4 > (size_t)len) return false;
    off += 4;  // тип и класс вопроса
    if (name) *name = label.toLower();
    for (int i = 0; i < an && off + 10 <= (size_t)len; ++i) {
        // Имя записи: либо указатель сжатия, либо обычная цепочка меток.
        if ((m[off] & 0xC0) == 0xC0) {
            off += 2;
        } else {
            for (int g = 0; g < 128 && off < (size_t)len; ++g) {
                const uint8_t b = m[off];
                if (b == 0) { ++off; break; }
                if ((b & 0xC0) != 0 || off + 1 + b > (size_t)len) return true;
                off += 1 + b;
            }
        }
        if (off + 10 > (size_t)len) break;
        const uint16_t type = u16(m + off);
        const uint16_t rdlen = u16(m + off + 8);
        off += 10;
        if (off + rdlen > (size_t)len) break;
        if (type == 1 && rdlen == 4 && ips) {
            uint32_t ip = 0;
            std::memcpy(&ip, m + off, 4);
            ips->push_back(ip);
        }
        off += rdlen;
    }
    return true;
}

// Куда вести соединение: kChain — через маршрут, kDirect — напрямую.
enum class TunRoute { kChain, kDirect };

struct TunChoice {
    TunRoute route = TunRoute::kChain;
    int uid = 0;      // >0 — цепочка, выбранная правилами; 0 — цепочка по умолчанию
    QString name;     // имя маршрута для журнала
    QString host;     // имя сайта, если удалось узнать
    QString proc;     // имя программы, если удалось узнать
};

// Есть ли у маршрута хоть одно правило: пустые строки и строки-заметки (#)
// правилами не считаются.
bool tunRuleHasEntries(const Rule& r) {
    auto any = [](const QStringList& xs) {
        for (const QString& s : xs)
            if (!ruleToken(s).isEmpty()) return true;
        return false;
    };
    return any(r.apps) || any(r.domains) || any(r.ips);
}

// Решение по соединению. Правила — те же, что в обычном режиме (ruleMatches
// из client_flows.cpp): выключенные маршруты не рассматриваем, «остальной
// трафик» (fallback) работает как в прокси-режиме. Программа приходит из
// TUN-стека по паре «адрес:порт» приложения (см. openTcpFrom), поэтому
// правила по программам в туннеле работают так же, как через системный прокси.
TunChoice tunChooseRoute(uint32_t ipBe, const QString& proc) {
    TunChoice out;
    out.proc = proc;
    out.host = g_tunNames.find(ipBe);
    std::vector<ChainCfg> chains;
    {
        std::lock_guard<std::mutex> g(S->mu);
        if (!S->enabled) return out;
        chains = S->chains;
    }
    // Что подставлять в правила: имя сайта, если оно известно из DNS-ответа,
    // иначе сам адрес — правила по адресам работают всегда.
    const QString ipText = tunIpText(ipBe);
    const QString hostKey = out.host.isEmpty() ? ipText : out.host;
    int fallbackUid = 0;
    QString fallbackName;
    bool anyRules = false;
    for (const auto& c : chains) {
        if (!c.enabled) continue;
        if (c.fallback) {
            anyRules = true;
            if (fallbackUid == 0) { fallbackUid = c.uid; fallbackName = c.name; }
            continue;
        }
        const bool has = tunRuleHasEntries(c.entry);
        if (has) anyRules = true;
        // Правило могло быть записано и адресом: проверяем и известное имя, и
        // сам адрес. Проверка по адресу нужна в любом случае — она же ловит
        // соединения без имени.
        const bool hit = ruleMatches(c.entry, proc, hostKey) ||
                         (!out.host.isEmpty() && ruleMatches(c.entry, proc, ipText));
        if (hit) {
            out.route = TunRoute::kChain;
            out.uid = c.uid;
            out.name = c.name;
            return out;
        }
    }
    // Ни в одном маршруте нет правил — через маршрут идёт всё. Иначе туннель
    // не проводил бы ни одного соединения, хотя его для этого и включают.
    if (!anyRules) {
        out.route = TunRoute::kChain;
        return out;
    }
    // Правил не совпало, но есть маршрут «весь остальной трафик».
    if (fallbackUid != 0) {
        out.route = TunRoute::kChain;
        out.uid = fallbackUid;
        out.name = fallbackName;
        return out;
    }
    // Остальное — напрямую, обычным сокетом мимо туннеля (как в прокси-режиме).
    out.route = TunRoute::kDirect;
    return out;
}

// Маршрут для DNS-запросов: верхний включённый, у которого стоит галочка «DNS
// идёт через эту цепочку». 0 — галочки нигде нет, DNS идёт прежним путём.
int tunDnsChainUid() {
    std::lock_guard<std::mutex> g(S->mu);
    for (const auto& c : S->chains) {
        if (!c.enabled || !c.dns_via_chain) continue;
        return c.uid;  // верхний по списку
    }
    return 0;
}

// Остановка рабочего потока без права удалить его живым.
//
// `delete` у работающего QThread — это не утечка и не «подождать ещё»: Qt на
// такой delete отвечает qFatal("QThread: Destroyed while thread is still
// running"), а qFatal на Windows = fail-fast 0xc0000602, то есть гибель всего
// процесса (и обрыв TUN, см. docs/журнал/crash-loop.md). Поэтому: ждём
// заведомо дольше самой длинной блокировки потока, а если он всё равно жив —
// отсоединяем и оставляем умирать самому. Возвращает true, если поток
// удалён, и false, если оставлен живым.
template <typename T>
bool waitThenDeleteThread(T*& th, int timeoutMs, const char* what) {
    if (!th) return true;
    if (th->wait(timeoutMs)) {
        delete th;
        th = nullptr;
        return true;
    }
    T* orphan = th;
    th = nullptr;
    orphan->setParent(nullptr);  // владелец больше никто: удалится сам
    QObject::connect(orphan, &QThread::finished, orphan, &QObject::deleteLater);
    logm(QString("Туннель: поток «%1» не завершился за %2 мс — оставлен "
                 "доживать сам (удалять работающий QThread нельзя).")
             .arg(QString::fromLatin1(what))
             .arg(timeoutMs));
    return false;
}

// Журнал от потоков прямых соединений: одинаковые строки не должны
// заполонить журнал при частых отказах.
void logThrottled(const QString& text) {
    static std::mutex mu;
    static std::chrono::steady_clock::time_point last{};
    static QString lastText;
    std::lock_guard<std::mutex> g(mu);
    const auto now = tunNow();
    if (text == lastText && now - last < std::chrono::seconds(10)) return;
    last = now;
    lastText = text;
    logm(text);
}

// Прямой TCP-поток: обычный сокет с этого компьютера. Адрес к этому времени
// уже выпущен мимо TUN (/32 через физический шлюз), иначе сокет попал бы в
// тот же TUN и зациклился.
class TunDirectTcp {
public:
    TunDirectTcp(uint32_t ipBe, uint16_t port) : ip_(ipBe), port_(port) {}
    ~TunDirectTcp() { stopThread(); }

    void start() {
        th_ = new Thread;
        th_->owner = this;
        th_->start();
    }
    // Приложение → сокет. false — буфер переполнен (backpressure стека).
    bool write(const uint8_t* data, int len) {
        if (len <= 0) return true;
        std::lock_guard<std::mutex> g(mu_);
        if (toSock_.size() + (size_t)len > kMaxBuf) return false;
        toSock_.insert(toSock_.end(), data, data + len);
        return true;
    }
    // Сокет → приложение. <0 — соединение закончилось.
    int read(uint8_t* buf, int cap) {
        std::lock_guard<std::mutex> g(mu_);
        if (!toApp_.empty()) {
            const int n = (int)std::min<size_t>((size_t)cap, toApp_.size());
            for (int i = 0; i < n; i++) buf[i] = toApp_[(size_t)i];
            toApp_.erase(toApp_.begin(), toApp_.begin() + n);
            return n;
        }
        if (done_) return -1;
        return 0;
    }
    bool finished() const { return done_.load(); }
    uint32_t ip() const { return ip_; }

private:
    struct Thread : QThread {
        TunDirectTcp* owner = nullptr;
        void run() override { owner->loop(); }
    };

    void loop() {
        QTcpSocket sock;
        sock.setProxy(QNetworkProxy::NoProxy);
        sock.connectToHost(QHostAddress(tunIpText(ip_)), port_);
        // Ожидание соединения разбито на шаги по kConnectStepMs с проверкой
        // stop_: иначе остановка режима ждала бы сокет целиком (до kConnectMs),
        // а поток, который не успел выйти, нельзя ни удалить, ни завершить.
        const auto connectDeadline = tunNow() + std::chrono::milliseconds(kConnectMs);
        while (!stop_.load()) {
            if (sock.waitForConnected(kConnectStepMs)) break;
            if (sock.state() != QAbstractSocket::ConnectingState &&
                sock.state() != QAbstractSocket::HostLookupState)
                break;  // отказ или уже подключён — ждать нечего
            if (tunNow() >= connectDeadline) break;
        }
        if (stop_.load() || sock.state() != QAbstractSocket::ConnectedState) {
            if (!stop_.load())
                logThrottled(QString("Туннель: %1:%2 не открывается напрямую (%3) — "
                                     "соединение сброшено.")
                                 .arg(tunIpText(ip_))
                                 .arg(port_)
                                 .arg(sock.errorString()));
            sock.abort();
            done_.store(true);
            return;
        }
        ok_.store(true);
        while (!stop_.load()) {
            std::vector<uint8_t> chunk;
            {
                std::lock_guard<std::mutex> g(mu_);
                if (!toSock_.empty()) {
                    chunk.assign(toSock_.begin(), toSock_.end());
                    toSock_.clear();
                }
            }
            if (!chunk.empty()) {
                sock.write(reinterpret_cast<const char*>(chunk.data()),
                           (qint64)chunk.size());
                sock.waitForBytesWritten(200);
            }
            if (sock.waitForReadyRead(15)) {
                const QByteArray in = sock.readAll();
                if (!in.isEmpty()) {
                    trafficDown.fetch_add((uint64_t)in.size());
                    std::lock_guard<std::mutex> g(mu_);
                    toApp_.insert(toApp_.end(), in.begin(), in.end());
                    if (toApp_.size() > kMaxBuf * 4) {
                        // Приложение не читает — не копим без предела.
                        toApp_.erase(toApp_.begin(),
                                     toApp_.begin() + (ptrdiff_t)(toApp_.size() / 2));
                    }
                }
            }
            if (sock.state() != QAbstractSocket::ConnectedState) break;
        }
        sock.abort();
        done_.store(true);
    }

    void stopThread() {
        stop_.store(true);
        // kConnectMs — самая длинная блокировка потока (шаг = kConnectStepMs,
        // поэтому реально выходит за ~0.3 с), kStopWaitMs взят с запасом.
        waitThenDeleteThread(th_, kStopWaitMs, "прямой TCP");
    }

    static constexpr size_t kMaxBuf = 1u << 20;  // 1 МиБ в каждую сторону
    static constexpr int kConnectMs = 8000;
    static constexpr int kConnectStepMs = 250;  // шаг ожидания с проверкой stop_
    static constexpr int kStopWaitMs = 9000;    // > kConnectMs

    uint32_t ip_ = 0;
    uint16_t port_ = 0;
    mutable std::mutex mu_;
    std::deque<uint8_t> toSock_;
    std::deque<uint8_t> toApp_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> done_{false};
    std::atomic<bool> ok_{false};
    Thread* th_ = nullptr;
};

// Прямой UDP-поток (QUIC и прочий UDP вне правил): одна датаграмма — одно
// сообщение. Сокет тоже обычный, адрес выпущен мимо TUN.
class TunDirectUdp {
public:
    TunDirectUdp(uint32_t ipBe, uint16_t port) : ip_(ipBe), port_(port) {}
    ~TunDirectUdp() { stopThread(); }

    void start() {
        th_ = new Thread;
        th_->owner = this;
        th_->start();
    }
    bool write(const uint8_t* data, int len) {
        if (len <= 0) return false;
        std::lock_guard<std::mutex> g(mu_);
        if (toSock_.size() >= 64) return false;  // очередь датаграмм
        toSock_.emplace_back(data, data + len);
        return true;
    }
    int read(uint8_t* buf, int cap) {
        std::lock_guard<std::mutex> g(mu_);
        if (!toApp_.empty()) {
            mpx::Bytes& dg = toApp_.front();
            const int n = (int)std::min<size_t>((size_t)cap, dg.size());
            if (n > 0) std::memcpy(buf, dg.data(), (size_t)n);
            toApp_.pop_front();
            return n;
        }
        if (done_) return -1;
        return 0;
    }
    uint32_t ip() const { return ip_; }

private:
    struct Thread : QThread {
        TunDirectUdp* owner = nullptr;
        void run() override { owner->loop(); }
    };
    friend struct Thread;

    void loop() {
        QUdpSocket sock;
        // Явная привязка: без неё сокет без адреса не получает ответные
        // датаграммы, и QUIC на прямом пути молчал бы в одну сторону.
        sock.bind(QHostAddress(QHostAddress::AnyIPv4), 0);
        const QHostAddress addr(tunIpText(ip_));
        while (!stop_.load()) {
            std::deque<mpx::Bytes> out;
            {
                std::lock_guard<std::mutex> g(mu_);
                out.swap(toSock_);
            }
            for (auto& dg : out) {
                sock.writeDatagram(reinterpret_cast<const char*>(dg.data()),
                                   (qint64)dg.size(), addr, port_);
            }
            while (sock.hasPendingDatagrams()) {
                QByteArray in;
                in.resize((int)sock.pendingDatagramSize());
                const qint64 n = sock.readDatagram(in.data(), in.size());
                if (n > 0) {
                    in.truncate((int)n);
                    trafficDown.fetch_add((uint64_t)n);
                    std::lock_guard<std::mutex> g(mu_);
                    if (toApp_.size() < 256)
                        toApp_.push_back(mpx::Bytes(in.begin(), in.end()));
                }
            }
            QThread::msleep(5);
        }
        done_.store(true);
    }

    void stopThread() {
        stop_.store(true);
        // Тело цикла просыпается каждые 5 мс и проверяет stop_, поэтому такой
        // запас времени заведомо достаточен; живой поток всё равно не удаляем.
        waitThenDeleteThread(th_, kStopWaitMs, "прямой UDP");
    }

    static constexpr int kStopWaitMs = 3000;

    uint32_t ip_ = 0;
    uint16_t port_ = 0;
    mutable std::mutex mu_;
    std::deque<mpx::Bytes> toSock_;
    std::deque<mpx::Bytes> toApp_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> done_{false};
    Thread* th_ = nullptr;
};

// Обёртки прямых потоков для колбэков стека: стек не владеет ими, клиент
// удаляет их по закрытию.
struct TunDirectTcpFlow : lazeyka_tun::TcpFlow {
    TunDirectTcp* conn = nullptr;
};

struct TunDirectUdpFlow : lazeyka_tun::UdpFlow {
    TunDirectUdp* conn = nullptr;
};

// ---- потоки цепочки для колбэков стека ------------------------------------
struct TunTcpFlow : lazeyka_tun::TcpFlow {
std::shared_ptr<mpx::H2Mux> pool;
int32_t sid = -1;
uint8_t key[32] = {};
std::array<uint8_t, 16> chain{};
mpx::Bytes raw;    // ещё не разобранные кадры MPX1
mpx::Bytes inbox;  // расшифрованные байты приложению
bool eof = false;
bool failed = false;
std::chrono::steady_clock::time_point last{};
// Счётчики для трассы LZ_TUN_TRACE=1.
std::string target;
std::chrono::steady_clock::time_point opened{};
uint64_t up_bytes = 0;    // приложение → цепочка
uint64_t down_bytes = 0;  // цепочка → приложение
uint32_t reads = 0;       // tcpRead, вернувших данные
uint32_t writes = 0;      // tcpWrite
uint32_t h2_reads = 0;    // непустых readStream
uint32_t frames = 0;      // разобранных кадров MPX1
bool raw_dumped = false;  // неполный/битый хвост уже описан в трассе
~TunTcpFlow() override {
    if (pool && sid >= 0) pool->closeStream(sid);
}
};

struct TunUdpFlow : lazeyka_tun::UdpFlow {
std::shared_ptr<mpx::H2Mux> pool;
int32_t sid = -1;
uint8_t key[32] = {};
std::array<uint8_t, 16> chain{};
mpx::Bytes raw;
std::deque<mpx::Bytes> datagrams;  // одна датаграмма = один кадр kData
bool eof = false;
bool failed = false;
std::chrono::steady_clock::time_point last{};
~TunUdpFlow() override {
    if (pool && sid >= 0) pool->closeStream(sid);
}
};

bool tunSendSealed(const std::shared_ptr<mpx::H2Mux>& pool, int32_t sid,
               const uint8_t key[32], const std::array<uint8_t, 16>& chain,
               uint8_t type, const uint8_t* data, size_t len) {
if (!pool || sid < 0) return false;
mpx::Bytes ct = mpx::seal(key, chain.data(), 16, data, len);
mpx::Frame f;
f.type = type;
f.chain = chain;
f.payload = std::move(ct);
mpx::Bytes enc;
mpx::append_frame(enc, f);
return pool->writeStream(sid, enc.data(), enc.size());
}

// Открыть поток общего соединения и послать kControl с JSON-описанием.
// muxOut — соединение, на котором открыт поток: читать и закрывать его нужно
// там же, ведь новые потоки раскидываются по группе round-robin.
bool tunOpenControl(const TunChainRef& ref, const QByteArray& meta, int32_t* sid,
                std::shared_ptr<mpx::H2Mux>* muxOut) {
if (!ref.ok || !ref.pool || ref.session.size() != 32) return false;
auto mux = ref.pool->pick();
if (!mux) {
    chainNeedsReannounce(ref.uid, ref.chain);
    return false;
}
int32_t id = mux->openStream("/api/v1/sync", "application/json");
if (id < 0) {
    chainNeedsReannounce(ref.uid, ref.chain);
    return false;
}
if (!tunSendSealed(mux, id, ref.session.data(), ref.chain, mpx::kControl,
                   (const uint8_t*)meta.data(), (size_t)meta.size())) {
    mux->closeStream(id);
    return false;
}
if (muxOut) *muxOut = mux;
*sid = id;
return true;
}

bool tunSendData(const std::shared_ptr<mpx::H2Mux>& mux, const TunChainRef& ref, int32_t sid,
             const uint8_t* data, size_t len) {
return tunSendSealed(mux, sid, ref.session.data(), ref.chain, mpx::kData, data, len);
}

// Краткое описание DNS-запроса для трассировки (LZ_TUN_TRACE=1): тип и имя.
// Нужно, чтобы разбирать «getaddrinfo висит»: видно, какие A/AAAA реально
// доходят до цепочки и что вернулось. В обычной работе не зовётся.
QString dnsQueryBrief(const uint8_t* q, int len) {
    if (!q || len < 12) return "?";
    size_t off = 12;
    QString name;
    for (int guard = 0; guard < 128 && off < (size_t)len; ++guard) {
        const uint8_t b = q[off];
        if (b == 0) { ++off; break; }
        if ((b & 0xC0) != 0) { off = (size_t)len; break; }
        if (off + 1 + (size_t)b > (size_t)len) { off = (size_t)len; break; }
        if (!name.isEmpty()) name += '.';
        name += QString::fromLatin1(reinterpret_cast<const char*>(q + off + 1), b);
        off += 1 + (size_t)b;
    }
    if (off + 4 > (size_t)len) return "?";
    const uint16_t qtype = (uint16_t)((q[off] << 8) | q[off + 1]);
    QString t;
    switch (qtype) {
    case 1: t = "A"; break;
    case 28: t = "AAAA"; break;
    case 5: t = "CNAME"; break;
    case 16: t = "TXT"; break;
    case 65: t = "HTTPS"; break;
    default: t = QString::number(qtype); break;
    }
    return t + " " + (name.isEmpty() ? QString("?") : name);
}

// Короткая сводка ответа для той же трассы: rcode и число записей.
QString dnsAnswerBrief(const mpx::Bytes& r) {
    if (r.size() < 12) return QString("короткий (%1 байт)").arg((int)r.size());
    const int rcode = r[3] & 0x0F;
    const int an = (r[6] << 8) | r[7];
    return QString("rcode=%1, записей=%2, %3 байт")
        .arg(rcode)
        .arg(an)
        .arg((int)r.size());
}

// DNS через UDP-релей цепочки (kControl proto=udp, кадр = датаграмма).
// Возвращает ответ; truncated=true — сервер пометил ответ как обрезанный,
// значит нужен TCP-путь. why — понятная причина отказа для журнала.
bool dnsOverUdp(const TunChainRef& ref, const uint8_t* query, int len,
            mpx::Bytes* resp, bool* truncated, int timeout_ms,
            QString* why) {
auto setWhy = [why](const QString& text) {
    if (why) *why = text;
};
int32_t sid = -1;
std::shared_ptr<mpx::H2Mux> mux;
if (!tunOpenControl(ref, QByteArray("{\"proto\":\"udp\",\"target\":\"") +
                             QByteArray(kDnsTarget) + QByteArray("\"}"), &sid, &mux)) {
    setWhy("не удалось открыть UDP-соединение через маршрут");
    return false;
}
bool got = false;
if (!tunSendData(mux, ref, sid, query, (size_t)len)) {
    setWhy("не удалось отправить UDP-запрос");
    mux->closeStream(sid);
    return false;
}
{
    mpx::Bytes raw;
    auto deadline = tunNow() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : kDnsUdpTimeoutMs);
    for (;;) {
        auto now = tunNow();
        if (now >= deadline) break;
        int wait = (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (wait < 1) wait = 1;
        uint8_t buf[4096];
        int n = mux->readStream(sid, buf, sizeof(buf), wait);
        if (n > 0) raw.insert(raw.end(), buf, buf + n);
        mpx::Frame fr;
        bool stop = false;
        while (mpx::take_frame(raw, fr)) {
            if (fr.type == mpx::kPad) continue;
            if (fr.type == mpx::kError) {
                // Сервер отказал (blocked target / udp resolve / udp
                // unreachable / unknown chain): без этого текста в журнале
                // отказ выглядел как молчаливый таймаут.
                std::string js(fr.payload.begin(), fr.payload.end());
                setWhy("сервер отклонил запрос");
                stop = true;
                break;
            }
            if (fr.type != mpx::kData) continue;
            mpx::Bytes plain = mpx::open_aead(ref.session.data(), ref.chain.data(), 16,
                                              fr.payload.data(), fr.payload.size());
            if (plain.size() < 12) continue;
            if (plain[0] != query[0] || plain[1] != query[1]) continue;
            if ((plain[2] & 0x80) == 0) continue;
            if (plain[2] & 0x02) *truncated = true;
            *resp = std::move(plain);
            got = true;
            stop = true;
            break;
        }
        if (stop) break;
        if (n == 0 || n == -1) {
            if (n == 0) setWhy("сервер закрыл соединение без ответа");
            break;
        }
    }
}
mux->closeStream(sid);
if (!got && why && why->isEmpty())
    setWhy(QString("нет ответа за %1 мс (UDP)")
               .arg(timeout_ms > 0 ? timeout_ms : kDnsUdpTimeoutMs));
return got;
}

// DNS через обычный TCP-поток цепочки (2-байтовый префикс длины, как в RFC).
bool dnsOverTcp(const TunChainRef& ref, const uint8_t* query, int len,
            mpx::Bytes* resp, int timeout_ms, QString* why) {
auto setWhy = [why](const QString& text) {
    if (why) *why = text;
};
int32_t sid = -1;
std::shared_ptr<mpx::H2Mux> mux;
if (!tunOpenControl(ref, QByteArray("{\"proto\":\"tcp\",\"target\":\"") +
                             QByteArray(kDnsTarget) + QByteArray("\"}"), &sid, &mux)) {
    setWhy("не удалось открыть соединение через маршрут");
    return false;
}
bool got = false;
mpx::Bytes msg;
msg.reserve((size_t)len + 2);
msg.push_back((uint8_t)((len >> 8) & 0xFF));
msg.push_back((uint8_t)(len & 0xFF));
msg.insert(msg.end(), query, query + len);
if (!tunSendData(mux, ref, sid, msg.data(), msg.size())) {
    setWhy("не удалось отправить запрос");
    mux->closeStream(sid);
    return false;
}
{
    mpx::Bytes raw;
    mpx::Bytes stream;
    auto deadline = tunNow() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : kDnsTcpTimeoutMs);
    for (;;) {
        auto now = tunNow();
        if (now >= deadline) break;
        int wait = (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (wait < 1) wait = 1;
        uint8_t buf[4096];
        int n = mux->readStream(sid, buf, sizeof(buf), wait);
        if (n > 0) raw.insert(raw.end(), buf, buf + n);
        mpx::Frame fr;
        bool stop = false;
        while (mpx::take_frame(raw, fr)) {
            if (fr.type == mpx::kPad) continue;
            if (fr.type == mpx::kError) {
                std::string js(fr.payload.begin(), fr.payload.end());
                setWhy("сервер отклонил запрос");
                stop = true;
                break;
            }
            if (fr.type != mpx::kData) continue;
            mpx::Bytes plain = mpx::open_aead(ref.session.data(), ref.chain.data(), 16,
                                              fr.payload.data(), fr.payload.size());
            if (!plain.empty()) stream.insert(stream.end(), plain.begin(), plain.end());
        }
        if (stream.size() >= 2) {
            size_t need = ((size_t)stream[0] << 8) | stream[1];
            if (need < 12) {
                setWhy("сервер вернул непонятный ответ (длина " +
                       QString::number((qulonglong)need) + ")");
                stop = true;
            } else if (stream.size() >= 2 + need) {
                resp->assign(stream.begin() + 2, stream.begin() + 2 + (ptrdiff_t)need);
                got = true;
                stop = true;
            }
        }
        if (stop) break;
        if (n == 0 || n == -1) {
            if (n == 0) setWhy("сервер закрыл соединение без ответа");
            break;
        }
    }
}
mux->closeStream(sid);
if (!got && why && why->isEmpty())
    setWhy(QString("нет ответа за %1 мс (TCP)")
               .arg(timeout_ms > 0 ? timeout_ms : kDnsTcpTimeoutMs));
return got;
}

// Чем закончился последний resolveDns. Нужно самодиагностике, чтобы отличить
// «маршрут не работает» (цепочка молчала весь бюджет — таймаут) от «маршрут
// работает, а DNS не дал годного ответа» (SERVFAIL резолвера, подмена-заглушка,
// отказ сервера цепочки). Во втором случае гасить рабочий туннель нельзя:
// сеть через него ходит, страдает только резолв имён.
enum class TunDnsFail {
kNone,      // ответа ещё не было
kSilent,    // ответа нет: таймаут или не открылось соединение через маршрут
kAnswered,  // цепочка ответила (в том числе SERVFAIL/мусором/отказом)
};

// Колбэки стека поверх общего соединения v2. Все вызовы — из потока TUN.
class TunCallbacks : public lazeyka_tun::StackCallbacks {
public:
TunCallbacks() { traceOn_ = qEnvironmentVariableIsSet("LZ_TUN_TRACE"); }
~TunCallbacks() override {
    for (auto* f : tcpLive_) delete f;
    tcpLive_.clear();
    for (auto* f : udpLive_) delete f;
    udpLive_.clear();
    // Прямые потоки держат собственные сокеты и свои потоки: закрываем их
    // явно, иначе после выключения TUN остались бы открытые соединения.
    for (auto* f : directLive_) {
        delete f->conn;
        delete f;
    }
    directLive_.clear();
    for (auto* f : directUdpLive_) {
        delete f->conn;
        delete f;
    }
    directUdpLive_.clear();
    g_tunNames.clear();
}

// Итог последнего resolveDns — для самодиагностики (см. TunDnsFail).
TunDnsFail dnsFailKind() const { return dnsFail_; }
// Перед каждой проверкой сбрасываем итог: иначе отказ без вызова resolveDns
// выглядел бы как «цепочка ответила».
void resetDnsFail() { dnsFail_ = TunDnsFail::kNone; }

// Трасса стека (LZ_TUN_TRACE=1): строка о TCP-потоке и пакетах в TUN.
void trace(const char* text) override {
    if (traceOn_ && text) logm(QString("TUN-трасса: ") + QString::fromUtf8(text));
}

void setRef(const TunChainRef& ref) { ref_ = ref; }
// Состояние службы: по нему выпускаем адреса мимо туннеля. Указатель живёт
// столько же, сколько сеанс (см. runAttempt), вызовы — только из TUN-потока.
void setService(lazeyka_tun::Client* svc) { svc_ = svc; }
// Снимок цепочек «uid → готовое соединение»: правила маршрута решают, какую
// цепочку вести. Обновляется рабочим циклом раз в секунду.
void setChainRefs(const std::vector<std::pair<int, TunChainRef>>& refs) {
    refs_ = refs;
}

// Выпустить адрес мимо TUN (первый поток к нему) — тем самым сайт увидит
// обычный IP пользователя. Второй и следующие потоки к тому же адресу
// маршрут не трогают: он уже стоит.
bool bypassAcquire(uint32_t ipBe) {
    {
        std::lock_guard<std::mutex> g(bypassMu_);
        auto it = bypass_.find(ipBe);
        if (it != bypass_.end()) {
            ++it->second.first;      // счётчик потоков
            it->second.second = tunNow();
            return true;
        }
    }
    if (!svc_) return false;
    std::wstring err;
    if (!svc_->bypass_ipv4(ipBe, true, &err, 2000)) {
        logThrottled(QString("Туннель: не удалось выпустить %1 мимо туннеля (%2) — "
                             "соединение пойдёт через маршрут.")
                         .arg(tunIpText(ipBe))
                         .arg(QString::fromStdWString(err)));
        return false;
    }
    {
        std::lock_guard<std::mutex> g(bypassMu_);
        bypass_[ipBe] = {1, tunNow()};
    }
    return true;
}

void bypassRelease(uint32_t ipBe) {
    std::lock_guard<std::mutex> g(bypassMu_);
    auto it = bypass_.find(ipBe);
    if (it == bypass_.end()) return;
    if (it->second.first > 0) --it->second.first;
    it->second.second = tunNow();
}

// Снять /32, которыми давно не пользуются: иначе таблица маршрутов растёт
// вместе с числом посещённых сайтов.
void sweepBypass() {
    if (!svc_) return;
    const auto now = tunNow();
    std::vector<uint32_t> drop;
    {
        std::lock_guard<std::mutex> g(bypassMu_);
        for (const auto& kv : bypass_) {
            if (kv.second.first == 0 &&
                now - kv.second.second > std::chrono::minutes(kBypassIdleMinutes))
                drop.push_back(kv.first);
        }
        for (uint32_t ip : drop) bypass_.erase(ip);
    }
    for (uint32_t ip : drop) svc_->bypass_ipv4(ip, false, nullptr, 1000);
}

bool openTcpFrom(const std::string& host, uint16_t port, uint32_t srcIp,
                 uint16_t srcPort, lazeyka_tun::TcpFlow*& out) override {
    // Программа-отправитель: по паре «адрес:порт» приложения в таблице
    // соединений Windows (см. processNameByEndpoint). Именно так правила по
    // программам работают в TUN — процесс определяется, а не угадывается.
    return openTcpTo(host, port, processNameByEndpoint(srcIp, srcPort, false), out);
}

bool openTcp(const std::string& host, uint16_t port, lazeyka_tun::TcpFlow*& out) override {
    // Путь без адреса приложения (синтетические пакеты самодиагностики):
    // работают только правила по сайтам и адресам.
    return openTcpTo(host, port, QString(), out);
}

bool openTcpTo(const std::string& host, uint16_t port, const QString& proc,
               lazeyka_tun::TcpFlow*& out) {
    TunCbScope scope(kCbOpenTcp);
    out = nullptr;
    const auto openedAt = tunNow();
    const QString target = QString::fromStdString(host) + ":" + QString::number(port);
    // Правила маршрута: совпало — через цепочку, нет — напрямую (обычный
    // сокет мимо туннеля). Решение — tunChooseRoute, см. начало раздела.
    uint32_t ipBe = 0;
    TunChoice choice;
    if (tunParseIpText(QString::fromStdString(host), &ipBe)) {
        choice = tunChooseRoute(ipBe, proc);
        noteRouteDecision(target, choice);
    }
    if (choice.route == TunRoute::kDirect) {
        if (!bypassAcquire(ipBe)) {
            // Маршрут мимо туннеля не встал: без него обычный сокет ушёл бы
            // обратно в TUN. Честнее сбросить соединение, чем зациклить его.
            noteFail();
            return false;
        }
        auto* f = new (std::nothrow) TunDirectTcpFlow();
        if (!f) {
            bypassRelease(ipBe);
            return false;
        }
        f->conn = new TunDirectTcp(ipBe, port);
        f->conn->start();
        directLive_.push_back(f);
        out = f;
        return true;
    }
    // Цепочка: правило могло указать на конкретный маршрут, иначе — прежний.
    TunChainRef ref = ref_;
    if (choice.uid > 0) {
        for (const auto& r : refs_)
            if (r.first == choice.uid && r.second.ok) { ref = r.second; break; }
    }
    // Без живого общего соединения не открываем поток и не ждём пул:
    // раньше каждый SYN мог вставать на секунды, а стек (и TUN-поток)
    // всё это время стоял.
    // Проверяем именно выбранное соединение (ref), а не прежнее ref_:
    // после выборочной маршрутизации это разные цепочки, и снимок refs_
    // живёт до секунды. Мёртвый пул выбранной цепочки проходил проверку по
    // чужому ref_ и поток уходил в никуда: kControl отправлен, ответов нет,
    // приложение молча ждёт до своего таймаута (curl получал 000).
    if (!ref.ok || !ref.pool || ref.pool->aliveCount() == 0 ||
        ref.session.size() != 32) {
        noteFail();
        return false;
    }
    auto mux = ref.pool->pick();
    if (!mux) { noteFail(); return false; }
    auto* f = new (std::nothrow) TunTcpFlow();
    if (!f) return false;
    f->pool = mux;
    f->chain = ref.chain;
    std::memcpy(f->key, ref.session.data(), 32);
    f->target = host + ":" + std::to_string((unsigned)port);
    f->opened = openedAt;
    f->sid = f->pool->openStream("/api/v1/sync", "application/json");
    if (f->sid < 0) {
        delete f;
        chainNeedsReannounce(ref.uid, ref.chain);
        noteFail();
        return false;
    }
    QByteArray meta = QString("{\"proto\":\"tcp\",\"target\":\"%1\"}").arg(target).toUtf8();
    if (!tunSendSealed(f->pool, f->sid, f->key, f->chain, mpx::kControl,
                       (const uint8_t*)meta.data(), (size_t)meta.size())) {
        delete f;
        noteFail();
        return false;
    }
    f->last = tunNow();
    tcpLive_.push_back(f);
    out = f;
    if (traceOn_) {
        tracef(QString("openTcp %1 → поток %2 на соединении %3, kControl "
                       "отправлен за %4 мс")
                   .arg(target)
                   .arg(f->sid)
                   .arg((quintptr)f->pool.get(), 0, 16)
                   .arg((int)std::chrono::duration_cast<std::chrono::milliseconds>(
                            tunNow() - openedAt)
                            .count()));
    }
    return true;
}

int tcpRead(lazeyka_tun::TcpFlow* flow, uint8_t* buf, int cap) override {
    TunCbScope scope(kCbTcpRead);
    if (auto* d = dynamic_cast<TunDirectTcpFlow*>(flow)) {
        if (!d->conn || !buf || cap <= 0) return -1;
        return d->conn->read(buf, cap);
    }
    auto* f = static_cast<TunTcpFlow*>(flow);
    if (!f || !buf || cap <= 0) return -1;
    const int st = pumpTcp(*f);
    if (!f->inbox.empty()) {
        int n = std::min<int>(cap, (int)f->inbox.size());
        std::memcpy(buf, f->inbox.data(), (size_t)n);
        f->inbox.erase(f->inbox.begin(), f->inbox.begin() + n);
        f->last = tunNow();
        ++f->reads;
        if (traceOn_ && (f->reads <= 12 || f->reads % 32 == 0)) {
            tracef(QString("%1: tcpRead отдал стеку %2 байт (чтение #%3, "
                           "в inbox осталось %4)")
                       .arg(QString::fromStdString(f->target))
                       .arg(n)
                       .arg(f->reads)
                       .arg((int)f->inbox.size()));
        }
        return n;
    }
    return (int)st < 0 ? -1 : 0;
}
bool tcpWrite(lazeyka_tun::TcpFlow* flow, const uint8_t* data, int len) override {
    TunCbScope scope(kCbTcpWrite);
    if (auto* d = dynamic_cast<TunDirectTcpFlow*>(flow)) {
        if (!d->conn || !data || len <= 0) return false;
        if (!d->conn->write(data, len)) return false;
        trafficUp.fetch_add((uint64_t)len);
        return true;
    }
    auto* f = static_cast<TunTcpFlow*>(flow);
    if (!f || !data || len <= 0) return false;
    size_t off = 0;
    while (off < (size_t)len) {
        size_t chunk = std::min<size_t>((size_t)len - off, 8192);
        if (!tunSendSealed(f->pool, f->sid, f->key, f->chain, mpx::kData,
                           data + off, chunk))
            return false;
        off += chunk;
    }
    trafficUp.fetch_add((uint64_t)len);
    f->up_bytes += (uint64_t)len;
    ++f->writes;
    if (traceOn_ && (f->writes <= 12 || f->writes % 32 == 0)) {
        tracef(QString("%1: tcpWrite принял %2 байт (передача #%3)")
                   .arg(QString::fromStdString(f->target))
                   .arg(len)
                   .arg(f->writes));
    }
    f->last = tunNow();
    return true;
}

void tcpClose(lazeyka_tun::TcpFlow* flow) override {
    TunCbScope scope(kCbTcpClose);
    if (auto* d = dynamic_cast<TunDirectTcpFlow*>(flow)) {
        // Прямой поток живёт своим сокетом: освобождаем его и счётчик адреса,
        // чтобы /32 когда-нибудь снялся (см. sweepBypass).
        if (d->conn) {
            bypassRelease(d->conn->ip());
            delete d->conn;  // останавливает поток и закрывает сокет
            d->conn = nullptr;
        }
        eraseLive(directLive_, d);
        delete d;
        return;
    }
    auto* f = static_cast<TunTcpFlow*>(flow);
    if (!f) return;
    if (traceOn_) {
        tracef(QString("%1: закрытие потока %2 через %3 мс (app→chain %4, "
                       "chain→app %5, чтений %6, записей %7, кадров %8, "
                       "eof=%9 failed=%10)")
                   .arg(QString::fromStdString(f->target))
                   .arg(f->sid)
                   .arg((int)std::chrono::duration_cast<std::chrono::milliseconds>(
                            tunNow() - f->opened)
                            .count())
                   .arg((qulonglong)f->up_bytes)
                   .arg((qulonglong)f->down_bytes)
                   .arg(f->reads)
                   .arg(f->writes)
                   .arg(f->frames)
                   .arg(f->eof ? 1 : 0)
                   .arg(f->failed ? 1 : 0));
    }
    eraseLive(tcpLive_, f);
    delete f;
}

bool openUdpFrom(const std::string& host, uint16_t port, uint32_t srcIp,
                 uint16_t srcPort, lazeyka_tun::UdpFlow*& out) override {
    return openUdpTo(host, port, processNameByEndpoint(srcIp, srcPort, true), out);
}

bool openUdp(const std::string& host, uint16_t port, lazeyka_tun::UdpFlow*& out) override {
    return openUdpTo(host, port, QString(), out);
}

bool openUdpTo(const std::string& host, uint16_t port, const QString& proc,
               lazeyka_tun::UdpFlow*& out) {
    TunCbScope scope(kCbOpenUdp);
    out = nullptr;
    // Правила — как и для TCP: совпало — через цепочку, нет — напрямую.
    // Прямой UDP важен для QUIC: иначе сайт вне списков открывался бы по UDP
    // через маршрут и показывал адрес сервера.
    uint32_t ipBe = 0;
    TunChoice choice;
    if (tunParseIpText(QString::fromStdString(host), &ipBe)) {
        choice = tunChooseRoute(ipBe, proc);
        noteRouteDecision(QString::fromStdString(host) + ":" +
                              QString::number(port) + " (UDP)",
                          choice);
    }
    if (choice.route == TunRoute::kDirect) {
        if (!bypassAcquire(ipBe)) {
            noteFail();
            return false;
        }
        auto* f = new (std::nothrow) TunDirectUdpFlow();
        if (!f) {
            bypassRelease(ipBe);
            return false;
        }
        f->conn = new TunDirectUdp(ipBe, port);
        f->conn->start();
        directUdpLive_.push_back(f);
        out = f;
        return true;
    }
    TunChainRef ref = ref_;
    if (choice.uid > 0) {
        for (const auto& r : refs_)
            if (r.first == choice.uid && r.second.ok) { ref = r.second; break; }
    }
    // Старый узел не умеет UDP-релей: датаграммы не открываем, приложение
    // получит поведение «UDP не проходит» (DNS при этом идёт TCP-путём).
    // Как и для TCP, без живого пула отвечаем сразу, не ожидая. Живость
    // проверяем у выбранного соединения (ref), а не у прежнего ref_ — см.
    // openTcpTo.
    if (!ref.ok || !ref.pool || ref.pool->aliveCount() == 0 ||
        !ref.udp_ok || ref.session.size() != 32) {
        noteFail();
        return false;
    }
    auto mux = ref.pool->pick();
    if (!mux) { noteFail(); return false; }
    auto* f = new (std::nothrow) TunUdpFlow();
    if (!f) return false;
    f->pool = mux;
    f->chain = ref.chain;
    std::memcpy(f->key, ref.session.data(), 32);
    f->sid = f->pool->openStream("/api/v1/sync", "application/json");
    if (f->sid < 0) {
        delete f;
        chainNeedsReannounce(ref.uid, ref.chain);
        noteFail();
        return false;
    }
    QString target = QString::fromStdString(host) + ":" + QString::number(port);
    QByteArray meta = QString("{\"proto\":\"udp\",\"target\":\"%1\"}").arg(target).toUtf8();
    if (!tunSendSealed(f->pool, f->sid, f->key, f->chain, mpx::kControl,
                       (const uint8_t*)meta.data(), (size_t)meta.size())) {
        delete f;
        noteFail();
        return false;
    }
    f->last = tunNow();
    udpLive_.push_back(f);
    out = f;
    return true;
}

int udpRead(lazeyka_tun::UdpFlow* flow, uint8_t* buf, int cap) override {
    TunCbScope scope(kCbUdpRead);
    if (auto* d = dynamic_cast<TunDirectUdpFlow*>(flow)) {
        if (!d->conn || !buf || cap <= 0) return -1;
        return d->conn->read(buf, cap);
    }
    auto* f = static_cast<TunUdpFlow*>(flow);
    if (!f || !buf || cap <= 0) return -1;
    if (!f->failed && !f->eof && f->datagrams.empty() &&
        tunNow() - f->last > std::chrono::seconds(kUdpIdleSecs)) {
        // Сервер закрывает такой поток сам через 45 с; закрываем и мы,
        // чтобы не держать H2-поток до таймаута стека.
        f->failed = true;
    }
    int st = pumpUdp(*f);
    if (!f->datagrams.empty()) {
        mpx::Bytes& dg = f->datagrams.front();
        int n = std::min<int>(cap, (int)dg.size());
        if (n > 0) std::memcpy(buf, dg.data(), (size_t)n);
        f->datagrams.pop_front();
        f->last = tunNow();
        return n;
    }
    return st < 0 ? -1 : 0;
}

bool udpWrite(lazeyka_tun::UdpFlow* flow, const uint8_t* data, int len) override {
    TunCbScope scope(kCbUdpWrite);
    if (auto* d = dynamic_cast<TunDirectUdpFlow*>(flow)) {
        if (!d->conn || !data || len <= 0) return false;
        if (!d->conn->write(data, len)) return false;
        trafficUp.fetch_add((uint64_t)len);
        return true;
    }
    auto* f = static_cast<TunUdpFlow*>(flow);
    if (!f || !data || len <= 0) return false;
    if ((size_t)len > kUdpMaxPayload) return false;  // предел сервера
    if (!tunSendSealed(f->pool, f->sid, f->key, f->chain, mpx::kData, data, (size_t)len))
        return false;
    trafficUp.fetch_add((uint64_t)len);
    f->last = tunNow();
    return true;
}

void udpClose(lazeyka_tun::UdpFlow* flow) override {
    TunCbScope scope(kCbUdpClose);
    if (auto* d = dynamic_cast<TunDirectUdpFlow*>(flow)) {
        if (d->conn) {
            bypassRelease(d->conn->ip());
            delete d->conn;
            d->conn = nullptr;
        }
        eraseLive(directUdpLive_, d);
        delete d;
        return;
    }
    auto* f = static_cast<TunUdpFlow*>(flow);
    if (!f) return;
    eraseLive(udpLive_, f);
    delete f;
}

int resolveDns(const uint8_t* query, int len, uint8_t* answer, int cap) override {
    TunCbScope scope(kCbDns);
    if (!query || len < 12 || !answer || cap <= 0) return 0;
    // Трассировка DNS — только по LZ_TUN_TRACE=1 (диагностика «по имени не
    // открывается»: видно, какие запросы дошли до цепочки и что вернулось).
    const bool trace = qEnvironmentVariableIsSet("LZ_TUN_TRACE");
    const QString brief = trace ? dnsQueryBrief(query, len) : QString();
    auto traceLog = [&](const QString& text) {
        if (trace) logm("DNS-трасса: " + text);
    };
    // AAAA (IPv6) в TUN-стеке не обслуживается: Windows/getaddrinfo ждёт
    // ответа и висит, поэтому сразу отдаём пустой NOERROR (NODATA). Клиент
    // перейдёт на A-запись, IPv6-трафик всё равно блокируется.
    {
        size_t off = 12;
        for (int guard = 0; guard < 128 && off < (size_t)len; ++guard) {
            const uint8_t b = query[off];
            if (b == 0) { ++off; break; }
            if ((b & 0xC0) != 0 || off + 1 + (size_t)b > (size_t)len) { off = (size_t)len; break; }
            off += 1 + (size_t)b;
        }
        if (off + 4 <= (size_t)len && off + 12 <= (size_t)cap) {
            const uint16_t qtype = (uint16_t)((query[off] << 8) | query[off + 1]);
            if (qtype == 28) {
                const size_t qlen = off + 4;
                std::memcpy(answer, query, qlen);
                answer[2] = (uint8_t)(0x80 | (query[2] & 0x01));  // QR + RD
                answer[3] = 0x80;  // RA
                answer[6] = answer[7] = 0;   // ancount
                answer[8] = answer[9] = 0;   // nscount
                answer[10] = answer[11] = 0; // arcount
                traceLog(brief + " — AAAA: пустой NOERROR");
                return (int)qlen;
            }
        }
    }
    TunChainRef ref = ref_;
    // Галочка «DNS идёт через эту цепочку»: запрос уходит через верхний
    // включённый маршрут с этой галочкой, а не через маршрут по умолчанию.
    // Нет галочек нигде — всё как раньше, через текущий маршрут.
    {
        const int dnsUid = tunDnsChainUid();
        if (dnsUid > 0 && dnsUid != ref_.uid) {
            for (const auto& r : refs_)
                if (r.first == dnsUid && r.second.ok) { ref = r.second; break; }
        }
    }
    // Нет живого пула — сразу SERVFAIL, без единого ожидания. Для
    // самодиагностики это молчание маршрута, а не ответ цепочки.
    if (!ref.ok || !ref.pool || ref.pool->aliveCount() == 0 ||
        ref.session.size() != 32) {
        dnsFail_ = TunDnsFail::kSilent;
        traceLog(brief + " — нет живого пула, SERVFAIL");
        return 0;
    }
    // DNS идёт через отдельное соединение, если оно поднято: в общем пуле
    // запрос встаёт в очередь за пользовательским трафиком (см.
    // tunDnsPoolFor). Если отдельного соединения нет — общий пул, как
    // раньше.
    TunChainRef dnsRef = ref;
    if (ref.dnsPool && ref.dnsPool->alive()) {
        // Отдельное соединение для DNS оборачиваем в группу из одного
        // элемента: дальше весь код работает с группой единообразно.
        auto only = std::make_shared<MuxGroup>();
        only->add(ref.dnsPool);
        dnsRef.pool = only;
    }
    const auto started = tunNow();
    auto elapsedMs = [&] {
        return (int)std::chrono::duration_cast<std::chrono::milliseconds>(
                   tunNow() - started)
            .count();
    };
    auto remainMs = [&] { return kDnsTotalBudgetMs - elapsedMs(); };
    // Предохранитель после серии неудач: не тратим полный бюджет на каждый
    // запрос, иначе очередь DNS-пакетов держит TUN-поток десятками секунд.
    const bool quick = dnsFails_ >= kDnsQuickAfterFails;
    mpx::Bytes resp;
    bool truncated = false;
    bool got = false;
    QString why;
    if (ref.udp_ok && remainMs() > 0) {
        int udpMs = std::min(quick ? kDnsQuickBudgetMs : kDnsUdpTimeoutMs, remainMs());
        if (udpMs > 0) {
            QString udpWhy;
            got = dnsOverUdp(dnsRef, query, len, &resp, &truncated, udpMs, &udpWhy);
            if (!got) why = udpWhy;
        }
    } else if (!ref.udp_ok) {
        why = "узел не подтвердил UDP-релей (ack без udp)";
    }
    // Обрезанный/пустой UDP-ответ повторяем TCP-путём: там DNS без лимита
    // датаграммы. Остаток общего бюджета (всего ≤4 с) — на TCP.
    if ((!got || truncated || resp.size() < 12) && remainMs() > 50) {
        int tcpMs = std::min(quick ? kDnsQuickBudgetMs : kDnsTcpTimeoutMs, remainMs());
        mpx::Bytes tcp;
        QString tcpWhy;
        if (tcpMs > 0 && dnsOverTcp(dnsRef, query, len, &tcp, tcpMs, &tcpWhy) &&
            !tcp.empty()) {
            resp = std::move(tcp);
            got = true;
        } else if (!tcpWhy.isEmpty()) {
            why = why.isEmpty() ? tcpWhy : (why + "; " + tcpWhy);
        }
    }
    if (!got || resp.size() < 12) {
        ++dnsFails_;
        // Ответа нет совсем, но причина разная: сервер цепочки мог ответить
        // отказом (kError) — тогда маршрут жив, а DNS не работает; либо
        // цепочка молчала весь бюджет — тогда не работает сам маршрут.
        dnsFail_ = why.contains("сервер отклонил") ||
                           why.contains("непонятный ответ")
                       ? TunDnsFail::kAnswered
                       : TunDnsFail::kSilent;
        traceLog(brief + QString(" — нет ответа за %1 мс (%2), SERVFAIL")
                             .arg(elapsedMs())
                             .arg(why.isEmpty() ? QString("ответа нет") : why));
        if (tunNow() - lastDnsLog_ > std::chrono::seconds(30)) {
            lastDnsLog_ = tunNow();
            logm(QString("Туннель: DNS-запрос через маршрут не удался за %1 мс, "
                         "программа получит ошибку DNS. Причина: %2")
                     .arg(elapsedMs())
                     .arg(why.isEmpty() ? QString("ответа нет") : why));
        }
        return 0;
    }
    dnsFails_ = 0;
    // Ответ пришёл: маршрут рабочий. Даже SERVFAIL (rcode=2) — это ответ
    // резолвера выше по цепочке, а не сломанный туннель; самодиагностика
    // такой случай отказом не считает (см. TunDnsFail).
    dnsFail_ = TunDnsFail::kAnswered;
    int n = (int)std::min<size_t>(resp.size(), (size_t)cap);
    std::memcpy(answer, resp.data(), (size_t)n);
    // Выборочная маршрутизация: запоминаем пары «имя → адрес» из ответа.
    // Пакет SYN от приложения придёт уже только с адресом, и по этой карте
    // видно, какой это сайт, а значит — подходит он под правила или нет.
    {
        QString name;
        std::vector<uint32_t> ips;
        if (tunDnsParseAnswer(answer, n, &name, &ips)) {
            for (uint32_t ip : ips) g_tunNames.remember(name, ip);
        }
    }
    traceLog(brief + QString(" — %1 за %2 мс")
                         .arg(dnsAnswerBrief(resp))
                         .arg(elapsedMs()));
    return n;
}

private:
bool usable() const {
    return ref_.ok && ref_.pool && ref_.pool->aliveCount() > 0 && ref_.session.size() == 32;
}

void noteFail() {
    auto now = tunNow();
    if (now - lastFailLog_ < std::chrono::seconds(10)) return;
    lastFailLog_ = now;
    logm(ref_.ok ? "Туннель: соединение не открылось — связь с маршрутом недоступна."
                 : "Туннель: соединение не открылось — маршрут ещё не готов.");
}

// Журнал решения по соединению — теми же словами, что в обычном режиме
// («идёт через Маршрут N» / «идёт напрямую»), чтобы поведение было понятно
// и в TUN. Одинаковые пары «куда, как» пишем не чаще раза в 30 с: браузер
// открывает десятки соединений к одному сайту.
void noteRouteDecision(const QString& target, const TunChoice& choice) {
    QString text;
    if (choice.route == TunRoute::kDirect) {
        text = QString("Туннель: %1 идёт напрямую%2.")
                   .arg(target,
                        choice.host.isEmpty()
                            ? QString()
                            : " («" + choice.host + "» вне правил маршрута)");
    } else {
        text = QString("Туннель: %1 идёт через маршрут%2.")
                   .arg(target,
                        choice.name.isEmpty()
                            ? QString()
                            : " «" + choice.name + "»");
        if (choice.uid == 0)
            text += " — правил в маршрутах нет, забираем весь трафик";
    }
    if (!choice.proc.isEmpty())
        text += " (программа " + choice.proc + ")";
    const auto now = tunNow();
    auto it = routeLog_.find(text);
    if (it != routeLog_.end() && now - it->second < std::chrono::seconds(30))
        return;
    routeLog_[text] = now;
    if (routeLog_.size() > 512) routeLog_.clear();
    logm(text);
}

template <typename T>
static void eraseLive(std::vector<T*>& live, T* f) {
    live.erase(std::remove(live.begin(), live.end(), f), live.end());
}

int pumpTcp(TunTcpFlow& f) {
    for (;;) {
        uint8_t buf[8192];
        int n = f.pool->readStream(f.sid, buf, sizeof(buf), 0);
        if (n > 0) {
            f.raw.insert(f.raw.end(), buf, buf + n);
            ++f.h2_reads;
            f.down_bytes += (uint64_t)n;
            if (traceOn_ && (f.h2_reads <= 12 || f.h2_reads % 32 == 0)) {
                tracef(QString("%1: readStream %2 байт (чтение #%3)")
                           .arg(QString::fromStdString(f.target))
                           .arg(n)
                           .arg(f.h2_reads));
            }
            continue;
        }
        if (n == 0) f.eof = true;
        else if (n == -1) f.failed = true;
        if (traceOn_ && (n == 0 || n == -1)) {
            tracef(QString("%1: readStream вернул %2 (eof=%3 failed=%4)")
                       .arg(QString::fromStdString(f.target))
                       .arg(n)
                       .arg(f.eof ? 1 : 0)
                       .arg(f.failed ? 1 : 0));
        }
        break;
    }
    mpx::Frame fr;
    const size_t raw_before = f.raw.size();
    // Первый крупный приход сохраняем целиком: если поток застрянет на
    // разборе кадров, по файлу видно, где именно кончается корректный MPX1.
    if (traceOn_ && !f.raw_dumped && raw_before >= 4096) {
        f.raw_dumped = true;
        QString path = qEnvironmentVariable("LOCALAPPDATA") + "/Lazeyka/tun-raw-" +
                       QString::number(f.sid) + ".bin";
        QFile dump(path);
        if (dump.open(QIODevice::WriteOnly))
            dump.write(reinterpret_cast<const char*>(f.raw.data()),
                       (qint64)f.raw.size());
        QString head;
        for (size_t i = 0; i < f.raw.size() && i < 32; ++i)
            head += QString("%1").arg((int)f.raw[i], 2, 16, QChar('0'));
        tracef(QString("%1: сырой поток %2 байт сохранён в %3, начало %4")
                   .arg(QString::fromStdString(f.target))
                   .arg((int)raw_before)
                   .arg(path)
                   .arg(head));
    }
    int parsed = 0;
    int cleared = 0;
    while (true) {
        const size_t sz_before = f.raw.size();
        if (!mpx::take_frame(f.raw, fr)) {
            // take_frame очищает буфер только при нарушенном формате MPX1:
            // это потеря данных, а не «кадр ещё не пришёл».
            if (sz_before > 0 && f.raw.empty()) cleared = (int)sz_before;
            break;
        }
        ++parsed;
        if (fr.type == mpx::kPad) continue;
        ++f.frames;
        if (traceOn_ && (f.frames <= 24 || f.frames % 64 == 0)) {
            tracef(QString("%1: кадр MPX1 тип=%2, payload=%3 байт (кадр #%4, "
                           "осталось в буфере %5)")
                       .arg(QString::fromStdString(f.target))
                       .arg((int)fr.type)
                       .arg((int)fr.payload.size())
                       .arg(f.frames)
                       .arg((int)f.raw.size()));
        }
        if (fr.type == mpx::kError) { f.failed = true; f.raw.clear(); break; }
        if (fr.type != mpx::kData) continue;
        mpx::Bytes plain = mpx::open_aead(f.key, f.chain.data(), 16,
                                          fr.payload.data(), fr.payload.size());
        if (plain.empty()) continue;
        trafficDown.fetch_add((uint64_t)plain.size());
        f.last = tunNow();
        f.inbox.insert(f.inbox.end(), plain.begin(), plain.end());
    }
    if (traceOn_ && cleared > 0) {
        tracef(QString("%1: нарушен формат MPX1 — take_frame сбросил %2 байт "
                       "(разобрано кадров: %3)")
                   .arg(QString::fromStdString(f.target))
                   .arg(cleared)
                   .arg(parsed));
    }
    // Диагностика застревания: кадр не разобрался. Печатаем начало буфера
    // (должен быть заголовок MPX1) и складываем хвост в файл для разбора.
    if (traceOn_ && !f.raw_dumped && parsed == 0 && raw_before > 0) {
        f.raw_dumped = true;
        QString head;
        for (size_t i = 0; i < f.raw.size() && i < 48; ++i)
            head += QString("%1").arg((int)f.raw[i], 2, 16, QChar('0'));
        tracef(QString("%1: кадр не разобран, было %2 байт, осталось %3, "
                       "сброшен буфер=%4, начало: %5")
                   .arg(QString::fromStdString(f.target))
                   .arg((int)raw_before)
                   .arg((int)f.raw.size())
                   .arg(f.raw.empty() ? 1 : 0)
                   .arg(head));
        if (!f.raw.empty()) {
            QString path = qEnvironmentVariable("LOCALAPPDATA") +
                           "/Lazeyka/tun-raw-" + QString::number(f.sid) +
                           ".bin";
            QFile dump(path);
            if (dump.open(QIODevice::WriteOnly))
                dump.write(reinterpret_cast<const char*>(f.raw.data()),
                           (qint64)f.raw.size());
            tracef("сырые байты сохранены: " + path);
        }
    }
    if (!f.inbox.empty()) return (int)f.inbox.size();
    if (f.failed || f.eof) return -1;
    return 0;
}

int pumpUdp(TunUdpFlow& f) {
    for (;;) {
        uint8_t buf[8192];
        int n = f.pool->readStream(f.sid, buf, sizeof(buf), 0);
        if (n > 0) {
            f.raw.insert(f.raw.end(), buf, buf + n);
            continue;
        }
        if (n == 0) f.eof = true;
        else if (n == -1) f.failed = true;
        break;
    }
    mpx::Frame fr;
    while (mpx::take_frame(f.raw, fr)) {
        if (fr.type == mpx::kPad) continue;
        if (fr.type == mpx::kError) { f.failed = true; f.raw.clear(); break; }
        if (fr.type != mpx::kData) continue;
        mpx::Bytes plain = mpx::open_aead(f.key, f.chain.data(), 16,
                                          fr.payload.data(), fr.payload.size());
        if (plain.empty()) continue;
        trafficDown.fetch_add((uint64_t)plain.size());
        f.last = tunNow();
        f.datagrams.push_back(std::move(plain));
    }
    if (!f.datagrams.empty()) return (int)f.datagrams.front().size();
    if (f.failed || f.eof) return -1;
    return 0;
}

// Строка трассы от клиентской части (LZ_TUN_TRACE=1): те же префиксы, что у
// StackCallbacks::trace(), чтобы журнал читался одним потоком.
void tracef(const QString& text) {
    if (traceOn_) logm("TUN-трасса: " + text);
}

TunChainRef ref_;
// Цепочки «uid → готовое соединение» для правил маршрута (см. openTcp).
std::vector<std::pair<int, TunChainRef>> refs_;
// Служба сеанса: через неё выпускаем адреса мимо туннеля (bypass_ipv4).
lazeyka_tun::Client* svc_ = nullptr;
// Адреса, выпущенные мимо TUN: счётчик живых потоков и время последней
// активности. Счётчик = 0 и простой дольше kBypassIdleMinutes — /32 снимаем.
std::mutex bypassMu_;
std::unordered_map<uint32_t,
    std::pair<int, std::chrono::steady_clock::time_point>> bypass_;
// Такой же срок в службе, только там он считается по своему таймеру.
static constexpr int kBypassIdleMinutes = 10;
std::vector<TunTcpFlow*> tcpLive_;
std::vector<TunUdpFlow*> udpLive_;
std::vector<TunDirectTcpFlow*> directLive_;
std::vector<TunDirectUdpFlow*> directUdpLive_;
// Что уже написано в журнал: одинаковые решения не должны его забивать.
std::unordered_map<QString, std::chrono::steady_clock::time_point> routeLog_;
int dnsFails_ = 0;  // подряд неудачных resolveDns — для «быстрого» бюджета
// Чем закончился последний resolveDns (см. TunDnsFail).
TunDnsFail dnsFail_ = TunDnsFail::kNone;
bool traceOn_ = false;
std::chrono::steady_clock::time_point lastFailLog_{};
std::chrono::steady_clock::time_point lastDnsLog_{};
};

// Живая проверка DNS через цепочку без включения TUN: прогоняет ровно ту же
// самодиагностику стека, что и туннель (синтетический UDP DNS example.com
// через цепочку, TCP openTcp, ICMP), с настоящими колбэками и пулом цепочки.
// Запускается по LZ_DNS_PROBE=1; в обычной работе не активна.
void tunDnsProbeStart() {
QThread* t = QThread::create([] {
    TunChainRef ref;
    for (int i = 0; i < 300 && !ref.ok; i++) {
        tunPickChain(&ref);
        if (!ref.ok) QThread::msleep(200);
    }
    if (!ref.ok) {
        logm("Проверка DNS: готового маршрута нет.");
        return;
    }
    for (int k = 0; k < 5; k++) {
        TunChainRef cur;
        if (!tunPickChain(&cur)) {
            logm("Проверка DNS: маршрут перестал работать.");
            break;
        }
        // Подъём идёт в фоне: подождём его здесь (это отдельный поток
        // диагностики, TUN-поток он не задерживает).
        tunDnsPoolKick(cur);
        for (int wait = 0; wait < 120 && !cur.dnsPool; ++wait) {
            QThread::msleep(100);
            cur.dnsPool = tunDnsPoolFor(cur);
        }
        if (k == 0)
            logm(cur.dnsPool ? "Проверка DNS: идёт через отдельное соединение."
                             : "Проверка DNS: отдельное соединение не поднялось — проверяю через общее.");
        TunCallbacks cb;
        cb.setRef(cur);
        lazeyka_tun::Stack stack;
        lazeyka_tun::StackConfig cfg;
        if (!stack.init(&cb, (int)lazeyka_tun::kTunMtu, cfg)) {
            logm("Проверка DNS: сетевой стек не запустился.");
            break;
        }
        lazeyka_tun::Stack::SelfTestReport r = stack.selfTest();
        stack.shutdown();
        logm(QString("Проверка DNS %1: DNS %2 (%3 мс), соединение %4, пинг %5; %6")
                 .arg(k)
                 .arg(r.dns ? "ок" : "ОШИБКА")
                 .arg(r.dns_ms)
                 .arg(r.tcp ? "ок" : "ОШИБКА")
                 .arg(r.icmp ? "ок" : "ОШИБКА")
                 .arg(QString::fromStdString(r.detail)));
        QThread::msleep(3000);
    }
    tunDnsPoolReset();
    logm("Проверка DNS завершена.");
});
t->start();
}

// ---- фоновый поток TUN ----------------------------------------------------
// Сколько секунд туннель может работать без общего соединения цепочки,
// прежде чем режим выключится и вернёт сеть. Раньше было 30 с: при сломанной
// ротации ПК оставался без сети непозволительно долго, а аварийный откат
// службы успевал сработать только к концу этого срока. 10 с хватает на
// штатное переобъявление (первая повторная попытка — через 1–5 с).
constexpr int kTunNoPoolGraceSecs = 10;
// Сколько секунд после включения ждём первый реальный пакет из TUN. Если
// адаптер не прислал ни одного пакета — маршруты 0/1+128/1 или состояние
// адаптера не пропускают трафик; держать ПК без сети и ждать пользователя
// нельзя: гасим режим, возвращаем сеть и делаем одну повторную попытку.
constexpr int kTunFirstPacketGraceSecs = 10;

// Сколько раз повторяем самодиагностику и сколько ждём между попытками. Один
// провал на живом маршруте — обычное дело (всплеск трафика, первый TLS-
// хендшейк), поэтому отказом считаем только два провала подряд.
constexpr int kSelfTestRounds = 2;
constexpr int kSelfTestPauseMs = 1500;

// Итог одной попытки включения туннеля.
enum class TunAttemptOutcome {
kStopped,      // режим выключен штатно (кнопкой/сторожем); состояние уже в UI
kFailedFinal,  // ошибка, повторять нельзя (например, не прошла самодиагностика)
kFailedRetry,  // ошибка, имеет смысл одна автоматическая повторная попытка
};

class TunThread : public QThread {
public:
explicit TunThread(std::vector<TunServerHint> hints) : hints_(std::move(hints)) {}
void requestStop() { stopFlag_.store(true); }

void run() override {
    // HANDLE потока — UI-сторожу: если поток завис в синхронном вызове,
    // CancelSynchronousIo разблокирует его, и режим можно выключить штатно,
    // не поднимая UAC.
    struct HandleGuard {
        HANDLE h = nullptr;
        ~HandleGuard() {
            g_inTunThread = false;
            if (h) CloseHandle(h);
            g_tunThreadHandle.store(nullptr);
        }
    } guard;
    guard.h = OpenThread(THREAD_TERMINATE, FALSE, GetCurrentThreadId());
    g_tunThreadHandle.store(guard.h);
    g_inTunThread = true;
    g_tunForcedError.store(false);
    tunBeat();
    QString why;
    std::vector<std::wstring> ips;
    if (!tunResolveHints(hints_, &ips, &why)) {
        tunStateError("не удалось определить адреса серверов: " + why);
        return;
    }
    QStringList ipText;
    for (const auto& w : ips) ipText << QString::fromStdWString(w);
    logm(QString("Туннель: передаю службе адреса серверов (%1): %2")
             .arg(ips.size())
             .arg(ipText.join(", ")));

    // Не больше двух попыток: если первая не заработала (нет пакетов из
    // адаптера, не прошла самодиагностика, служба не включилась), сессия
    // пересоздаётся один раз. При повторной неудаче TUN остаётся
    // выключенным, сеть возвращена, в карточке — понятная причина.
    QString failText;
    for (int attempt = 1; attempt <= 2; ++attempt) {
        if (stopFlag_.load()) break;
        if (attempt > 1) {
            logm("Туннель: пробую включить ещё раз.");
            tunStateStarting();
            tunBeat();
            // Пауза перед пересозданием сессии. 300 мс не хватало: служба
            // после STOP ещё снимает адаптер (Wintun-устройство удаляется не
            // мгновенно), и новая попытка попадала в гонку — старт получал
            // «адаптер ещё существует»/«маршрут уже есть». 2,5 с даёт службе
            // закончить откат; поток при этом не спит глухо — сторож видит
            // heartbeat.
            for (int i = 0; i < 25 && !stopFlag_.load(); ++i) {
                tunBeat();
                Sleep(100);
            }
        }
        const TunAttemptOutcome outcome = runAttempt(ips, &failText);
        tunBeat();
        if (outcome == TunAttemptOutcome::kStopped) return;
        if (outcome == TunAttemptOutcome::kFailedRetry && attempt < 2 &&
            !stopFlag_.load()) {
            logm("Туннель: " + failText + " Пробую включить ещё раз автоматически.");
            tunStateStarting();
            continue;
        }
        if (outcome == TunAttemptOutcome::kFailedRetry)
            failText += " (повторная попытка тоже не удалась)";
        // Остановку могли нажать ровно между проверкой и этим местом:
        // тогда это не ошибка, а штатное «выключено».
        if (stopFlag_.load()) {
            if (g_tunForcedError.load()) {
                tunStateError(kTunWatchdogError);
            } else {
                tunStateOff();
                logm("Туннель выключен, обычные настройки сети возвращены.");
            }
            return;
        }
        tunStateError(failText);
        logm("Туннель не включился: " + failText);
        return;
    }
    // Остановка пришла между попытками: сеть уже возвращена службой.
    if (g_tunForcedError.load()) {
        tunStateError(kTunWatchdogError);
    } else {
        tunStateOff();
        logm("Туннель выключен, обычные настройки сети возвращены.");
    }
}

private:
TunAttemptOutcome runAttempt(const std::vector<std::wstring>& ips,
                             QString* failText) {
    auto fail = [failText](const QString& text) {
        if (failText) *failText = text;
        return TunAttemptOutcome::kFailedRetry;
    };
    // Один владелец отката на попытку: если сеть уже пытались вернуть, второй
    // раз (в том числе второй UAC) не запускаем — хватит одного. Раньше откат
    // мог пойти дважды: из stopService и из блока остановки ниже.
    bool restoreTried = false;
    const auto ensureRestore = [&restoreTried] {
        if (restoreTried) return;
        restoreTried = true;
        tunEmergencyRestore();
    };
    const auto stopService = [&ensureRestore](lazeyka_tun::Client* cli) {
        if (!cli || !cli->is_connected()) {
            if (cli) cli->close();
            return false;
        }
        std::wstring serr;
        const bool stopOk = cli->stop(&serr, 15000);
        cli->close();
        if (!stopOk) ensureRestore();
        return stopOk;
    };

    tunResetPacketDiag();
    tunResetCallbackCounters();

    lazeyka_tun::Client cli;
    if (!cli.connect(5000)) {
        return fail("Служба туннеля не отвечает: " +
                    QString::fromStdWString(cli.last_error()));
    }
    std::wstring err;
    if (!cli.start(ips, &err, 45000)) {
        cli.close();
        return fail("Служба туннеля не включила режим: " +
                    QString::fromStdWString(err.empty() ? L"неизвестная ошибка"
                                                        : err));
    }
    logm("Туннель: канал пакетов подключён (TCP 127.0.0.1), команды — по службе.");
    // Имя адаптера служба пишет в файл состояния уже после ответа на
    // START, поэтому пару секунд ждём его появления; пустое имя — не
    // ошибка, проверка сети тогда найдёт Wintun-адаптер по описанию.
    QString adapter;
    for (int i = 0; i < 20 && adapter.isEmpty(); i++) {
        lazeyka_tun::Status st;
        if (lazeyka_tun::QueryStatus(&st) && !st.tun_adapter_name.empty())
            adapter = QString::fromStdWString(st.tun_adapter_name);
        else
            Sleep(100);
    }
    tunStateRunning(adapter);
    logm("Туннель: включён" +
         (adapter.isEmpty() ? QString()
                            : ", адаптер «" + adapter + "»") +
         ".");

    // С этого места и до первого heartbeat рабочего цикла идёт подготовка:
    // проверка сети, выбор цепочки, DNS-соединение, init стека, самодиагностика.
    // В состоянии preparing (см. tunStateRunning) сторож не меряет застой
    // обычным порогом, а heartbeat подготовки держит отдельный поток — иначе
    // UI-сторож видел бы застой и гасил живой туннель. Жёсткий срок подготовки
    // (kTunPrepareMaxMs в client_ui.cpp) при этом остаётся: «вечный» heartbeat
    // не должен маскировать настоящее зависание.
    TunPrepareBeat prepareBeat;

    // Проверяем фактическую сеть до самодиагностики: адаптер должен быть
    // Up, а 0/1+128/1 — реально на нём. Если нет — сразу гасим режим
    // (одна повторная попытка будет в run()).
    tunBeat();
    {
        QString netFail;
        QString netSummary;
        const bool netOk = tunVerifyNetwork(adapter, &netFail, &netSummary);
        tunBeat();
        if (!netSummary.isEmpty()) logm(netSummary);
        if (!netOk) {
            stopService(&cli);
            return fail(netFail + " Обычные настройки сети возвращены.");
        }
    }

    // Цепочка должна быть живой до самодиагностики: она проверяет
    // колбэки стека через общее соединение.
    tunBeat();
    TunChainRef ref;
    if (!tunPickChain(&ref)) {
        stopService(&cli);
        return fail("Нет готового соединения по маршруту — туннель не включаю.");
    }
    tunBeat();
    // DNS — отдельным соединением к тому же узлу, чтобы первый же запрос
    // не стоял в очереди за всплеском пользовательского трафика общего
    // пула (иначе UDP-бюджет не выдерживается и самодиагностика падает).
    // Подъём идёт в фоне: H2Mux::open внутри ждёт TLS-рукопожатие до 10 с, и
    // раньше этот блокирующий вызов съедал всё окно сторожа ещё до init
    // стека — живой туннель гасился как «зависший». Пока соединения нет,
    // DNS идёт по общему пулу, как и раньше.
    tunDnsPoolKick(ref);
    // Короткое окно (не больше 2 с) на уже начатый подъём: если узел
    // отвечает быстро, первый же проверочный DNS-запрос пойдёт отдельным
    // соединением. Дольше ждать нельзя — старт туннеля не должен упираться в
    // хендшейк недоступного узла.
    for (int i = 0; i < 20 && !stopFlag_.load(); ++i) {
        ref.dnsPool = tunDnsPoolFor(ref);
        if (ref.dnsPool) break;
        Sleep(100);
    }
    if (!ref.dnsPool)
        logm("Туннель: отдельное соединение для DNS поднимается в фоне — "
             "пока DNS идёт по общему соединению.");
    TunCallbacks cb;
    cb.setRef(ref);
    // Служба нужна колбэкам, чтобы выпускать адреса мимо туннеля
    // (выборочная маршрутизация), и снимок цепочек — чтобы правило маршрута
    // могло указать на конкретную цепочку.
    cb.setService(&cli);
    cb.setChainRefs(tunChainRefsSnapshot());
    g_tun.pool.store(1, std::memory_order_relaxed);

    lazeyka_tun::Stack stack;
    lazeyka_tun::StackConfig cfg;
    if (!stack.init(&cb, (int)lazeyka_tun::kTunMtu, cfg)) {
        cb.setRef(TunChainRef{});
        tunDnsPoolReset();
        g_tun.pool.store(0, std::memory_order_relaxed);
        stopService(&cli);
        return fail("не удалось запустить сетевой стек туннеля");
    }
    logm("Туннель: сетевой стек запущен.");
    tunBeat();

    // Встроенная самодиагностика: синтетический UDP DNS через цепочку,
    // TCP SYN/ACK с вызовом openTcp и локальный ICMP echo. Проверку
    // повторяем: сразу после включения общее соединение и отдельное
    // DNS-соединение ещё «разогреваются», и единичный отказ — часто случайный
    // всплеск, а не мёртвый маршрут. Отказом считаем только два провала
    // подряд; бюджет проверки (DNS до 4 с) уже не загоняет живой туннель в
    // таймаут.
    logm("Туннель: проверяю, что через маршрут проходят DNS-запросы, обычные соединения и пинг.");
    lazeyka_tun::Stack::SelfTestReport test;
    if (qEnvironmentVariableIsSet("LZ_TUN_KEEP")) {
        // Диагностический режим: самодиагностику пропускаем, чтобы проверить
        // реальный трафик без риска зависнуть в колбэках.
        test.ok = true;
        test.detail = "самодиагностика отключена (LZ_TUN_KEEP)";
    } else {
        for (int round = 1; round <= kSelfTestRounds; ++round) {
            cb.resetDnsFail();
            test = stack.selfTest();
            logm(QString("Туннель: проверка %1 из %2: DNS %3 (%4 мс), "
                         "соединение %5 (%6 мс), пинг %7 (%8 мс); %9.")
                     .arg(round)
                     .arg(kSelfTestRounds)
                     .arg(test.dns ? "ок" : "ОШИБКА")
                     .arg(test.dns_ms)
                     .arg(test.tcp ? "ок" : "ОШИБКА")
                     .arg(test.tcp_ms)
                     .arg(test.icmp ? "ок" : "ОШИБКА")
                     .arg(test.icmp_ms)
                     .arg(QString::fromStdString(test.detail)));
            // Вызовы колбэков самодиагностики не должны попадать в heartbeat
            // реального трафика.
            tunResetCallbackCounters();
            if (test.ok || round == kSelfTestRounds) break;
            logm("Туннель: проверка не прошла — повторяю через паузу, "
                 "туннель пока не выключаю.");
            for (int i = 0; i < kSelfTestPauseMs / 100 && !stopFlag_.load(); ++i) {
                tunBeat();
                Sleep(100);
            }
            if (stopFlag_.load()) break;
        }
    }
    // Остановку могли нажать во время проверки: её результат не судим, идём
    // штатным путём выключения (рабочий цикл сразу завершится по stopFlag_).
    if (stopFlag_.load()) test.ok = true;
    // Отдельный случай: маршрут жив (TCP и ICMP прошли), а DNS-проверка не
    // прошла, причём цепочка не молчала, а ответила (SERVFAIL резолвера,
    // отказ сервера или ответ, не дошедший до output()). Это сбой DNS выше по
    // цепочке, а не сломанный туннель: гасить рабочий режим из-за него нельзя.
    // Таймаут DNS (kSilent) по-прежнему считается отказом — тогда маршрут,
    // скорее всего, не пропускает DNS-трафик.
    if (!test.ok && test.tcp && test.icmp && !test.dns &&
        cb.dnsFailKind() == TunDnsFail::kAnswered) {
        logm("Туннель: DNS-проверка не прошла (" +
             QString::fromStdString(test.detail) +
             "), но цепочка ответила, а соединения и пинг проходят — это сбой "
             "DNS, а не туннеля; режим оставляю включённым.");
        test.ok = true;
    }
    if (!test.ok) {
        cb.setRef(TunChainRef{});
        tunDnsPoolReset();
        stack.shutdown();
        g_tun.pool.store(0, std::memory_order_relaxed);
        stopService(&cli);
        if (failText) {
            *failText = "проверка туннеля не прошла (" +
                        QString::fromStdString(test.detail) +
                        "). Сеть возвращена, режим выключен.";
        }
        return TunAttemptOutcome::kFailedFinal;
    }
    // Диагностика реального трафика — с чистого листа.
    tunResetPacketDiag();
    // Базовая линия колбэков: самодиагностика уже вызвала resolveDns и
    // openTcp, их не надо считать «реальным трафиком».
    const uint64_t cbBaseline = [&stack] {
        const lazeyka_tun::Stack::Stats ss = stack.stats();
        return ss.cb_dns + ss.cb_open_tcp + ss.cb_open_udp;
    }();

    std::vector<uint8_t> pkt;
    std::vector<uint8_t> outbuf((size_t)lazeyka_tun::kTunMtu + 256);
    bool pipeLost = false;
    QString lostReason;
    uint64_t packetsIn = 0, packetsOut = 0;
    bool sawAnyPacket = false;
    bool usefulTrafficSeen = false;
    auto lastRefresh = std::chrono::steady_clock::time_point{};
    auto lastStats = std::chrono::steady_clock::time_point{};
    bool hadPool = false;
    bool havePool = false;
    auto noPoolSince = std::chrono::steady_clock::time_point{};
    const auto runStart = tunNow();
    auto lastBeatLog = runStart;
    bool lastPoolLogged = false;
    QString lastSvcLogged;
    uint64_t lastSlowLogged = 0;

    // Подготовка закончена, начинается рабочий цикл: heartbeat теперь
    // отмечает только он сам (и колбэки стека). Фоновый поток подготовки
    // останавливаем до первого витка — иначе он маскировал бы зависание
    // колбэка, ради которого сторож и нужен. Стартовый порог снимаем только
    // здесь, после живого heartbeat, — не в tunStateRunning.
    prepareBeat.stop();
    tunBeat();
    tunStatePrepared();

    while (!stopFlag_.load()) {
        tunBeat();
        auto now = tunNow();
        // Раз в секунду пересматриваем цепочку: объявление могло поднять
        // новый пул или, наоборот, потерять старый.
        if (lastRefresh.time_since_epoch().count() == 0 ||
            now - lastRefresh >= std::chrono::seconds(1)) {
            lastRefresh = now;
            TunChainRef poolRef;
            bool ok = tunPickChain(&poolRef);
            havePool = ok;
            g_tun.pool.store(ok ? 1 : 0, std::memory_order_relaxed);
            if (ok) {
                poolRef.dnsPool = tunDnsPoolFor(poolRef);
                // Соединения ещё нет — запускаем подъём в фоне и не ждём его:
                // DNS до появления пойдёт по общему пулу.
                if (!poolRef.dnsPool) tunDnsPoolKick(poolRef);
            }
            cb.setRef(ok ? poolRef : TunChainRef{});
            cb.setChainRefs(tunChainRefsSnapshot());
            // /32, которыми давно не пользуются, снимаем: таблица маршрутов
            // не должна расти вместе с числом посещённых сайтов.
            cb.sweepBypass();
            if (ok) {
                hadPool = true;
                noPoolSince = {};
            } else if (noPoolSince.time_since_epoch().count() == 0) {
                // Считаем «нет пула» и на старте: если за отведённый срок
                // ни одно общее соединение не поднялось, держать TUN, пока
                // у ПК нет маршрута наружу, нельзя.
                noPoolSince = now;
            }
            // Пул пропал дольше отведённого срока — гасим режим, служба
            // вернёт маршруты и DNS, а в интерфейсе будет понятная ошибка.
            if (!qEnvironmentVariableIsSet("LZ_TUN_KEEP") && !ok && noPoolSince.time_since_epoch().count() != 0 &&
                now - noPoolSince > std::chrono::seconds(kTunNoPoolGraceSecs)) {
                lostReason = hadPool
                    ? QString("маршрут перестал работать: связь "
                              "потеряна дольше %1 с")
                          .arg(kTunNoPoolGraceSecs)
                    : QString("после включения туннеля ни одно соединение "
                              "маршрута не поднялось за %1 с")
                          .arg(kTunNoPoolGraceSecs);
                logm("Туннель: " + lostReason + " — выключаю туннель, обычные настройки сети возвращаются.");
                break;
            }
            // Пакеты из адаптера есть, но до цепочки за отведённое время
            // не дошёл ни один колбэк: значит, в туннель идёт только
            // IPv6/битый трафик, а IPv4 — мимо (или стек его выбрасывает).
            // Это тот же отказ, что «10 пакетов, 0 колбэков».
            if (!qEnvironmentVariableIsSet("LZ_TUN_KEEP") && sawAnyPacket && !usefulTrafficSeen &&
                now - runStart >
                    std::chrono::seconds(kTunFirstPacketGraceSecs)) {
                const lazeyka_tun::Stack::Stats ss = stack.stats();
                const uint64_t cbNow =
                    ss.cb_dns + ss.cb_open_tcp + ss.cb_open_udp;
                // ICMP echo — тоже реальный признак жизни (ping/проверки);
                // остальное без TCP/UDP/DNS-колбэков считаем «трафик мимо».
                if (cbNow > cbBaseline || ss.icmp_echo_requests > 0) {
                    usefulTrafficSeen = true;
                } else {
                    lostReason =
                        QString("за %1 с из туннеля пришло %2 пакет(ов), но ни "
                                "один не дошёл до маршрута: в "
                                "туннель идёт только служебный или битый трафик, "
                                "обычный — мимо")
                            .arg(kTunFirstPacketGraceSecs)
                            .arg(packetsIn);
                    logm("Туннель: " + lostReason +
                         " — выключаю туннель, обычные настройки сети возвращаются.");
                    break;
                }
            }
        }
        // Сторож первого пакета: если адаптер за отведённое время не
        // прислал ни одного пакета, маршруты 0/1+128/1 или состояние
        // адаптера не пропускают трафик. Ждать пользователя нельзя —
        // выключаем режим, возвращаем сеть (одна повторная попытка будет
        // в run()).
        if (!qEnvironmentVariableIsSet("LZ_TUN_KEEP") && !sawAnyPacket && now - runStart > std::chrono::seconds(kTunFirstPacketGraceSecs)) {
            lostReason = QString("за %1 с из туннеля не пришло ни одного "
                                 "пакета: настройки сети или состояние "
                                 "адаптера не пропускают трафик")
                             .arg(kTunFirstPacketGraceSecs);
            logm("Туннель: " + lostReason + " — выключаю туннель, обычные настройки сети возвращаются.");
            break;
        }
        // Heartbeat и счётчики пакетов. Пока идёт цикл, beat обновляется
        // (см. TunDiag); если TUN-поток уйдёт в колбэк и встанет, beat
        // замрёт, и UI-сторож выключит режим. В журнал пишем не чаще раза
        // в 2 с и только первые 30 с либо при изменении состояния.
        g_tun.pktIn.store(packetsIn, std::memory_order_relaxed);
        g_tun.pktOut.store(packetsOut, std::memory_order_relaxed);
        const double runSecs = std::chrono::duration<double>(now - runStart).count();
        const uint64_t cbSlow = g_tun.cbSlow.load(std::memory_order_relaxed);
        bool needLog = false;
        QString svc;
        if (now - lastBeatLog >= std::chrono::seconds(2)) {
            svc = tunRunView().serviceState;
            if (runSecs <= 30.0) {
                needLog = true;
            } else {
                if (havePool != lastPoolLogged || svc != lastSvcLogged ||
                    cbSlow != lastSlowLogged)
                    needLog = true;
                else if (now - lastBeatLog >= std::chrono::seconds(60))
                    needLog = true;
            }
        }
        if (needLog) {
            lazeyka_tun::Stack::Stats ss = stack.stats();
            g_tun.stackTcp.store((int)ss.tcp_flows, std::memory_order_relaxed);
            g_tun.stackUdp.store((int)ss.udp_flows, std::memory_order_relaxed);
            // В журнал — только понятная сводка; подробная диагностика
            // остаётся в счётчиках и в экране «Скорость».
            logm(QString("Туннель работает %1 с: принято %2, отправлено %3, "
                         "соединений %4, DNS: запросов %5 (AAAA %6, "
                         "SERVFAIL %7), IPv6-пакетов %8.")
                     .arg((int)runSecs)
                     .arg(packetsIn)
                     .arg(packetsOut)
                     .arg((qulonglong)ss.tcp_flows + (qulonglong)ss.udp_flows)
                     .arg((qulonglong)ss.dns_requests)
                     .arg((qulonglong)ss.dns_aaaa_empty)
                     .arg((qulonglong)ss.dns_servfail)
                     .arg((qulonglong)ss.ipv6_in));
            lastBeatLog = now;
            lastPoolLogged = havePool;
            lastSvcLogged = svc;
            lastSlowLogged = cbSlow;
        }
        // Вход из TUN: разбираем всё, что уже пришло в TCP-канал пакетов.
        // Первый вызов ждёт 2 мс, чтобы не крутить цикл вхолостую. Батч
        // ограничен и по времени: один медленный колбэк не должен надолго
        // задерживать heartbeat и обработку остановки.
        const auto batchStart = tunNow();
        for (int i = 0; i < 256 && !stopFlag_.load(); ++i) {
            if (tunNow() - batchStart > std::chrono::milliseconds(50)) break;
            if (!cli.receive_packet(&pkt, i == 0 ? 2 : 1)) {
                const std::wstring le = cli.last_error();
                if (i == 0 && le.find(L"таймаут") == std::wstring::npos) {
                    static auto lastLog = std::chrono::steady_clock::time_point{};
                    auto nowL = tunNow();
                    if (lastLog.time_since_epoch().count() == 0 ||
                        nowL - lastLog >= std::chrono::seconds(1)) {
                        lastLog = nowL;
                        logm("Туннель: чтение из службы: " +
                             QString::fromStdWString(le));
                    }
                }
                break;
            }
            if (pkt.size() >= 20) {
                tunDiagPacket(pkt);
                sawAnyPacket = true;
                ++packetsIn;
                if (packetsIn <= 10) {
                    logm(QString("Туннель: принят пакет %1, %2 байт")
                             .arg((qulonglong)packetsIn)
                             .arg(pkt.size()));
                }
                stack.input(pkt.data(), (int)pkt.size());
            }
        }
        // Выход в TUN: забираем готовые пакеты стека и шлём в службу.
        for (int i = 0; i < 256 && !stopFlag_.load(); ++i) {
            if (i > 0 && tunNow() - batchStart > std::chrono::milliseconds(50)) break;
            int n = stack.output(outbuf.data(), (int)outbuf.size(), 0);
            if (n <= 0) break;
            if (!cli.send_packet(outbuf.data(), (size_t)n)) {
                pipeLost = true;
                lostReason = "не удалось отправить пакет в службу";
                break;
            }
            ++packetsOut;
        }
        if (pipeLost) break;
        if (!cli.is_connected()) {
            pipeLost = true;
            lostReason = "соединение со службой закрыто";
            break;
        }
        // receive_packet возвращает false и на таймаут, и на разрыв TCP-канала;
        // разрыв отличается текстом last_error у Client. Разрыв канала —
        // штатный путь остановки: гасим TUN и возвращаем сеть через stop/откат.
        if (cli.last_error() == L"соединение со службой разорвано") {
            pipeLost = true;
            lostReason = "туннель закрыл соединение";
            break;
        }
        if (lastStats.time_since_epoch().count() == 0 ||
            now - lastStats >= std::chrono::seconds(5)) {
            lastStats = now;
            tunStateCounters(packetsIn, packetsOut);
        }
    }

    // Остановка: сначала стек (закроет потоки цепочки), потом служба
    // (вернёт маршруты/DNS). Штатное выключение и обрыв идут одним путём.
    g_tun.pool.store(0, std::memory_order_relaxed);
    cb.setRef(TunChainRef{});
    tunDnsPoolReset();
    stack.shutdown();
    std::wstring serr;
    bool stopOk = cli.stop(&serr, 15000);
    cli.close();
    tunStateCounters(packetsIn, packetsOut);
    g_tun.pktIn.store(packetsIn, std::memory_order_relaxed);
    g_tun.pktOut.store(packetsOut, std::memory_order_relaxed);
    if (!stopOk) {
        // Откат уже мог начать stopService выше — второй раз не зовём.
        ensureRestore();
        if (stopFlag_.load()) {
            if (g_tunForcedError.load()) {
                tunStateError(kTunWatchdogError);
            } else {
                tunStateOff();
                logm("Туннель выключен, обычные настройки сети возвращены.");
            }
            return TunAttemptOutcome::kStopped;
        }
        if (failText) {
            *failText = lostReason.isEmpty()
                            ? "туннель не подтвердил остановку: " +
                                  QString::fromStdWString(serr)
                            : lostReason +
                                  " (остановка службы не подтверждена)";
        }
        return TunAttemptOutcome::kFailedRetry;
    }
    {
        lazeyka_tun::Status st;
        if (lazeyka_tun::QueryStatus(&st))
            logm("Туннель: обычные настройки сети возвращены, состояние — " +
                 QString::fromStdWString(st.service_state_text) + ".");
    }
    if (stopFlag_.load()) {
        if (g_tunForcedError.load()) {
            // Сторож погасил режим по зависанию: пусть в карточке останется
            // понятная ошибка, а не «выключено» — пользователь должен
            // знать, что сеть вернули принудительно.
            tunStateError(kTunWatchdogError);
        } else {
            tunStateOff();
            logm("Туннель выключен, обычные настройки сети возвращены.");
        }
        return TunAttemptOutcome::kStopped;
    }
    if (g_tunForcedError.load()) {
        tunStateError(kTunWatchdogError);
        return TunAttemptOutcome::kStopped;
    }
    if (failText)
        *failText = lostReason.isEmpty() ? QString("связь со службой потеряна")
                                         : lostReason;
    // Повтор после «адаптер ничего не прислал» и потери цепочки имеет
    // смысл: новая сессия создаёт адаптер заново. Остальные обрывы —
    // финальная ошибка.
    const bool retryable =
        lostReason.contains("не пришло ни одного пакета") ||
        lostReason.contains("один не дошёл до маршрута") ||
        lostReason.contains("общее соединение") ||
        lostReason.contains("не подтвердила остановку");
    return retryable ? TunAttemptOutcome::kFailedRetry
                     : TunAttemptOutcome::kFailedFinal;
}

std::vector<TunServerHint> hints_;
std::atomic<bool> stopFlag_{false};
};

TunThread* g_tunThread = nullptr;

bool tunBusy() {
TunRunView v = tunRunView();
return v.starting || v.stopping;
}

// Просьба выключить режим без ожидания (UI остаётся отзывчивым, статус
// обновится по таймеру).
bool tunStopAsync() {
TunThread* th = g_tunThread;
if (!th) return false;
if (!th->isRunning()) return false;
tunStateStopping();
th->requestStop();
logm("Туннель: выключаю по кнопке.");
return true;
}

// Синхронная остановка — для выхода из приложения и выключения обычного
// режима, когда ждать таймера уже негде.
void tunStopSync(int timeoutMs) {
TunThread* th = g_tunThread;
if (!th) return;
tunStateStopping();
th->requestStop();
// Поток может стоять в синхронном вызове — отменяем, иначе ожидание
// завершения съест весь таймаут.
tunCancelThreadIo();
if (!th->wait(timeoutMs)) {
    tunCancelThreadIo();
    if (!th->wait(3000)) logm("Туннель: остановка заняла слишком много времени.");
}
if (g_tunThread == th) g_tunThread = nullptr;
}

// После выключения вернуть системный прокси, если обычный режим включён.
void tunMaybeRestoreProxy() {
if (!g_tunProxyRemoved) return;
if (tunBusy() || tunRunView().on) return;
g_tunProxyRemoved = false;
bool on = false;
{
    std::lock_guard<std::mutex> g(S->mu);
    on = S->enabled;
}
if (!on) return;
if (installCaptureProxy())
    logm("Туннель: системный прокси возвращён.");
else
    logm("Туннель: не удалось вернуть системный прокси; интернет пока идёт напрямую.");
}

// ---- служебный API для главного окна ---------------------------------------
// Класс TunThread намеренно не выходит в заголовок: окно не должно собирать
// поток само. Оно спрашивает состояние и просит запустить сеанс.

bool tunThreadRunning() { return g_tunThread != nullptr && g_tunThread->isRunning(); }

void tunPruneThreadSlot() {
    if (g_tunThread != nullptr && !g_tunThread->isRunning()) g_tunThread = nullptr;
}

TunDiagView tunDiagView() {
    TunDiagView v;
    v.beatMs = g_tun.beatMs.load(std::memory_order_relaxed);
    v.cbId = g_tun.cbId.load(std::memory_order_relaxed);
    v.cbStartMs = g_tun.cbStartMs.load(std::memory_order_relaxed);
    v.forcedError = g_tunForcedError.load();
    v.threadRunning = tunThreadRunning();
    return v;
}

void tunSetForcedError(bool on) { g_tunForcedError.store(on); }

// Что туннель заберёт, а что пустит напрямую. Пишем при каждом включении:
// иначе непонятно, почему один сайт открывается с адреса сервера, а другой —
// с обычного.
void logmTunRouteMode() {
    QStringList withRules, withApps, dnsChains;
    bool anyRules = false;
    {
        std::lock_guard<std::mutex> g(S->mu);
        for (const auto& c : S->chains) {
            if (!c.enabled) continue;
            if (c.dns_via_chain && dnsChains.isEmpty()) dnsChains << c.name;
            bool apps = false;
            for (const QString& s : c.entry.apps)
                if (!ruleToken(s).isEmpty()) apps = true;
            const bool any = apps || c.fallback || tunRuleHasEntries(c.entry);
            if (any) {
                withRules << c.name;
                anyRules = true;
            }
            if (apps) withApps << c.name;
        }
    }
    if (!anyRules) {
        logm("Туннель: в маршрутах нет правил «Забирает» — через маршрут идёт "
             "весь трафик компьютера.");
    } else {
        QString text = "Туннель: через маршрут идёт то, что подходит под "
                       "«Забирает» (" + withRules.join(", ") + ")";
        text += ", остальное — напрямую, с обычного IP.";
        if (!withApps.isEmpty())
            text += " Правила по программам проверяются по таблице соединений "
                    "Windows, как в обычном режиме.";
        logm(text);
    }
    if (!dnsChains.isEmpty())
        logm(QString("Туннель: DNS-запросы идут через «%1» (галочка «DNS идёт "
                     "через эту цепочку»).")
                 .arg(dnsChains.join(", ")));
}

// Запуск сеанса: системный прокси убираем только если он наш, затем поднимаем
// поток. Признаки прошлого зависания сбрасываем, иначе карточка покажет
// старую аварийную ошибку, а сторож сработает по чужому beat.
bool tunStartSession(const std::vector<TunServerHint>& hints, QObject* owner,
                     const std::function<void()>& onFinished) {
    if (tunBusy() || g_tunThread != nullptr) return false;
    // Выборочная маршрутизация: о том, что пойдёт через маршрут, а что
    // напрямую, пишем в журнал при включении (см. logmTunRouteMode).
    if (S) logmTunRouteMode();
    ProxyState cur;
    if (readSystemProxy(cur) && proxyIsOurs(cur.server)) {
        restoreSystemProxy(true);
        dropOurProxyIfAny();
        g_tunProxyRemoved = true;
        logm("Туннель: системный прокси отключён на время работы.");
    }
    auto* th = new TunThread(hints);
    g_tunThread = th;
    tunStateStarting();
    g_tunForcedError.store(false);
    g_tun.beatMs.store(0, std::memory_order_relaxed);
    g_tun.cbId.store(-1, std::memory_order_relaxed);
    g_tun.pool.store(0, std::memory_order_relaxed);
    tunResetCallbackCounters();
    tunResetPacketDiag();
    QObject::connect(th, &QThread::finished, owner ? owner : qApp, [th, onFinished] {
        if (g_tunThread == th) g_tunThread = nullptr;
        th->deleteLater();
        if (onFinished) onFinished();
    }, Qt::QueuedConnection);
    logm("Туннель: включаю.");
    th->start();
    return true;
}

#endif  // _WIN32
#endif  // _WIN32
