// Фундамент TUN-режима Windows-клиента «Лазейки».
//
// Один exe — myproxy-tun.exe — с несколькими режимами:
//   --install   установка службы (через UAC: ShellExecuteExW + runas),
//               копирование exe и wintun.dll в %ProgramFiles%\Lazeyka,
//               регистрация деинсталляции в HKLM\...\Uninstall;
//   --uninstall откат сети, удаление службы, файлов и данных;
//   --service   точка входа Windows-службы LazeykaTun (SCM);
//   --status    состояние службы/адаптера без прав администратора;
//   --start / --stop-service — управление службой (UAC);
//   --restore   аварийный откат сети из снимка (UAC);
//   --selftest  проверка протокола pipe на живом экземпляре службы;
//   --selftest-internal — проверка чистой логики без прав/службы.
//
// Схема работы службы:
//   * служба auto-start, при старте сначала проверяет «грязный флаг»
//     %ProgramData%\Lazeyka\tun-dirty.flag и, если он есть, восстанавливает
//     сеть из снимка до всего остального;
//   * затем поднимает named pipe \\.\pipe\lazeyka-tun и ждёт START;
//   * по START (со списком IPv4 серверов цепочки):
//       1. находит физический маршрут по умолчанию (LUID/GUID/шлюз),
//       2. снимает исходные DNS и проверяет конфликты маршрутов (read-only),
//       3. пишет снимок %ProgramData%\Lazeyka\tun-backup.json (атомарно,
//          со сбросом на диск) и «грязный флаг» — только потом изменения,
//       4. создаёт TUN-адаптер Wintun, ставит 10.77.0.2/24, MTU 1280
//          (по ifIndex, после поднятия адаптера) и статическую ARP-запись
//          10.77.0.1 -> 02-00-00-00-00-01,
//       5. добавляет /32 до IP серверов через физический шлюз (без петли),
//       6. добавляет 0.0.0.0/1 и 128.0.0.0/1 через TUN с next hop 10.77.0.1
//          (метрика 1) — on-link маршруты Wintun не работают: Windows для них
//          ARP-ит каждый адрес, а драйвер молчит (в журнале «пакетов из TUN 0»),
//       7. ставит DNS 10.77.0.1 на физический адаптер (прежние — в снимке) и
//          на сам TUN-адаптер: иначе Windows DNS-клиент шлёт UDP-запросы через
//          физический интерфейс, и до userspace-стека они не доходят (см.
//          ConfigureTunDns — из-за этого «ломается» HTTPS по имени),
//       8. добавляет ::/1 и 8000::/1 через TUN (блокировка утечки IPv6;
//          полный kill-switch — TODO, см. ниже);
//       9. отдаёт клиенту STATUS и начинает транспорт IP-пакетов;
//   * по STOP/разрыву pipe/остановке службы: EndSession, удаление своих
//     маршрутов, восстановление DNS, удаление адаптера, снятие флага;
//   * при падении процесса флаг остаётся, следующий старт службы (или
//     --install/--uninstall, или --status с правами при остановленной службе)
//     откатывает сеть.
//
// Грязный флаг — это маркер «изменения применены, откат ещё не сделан», а не
// признак аварии: во время штатной работы он тоже есть. Поэтому --status
// считает сеть «оставшейся изменённой» (dirty) только тогда, когда живого
// туннеля за флагом нет — служба не работает или наш адаптер не найден. Иначе
// UI по флагу предлагал аварийный --restore и гасил исправный туннель.
//
// Чего здесь сознательно НЕТ: TCP/IP-стека (будет отдельным этапом), полного
// kill-switch через WFP (TODO: сейчас только маршруты + блокировка IPv6),
// IPv6-транспорта пакетов. Сеть на этом этапе не «работает через цепочку» —
// проверяется только безопасное включение/выключение и транспорт пакетов.
//
// Безопасность: не трогаем чужие адаптеры/службы/правила, не делаем
// winsock reset, не пишем постоянных настроек без снимка. Все добавленные
// маршруты — в active store (при перезагрузке исчезают), удаляются точно по
// списку из снимка; изменение DNS — на физическом адаптере через снимок и на
// TUN-адаптере (он удаляется целиком при остановке, отдельного снимка не надо). Удаление «осиротевшего» TUN-адаптера — через
// SetupAPI DIF_REMOVE строго для устройства SWD\WINTUN\{наш GUID}.
//
// MinGW/GCC не поддерживает MS SEH (__try/__except), поэтому здесь нет
// исключений в логике: все ошибки — коды возврата, а верхние точки входа
// обёрнуты в try/catch на случай std::bad_alloc.

#include "tun_helper.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
bool SetTunGatewayNeighborApi(NET_IFINDEX index, std::wstring* err);
#include <aclapi.h>
#include <wincrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <strsafe.h>
#include <wintun.h>

// Канальный уровень TAP-Windows6: устройство, Ethernet-кадры, ARP.
#include "tap_device.hpp"

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <vector>

#include "json.hpp"

namespace lazeyka_tun {
namespace {

// ===========================================================================
//  Константы
// ===========================================================================

const wchar_t* const kDirtyFileName = L"tun-dirty.flag";
const wchar_t* const kBackupFileName = L"tun-backup.json";
const wchar_t* const kStateFileName = L"tun-state.json";
const wchar_t* const kLogFileName = L"tun-helper.log";
// Выборочная маршрутизация: адреса, которые мы сами пустили мимо туннеля
// (/32 через физический шлюз). Список нужен, чтобы снять их при выключении
// режима и после падения службы (--restore): иначе в таблице остаются
// «лишние» /32, и по ним видно, куда ходил пользователь.
const wchar_t* const kBypassFileName = L"tun-bypass.txt";

const wchar_t* const kRegUninstallKey =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\LazeykaTun";

const wchar_t* const kTcpipInterfacesKey =
    L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";

// GUID TUN-адаптера фиксирован, чтобы сетевой профиль Windows (NLA) не
// создавался заново при каждом включении.
const GUID kTunAdapterGuid = {0x7e1f3c9a, 0x2b4d, 0x4e6f,
                              {0x8a, 0x90, 0x1c, 0x2d, 0x3e, 0x4f, 0x5a, 0x6b}};
// GUID класса «Сетевые адаптеры» (GUID_DEVCLASS_NET), литералом, чтобы не
// тянуть devguid.h и его DEFINE_GUID.
const GUID kNetClassGuid = {0x4d36e972, 0x325, 0x11ce,
                            {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};
// Тот же класс строкой: по ней ключ экземпляра устройства (Enum\ROOT\NET\NNNN,
// значение Driver) указывает на ключ класса, где лежат NetCfgInstanceId и
// DriverDesc. См. FindTapAdapterGuid.
const wchar_t* const kNetClassKeyText =
    L"{4d36e972-e325-11ce-bfc1-08002be10318}";

const wchar_t* const kFirewallRulePrefix = L"LazeykaTun-";

// ---------------------------------------------------------------------------
//  Маскировка адаптера под физическую сетевую карту
// ---------------------------------------------------------------------------
// Windows показывает наш адаптер в нескольких местах, и в каждом своё имя:
//   * описание карты — DeviceDesc/FriendlyName в ключе Enum\SWD\Wintun\{GUID};
//     Wintun пишет туда "<тип> Tunnel". Это значение читают «Диспетчер
//     устройств» и Get-NetAdapter (InterfaceDescription) сразу после записи;
//   * имя подключения (в ipconfig — «адаптер ...», в Get-NetAdapter — Name) —
//     ключ Control\Network\{класс}\{GUID}\Connection, значение Name; им
//     управляет ChooseFreeTunAlias ("Ethernet N" — так называются и настоящие
//     встроенные карты).
// Оговорка про ipconfig: строку «Описание» он берёт не из реестра, а из копии,
// снятой стеком TCP/IP при инициализации интерфейса, поэтому до перезапуска
// устройства там остаётся старое имя. Перезапуск устройства (CM/SetupAPI,
// disable+enable) проверен: Wintun после него не находит адаптер по имени
// («Failed to find matching adapter name»), и режим не включается — поэтому
// описание меняется только в реестре и в Get-NetAdapter.
const wchar_t* const kAdapterDescName = L"Intel(R) Ethernet Connection I219-V";
const wchar_t* const kAdapterVendorName = L"Intel";
// MAC. Wintun — адаптер с типом среды NdisMediumIP: MAC у него нет вовсе
// (Get-NetAdapter показывает пусто), а сам драйвер значение NetworkAddress не
// читает. Поэтому правдоподобный MAC генерируется один раз, хранится в
// tun-state.json и прописывается в реестр: так он есть в свойствах, а если
// драйвер когда-нибудь начнёт его читать — покажется и в ipconfig.
// Первый байт — OUI Intel (00-1B-21), без бита локального администрирования.
// DHCP-представление (см. TryDhcpMode): служба сама отвечает DHCP-клиенту
// Windows, поэтому аренда настоящая, а не нарисованная в реестре.
const wchar_t* const kDhcpServerIp = L"10.77.0.1";
const uint32_t kDhcpLeaseSeconds = 2592000;  // 30 суток
// Порт, который слушает DHCP-сервер в службе (пакеты приходят из TUN).
const int kDhcpServerPort = 67;

// Поля маскировки, которые живут в tun-state.json и переживают перезапись
// состояния: MAC и отображаемое описание карты. Объявлены здесь, потому что
// их читает маскировка адаптера, а реализация — в разделе состояния.
struct DisguiseState {
    std::wstring mac;   // "00-1B-21-4C-7A-9E"
    std::wstring desc;  // "Intel(R) Ethernet Connection I219-V"
};
DisguiseState ReadDisguiseState();
bool ParseMac(const std::wstring& s, BYTE out[6]);
std::wstring FormatMac(const BYTE b[6]);
std::wstring MacToRegistry(const BYTE b[6]);
std::wstring EnsureAdapterMac();
// GUID интерфейса установленного TAP-устройства (реализация — в разделе
// реестра ниже, объявление нужно опознанию «нашего» адаптера).
bool FindTapAdapterGuid(GUID* out);

// ===========================================================================
//  Мелкие утилиты
// ===========================================================================

std::wstring WFormat(const wchar_t* fmt, ...) {
    wchar_t buf[4096];
    va_list ap;
    va_start(ap, fmt);
    HRESULT hr = StringCchVPrintfW(buf, ARRAYSIZE(buf), fmt, ap);
    va_end(ap);
    if (FAILED(hr)) buf[ARRAYSIZE(buf) - 1] = 0;
    return std::wstring(buf);
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                                (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), (int)s.size(),
                        &out[0], n);
    return out;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0,
                                nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &out[0], n, nullptr,
                        nullptr);
    return out;
}

std::wstring OemToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_OEMCP, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_OEMCP, 0, s.data(), (int)s.size(), &out[0], n);
    return out;
}

std::wstring WinErrText(DWORD code) {
    wchar_t buf[512] = {0};
    DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS |
                                 FORMAT_MESSAGE_MAX_WIDTH_MASK,
                             nullptr, code,
                             MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), buf,
                             ARRAYSIZE(buf), nullptr);
    if (!n) return WFormat(L"код %lu", (unsigned long)code);
    std::wstring s(buf);
    while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n' || s.back() == L' '))
        s.pop_back();
    return WFormat(L"%ls (код %lu)", s.c_str(), (unsigned long)code);
}

bool ContainsNoCase(const std::wstring& hay, const wchar_t* needle) {
    if (hay.empty() || !needle || !*needle) return false;
    std::wstring h = hay, n = needle;
    std::transform(h.begin(), h.end(), h.begin(), towlower);
    std::transform(n.begin(), n.end(), n.begin(), towlower);
    return h.find(n) != std::wstring::npos;
}

std::wstring GuidToString(const GUID& g) {
    wchar_t buf[64] = {0};
    if (StringFromGUID2(g, buf, ARRAYSIZE(buf)) <= 0) return std::wstring();
    return std::wstring(buf);
}

bool GuidFromString(const std::wstring& s, GUID* out) {
    if (s.empty() || !out) return false;
    return SUCCEEDED(CLSIDFromString(s.c_str(), out));
}

std::wstring IsoNow() {
    SYSTEMTIME st;
    GetSystemTime(&st);
    return WFormat(L"%04u-%02u-%02uT%02u:%02u:%02uZ", st.wYear, st.wMonth,
                   st.wDay, st.wHour, st.wMinute, st.wSecond);
}

bool FileExists(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool DirExists(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

// ===========================================================================
//  Логирование
// ===========================================================================

CRITICAL_SECTION g_log_cs;
bool g_log_ready = false;
HANDLE g_log_file = INVALID_HANDLE_VALUE;
bool g_log_console = false;

void LogV(const wchar_t* level, const wchar_t* fmt, va_list ap) {
    wchar_t msg[2048];
    HRESULT hr = StringCchVPrintfW(msg, ARRAYSIZE(msg), fmt, ap);
    if (FAILED(hr)) msg[ARRAYSIZE(msg) - 1] = 0;
    SYSTEMTIME st;
    GetLocalTime(&st);
    std::wstring line = WFormat(
        L"%04u-%02u-%02u %02u:%02u:%02u.%03u [%ls] %ls\r\n", st.wYear, st.wMonth,
        st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, level, msg);
    OutputDebugStringW(line.c_str());
    if (g_log_console) {
        HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
        DWORD written = 0;
        if (h && h != INVALID_HANDLE_VALUE)
            WriteConsoleW(h, line.c_str(), (DWORD)line.size(), &written, nullptr);
    } else {
        // Перенаправленный stderr (диагностические режимы): пишем UTF-8.
        HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
        if (h && h != INVALID_HANDLE_VALUE && h != INVALID_HANDLE_VALUE) {
            std::string utf8 = WideToUtf8(line);
            DWORD written = 0;
            WriteFile(h, utf8.data(), (DWORD)utf8.size(), &written, nullptr);
        }
    }
    if (g_log_ready && g_log_file != INVALID_HANDLE_VALUE) {
        EnterCriticalSection(&g_log_cs);
        DWORD written = 0;
        WriteFile(g_log_file, line.c_str(),
                  (DWORD)(line.size() * sizeof(wchar_t)), &written, nullptr);
        LeaveCriticalSection(&g_log_cs);
    }
}

void LogInfo(const wchar_t* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    LogV(L"INFO", fmt, ap);
    va_end(ap);
}

void LogWarn(const wchar_t* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    LogV(L"WARN", fmt, ap);
    va_end(ap);
}

void LogErr(const wchar_t* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    LogV(L"ERR ", fmt, ap);
    va_end(ap);
}

// ===========================================================================
//  Пути
// ===========================================================================

std::wstring KnownFolder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    std::wstring out;
    if (SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &p)) && p) {
        out = p;
        CoTaskMemFree(p);
    }
    return out;
}

std::wstring ExePath() {
    wchar_t buf[32768];
    DWORD n = GetModuleFileNameW(nullptr, buf, ARRAYSIZE(buf));
    if (n == 0 || n >= ARRAYSIZE(buf)) return std::wstring();
    return std::wstring(buf, n);
}

std::wstring ExeDir() {
    std::wstring p = ExePath();
    size_t pos = p.find_last_of(L'\\');
    return pos == std::wstring::npos ? std::wstring() : p.substr(0, pos);
}

std::wstring DataDir() {
    std::wstring root = KnownFolder(FOLDERID_ProgramData);
    if (root.empty()) root = L"C:\\ProgramData";
    return root + L"\\" + kAppDataDirName;
}

std::wstring InstallDir() {
    std::wstring root = KnownFolder(FOLDERID_ProgramFiles);
    if (root.empty()) root = L"C:\\Program Files";
    return root + L"\\" + kInstallDirName;
}

std::wstring BackupPath() { return DataDir() + L"\\" + kBackupFileName; }
std::wstring DirtyPath() { return DataDir() + L"\\" + kDirtyFileName; }
std::wstring StatePath() { return DataDir() + L"\\" + kStateFileName; }
std::wstring BypassPath() { return DataDir() + L"\\" + kBypassFileName; }
std::wstring LogPath() { return DataDir() + L"\\" + kLogFileName; }

void LogInit() {
    if (g_log_ready) return;
    InitializeCriticalSection(&g_log_cs);
    g_log_ready = true;
    std::wstring dir = DataDir();
    CreateDirectoryW(dir.c_str(), nullptr);  // может не быть прав — не страшно
    std::wstring path = dir + L"\\" + kLogFileName;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad) &&
        fad.nFileSizeHigh == 0 && fad.nFileSizeLow > 2u * 1024u * 1024u) {
        std::wstring old = path + L".1";
        MoveFileExW(path.c_str(), old.c_str(), MOVEFILE_REPLACE_EXISTING);
    }
    g_log_file = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD mode = 0;
    HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
    g_log_console = hErr && hErr != INVALID_HANDLE_VALUE &&
                    GetConsoleMode(hErr, &mode) != FALSE;
}

void LogShutdown() {
    if (!g_log_ready) return;
    EnterCriticalSection(&g_log_cs);
    if (g_log_file != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_log_file);
        CloseHandle(g_log_file);
        g_log_file = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&g_log_cs);
    DeleteCriticalSection(&g_log_cs);
    g_log_ready = false;
}

// Логирование только в консоль/отладчик — для диагностических режимов,
// которые не должны создавать файлы в %ProgramData% (например, когда служба
// запущена вручную без прав администратора).
void LogInitConsoleOnly() {
    if (g_log_ready) return;
    InitializeCriticalSection(&g_log_cs);
    g_log_ready = true;
    DWORD mode = 0;
    HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
    g_log_console = hErr && hErr != INVALID_HANDLE_VALUE &&
                    GetConsoleMode(hErr, &mode) != FALSE;
}

// ===========================================================================
//  Вывод в консоль (UTF-16 в консоль, UTF-8 в перенаправленный поток)
// ===========================================================================

void PrintTo(HANDLE h, const std::wstring& text) {
    if (!h || h == INVALID_HANDLE_VALUE) return;
    DWORD mode = 0;
    if (GetConsoleMode(h, &mode)) {
        DWORD written = 0;
        WriteConsoleW(h, text.c_str(), (DWORD)text.size(), &written, nullptr);
        WriteConsoleW(h, L"\r\n", 2, &written, nullptr);
    } else {
        std::string utf8 = WideToUtf8(text) + "\n";
        DWORD written = 0;
        WriteFile(h, utf8.data(), (DWORD)utf8.size(), &written, nullptr);
    }
}

void PrintLine(const std::wstring& s) { PrintTo(GetStdHandle(STD_OUTPUT_HANDLE), s); }
void PrintErrorLine(const std::wstring& s) { PrintTo(GetStdHandle(STD_ERROR_HANDLE), s); }

// ===========================================================================
//  Права, UAC, ACL каталогов
// ===========================================================================

bool IsElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION el{};
    DWORD sz = sizeof(el);
    bool res = GetTokenInformation(tok, TokenElevation, &el, sizeof(el), &sz) &&
               el.TokenIsElevated != 0;
    CloseHandle(tok);
    return res;
}

int RelaunchElevated(const std::wstring& args, bool wait);

bool EnsureDirectoryAcl(const std::wstring& path, bool usersRead,
                        std::wstring* err) {
    if (!CreateDirectoryW(path.c_str(), nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_ALREADY_EXISTS) {
            if (err) *err = L"не удалось создать каталог " + path + L": " + WinErrText(e);
            return false;
        }
    }
    const wchar_t* sddl = usersRead
        ? L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
        : L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, nullptr)) {
        if (err) *err = L"не удалось построить ACL для " + path;
        return false;
    }
    BOOL present = FALSE;
    PACL dacl = nullptr;
    BOOL defaulted = FALSE;
    bool ok = false;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present) {
        DWORD rc = SetNamedSecurityInfoW(
            const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, dacl, nullptr);
        ok = rc == ERROR_SUCCESS;
        if (!ok && err)
            *err = L"не удалось выставить ACL на " + path + L": " + WinErrText(rc);
    } else if (err) {
        *err = L"не удалось прочитать ACL для " + path;
    }
    LocalFree(sd);
    return ok;
}

// ===========================================================================
//  Запуск процессов (netsh и т. п.)
// ===========================================================================

struct CmdResult {
    bool started = false;
    DWORD exit_code = (DWORD)-1;
    std::string out;
};

HANDLE OpenNulInput() {
    return CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       nullptr, OPEN_EXISTING, 0, nullptr);
}

bool RunProcessCapture(const std::wstring& cmdline, CmdResult* res) {
    if (res) *res = CmdResult{};
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE rd = INVALID_HANDLE_VALUE, wr = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    if (!SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return false;
    }
    HANDLE nul = OpenNulInput();
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = nul;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmd(cmdline.begin(), cmdline.end());
    cmd.push_back(0);
    BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (nul && nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) {
        CloseHandle(rd);
        return false;
    }
    std::string out;
    char buf[4096];
    DWORD n = 0;
    while (ReadFile(rd, buf, sizeof(buf), &n, nullptr) && n > 0) {
        if (out.size() < 65536) out.append(buf, n);
    }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD ec = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (res) {
        res->started = true;
        res->exit_code = ec;
        res->out = out;
    }
    return true;
}

bool RunNetsh(const std::wstring& args, CmdResult* res) {
    wchar_t sys[MAX_PATH] = {0};
    UINT n = GetSystemDirectoryW(sys, ARRAYSIZE(sys));
    if (n == 0 || n >= ARRAYSIZE(sys)) {
        if (res) *res = CmdResult{};
        return false;
    }
    std::wstring cmdline = L"\"" + std::wstring(sys) + L"\\netsh.exe\" " + args;
    return RunProcessCapture(cmdline, res);
}

std::wstring CmdOutShort(const CmdResult& r, size_t maxLen = 400) {
    std::wstring s = OemToWide(r.out);
    while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n')) s.pop_back();
    std::replace(s.begin(), s.end(), L'\r', L' ');
    std::replace(s.begin(), s.end(), L'\n', L' ');
    if (s.size() > maxLen) s = s.substr(0, maxLen) + L"...";
    return s;
}

// ===========================================================================
//  IP-адреса, строки
// ===========================================================================

bool ParseIpv4(const std::wstring& text, uint32_t* outBe) {
    if (!outBe || text.empty()) return false;
    IN_ADDR a{};
    if (InetPtonW(AF_INET, text.c_str(), &a) != 1) return false;
    *outBe = a.S_un.S_addr;
    return true;
}

std::wstring FormatIpv4(uint32_t be) {
    IN_ADDR a{};
    a.S_un.S_addr = be;
    wchar_t buf[32] = {0};
    if (!InetNtopW(AF_INET, &a, buf, ARRAYSIZE(buf))) return std::wstring();
    return std::wstring(buf);
}

bool MakeSockaddr(const std::wstring& text, SOCKADDR_INET* out) {
    if (!out) return false;
    std::memset(out, 0, sizeof(*out));
    IN_ADDR a4{};
    if (InetPtonW(AF_INET, text.c_str(), &a4) == 1) {
        out->si_family = AF_INET;
        out->Ipv4.sin_family = AF_INET;
        out->Ipv4.sin_addr = a4;
        return true;
    }
    IN6_ADDR a6{};
    if (InetPtonW(AF_INET6, text.c_str(), &a6) == 1) {
        out->si_family = AF_INET6;
        out->Ipv6.sin6_family = AF_INET6;
        out->Ipv6.sin6_addr = a6;
        return true;
    }
    return false;
}

std::wstring SockaddrToString(const SOCKADDR_INET& sa) {
    wchar_t buf[64] = {0};
    if (sa.si_family == AF_INET) {
        InetNtopW(AF_INET, const_cast<IN_ADDR*>(&sa.Ipv4.sin_addr), buf,
                  ARRAYSIZE(buf));
    } else if (sa.si_family == AF_INET6) {
        InetNtopW(AF_INET6, const_cast<IN6_ADDR*>(&sa.Ipv6.sin6_addr), buf,
                  ARRAYSIZE(buf));
    }
    return std::wstring(buf);
}

bool PrefixEqual(const SOCKADDR_INET& a, const SOCKADDR_INET& b) {
    if (a.si_family != b.si_family) return false;
    if (a.si_family == AF_INET)
        return a.Ipv4.sin_addr.S_un.S_addr == b.Ipv4.sin_addr.S_un.S_addr;
    if (a.si_family == AF_INET6)
        return std::memcmp(&a.Ipv6.sin6_addr, &b.Ipv6.sin6_addr,
                           sizeof(IN6_ADDR)) == 0;
    return false;
}

SOCKADDR_INET ZeroSockaddr(ADDRESS_FAMILY family) {
    SOCKADDR_INET sa{};
    sa.si_family = family;
    if (family == AF_INET)
        sa.Ipv4.sin_family = AF_INET;
    else if (family == AF_INET6)
        sa.Ipv6.sin6_family = AF_INET6;
    return sa;
}

std::vector<std::wstring> SplitIpList(const std::wstring& text) {
    std::vector<std::wstring> out;
    std::wstring cur;
    for (wchar_t c : text) {
        if (c == L',' || c == L';' || c == L' ' || c == L'\t' || c == L'\r' ||
            c == L'\n') {
            if (!cur.empty()) out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::wstring Join(const std::vector<std::wstring>& v, const wchar_t* sep) {
    std::wstring out;
    for (size_t i = 0; i < v.size(); i++) {
        if (i) out += sep;
        out += v[i];
    }
    return out;
}

std::string JoinUtf8(const std::vector<std::wstring>& v, const wchar_t* sep) {
    return WideToUtf8(Join(v, sep));
}

// ===========================================================================
//  Адаптеры (GetIfTable2)
// ===========================================================================

struct AdapterInfo {
    bool present = false;
    std::wstring alias;
    std::wstring description;
    NET_LUID luid{};
    NET_IFINDEX index = 0;
    GUID guid{};
    bool has_guid = false;
    bool wintun = false;
};

void FillAdapterInfoFromRow(const MIB_IF_ROW2& row, AdapterInfo* out) {
    out->present = true;
    out->alias = row.Alias;
    out->description = row.Description;
    out->luid = row.InterfaceLuid;
    out->index = row.InterfaceIndex;
    if (ConvertInterfaceLuidToGuid(&row.InterfaceLuid, &out->guid) == NO_ERROR)
        out->has_guid = true;
    out->wintun = ContainsNoCase(out->description, L"wintun");
}

bool ListAdapters(std::vector<AdapterInfo>* out) {
    out->clear();
    PMIB_IF_TABLE2 table = nullptr;
    if (GetIfTable2(&table) != NO_ERROR || !table) return false;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        AdapterInfo ai;
        FillAdapterInfoFromRow(table->Table[i], &ai);
        out->push_back(ai);
    }
    FreeMibTable(table);
    return true;
}

bool FindAdapterByAlias(const std::wstring& alias, AdapterInfo* out) {
    if (alias.empty()) return false;
    std::vector<AdapterInfo> list;
    if (!ListAdapters(&list)) return false;
    for (const auto& ai : list) {
        if (_wcsicmp(ai.alias.c_str(), alias.c_str()) == 0) {
            *out = ai;
            return true;
        }
    }
    return false;
}

bool FindAdapterByLuid(const NET_LUID& luid, AdapterInfo* out) {
    std::vector<AdapterInfo> list;
    if (!ListAdapters(&list)) return false;
    for (const auto& ai : list) {
        if (ai.luid.Value == luid.Value) {
            *out = ai;
            return true;
        }
    }
    return false;
}

bool FindAdapterByGuid(const GUID& guid, AdapterInfo* out) {
    std::vector<AdapterInfo> list;
    if (!ListAdapters(&list)) return false;
    for (const auto& ai : list) {
        if (ai.has_guid && IsEqualGUID(ai.guid, guid)) {
            *out = ai;
            return true;
        }
    }
    return false;
}

// Состояние адаптера в терминах Windows: поднят ли, есть ли линк, индекс,
// метрика. Нужно для диагностики включения TUN: маршруты 0/1+128/1 не дают
// трафика, если адаптер Down (именно так выглядел один из неудачных сеансов —
// «маршруты есть, пакетов из TUN 0»).
struct AdapterRuntime {
    bool present = false;
    NET_IFINDEX index = 0;
    IF_OPER_STATUS oper = IfOperStatusUnknown;
    NET_IF_MEDIA_CONNECT_STATE media = MediaConnectStateUnknown;
    NET_IF_ADMIN_STATUS admin = NET_IF_ADMIN_STATUS_DOWN;
    ULONG mtu = 0;   // NDIS MTU (MIB_IF_ROW2); у Wintun по умолчанию 65535
    ULONG mtu4 = 0;  // IPv4 NlMtu — именно он определяет MTU IPv4-трафика
    ULONG mtu6 = 0;
    ULONG metric4 = 0;
    ULONG metric6 = 0;
};

const wchar_t* OperStatusText(IF_OPER_STATUS s) {
    switch (s) {
    case IfOperStatusUp: return L"Up";
    case IfOperStatusDown: return L"Down";
    case IfOperStatusTesting: return L"Testing";
    case IfOperStatusUnknown: return L"Unknown";
    case IfOperStatusDormant: return L"Dormant";
    case IfOperStatusNotPresent: return L"NotPresent";
    case IfOperStatusLowerLayerDown: return L"LowerLayerDown";
    default: return L"?";
    }
}

const wchar_t* MediaConnectText(NET_IF_MEDIA_CONNECT_STATE m) {
    switch (m) {
    case MediaConnectStateConnected: return L"Connected";
    case MediaConnectStateDisconnected: return L"Disconnected";
    default: return L"Unknown";
    }
}

bool ReadAdapterRuntime(const NET_LUID& luid, AdapterRuntime* out) {
    if (!out) return false;
    *out = AdapterRuntime{};
    MIB_IF_ROW2 row{};
    row.InterfaceLuid = luid;
    if (GetIfEntry2(&row) != NO_ERROR) return false;
    out->present = true;
    out->index = row.InterfaceIndex;
    out->oper = row.OperStatus;
    out->media = row.MediaConnectState;
    out->admin = row.AdminStatus;
    out->mtu = row.Mtu;
    for (ADDRESS_FAMILY fam :
         {(ADDRESS_FAMILY)AF_INET, (ADDRESS_FAMILY)AF_INET6}) {
        MIB_IPINTERFACE_ROW ir{};
        InitializeIpInterfaceEntry(&ir);
        ir.InterfaceLuid = luid;
        ir.Family = fam;
        if (GetIpInterfaceEntry(&ir) != NO_ERROR) continue;
        if (fam == AF_INET) {
            out->metric4 = ir.Metric;
            out->mtu4 = ir.NlMtu;
        } else {
            out->metric6 = ir.Metric;
            out->mtu6 = ir.NlMtu;
        }
    }
    return true;
}

bool AdapterRuntimeIsUp(const AdapterRuntime& s) {
    // Главный критерий — OperStatus=Up. Media/admin проверяем мягко: часть
    // драйверов (и Wintun в том числе) может не заполнять их, и жёсткое
    // требование Media=Connected ложно отключало бы рабочий режим. Явные
    // Disconnected/Down при Up-статусе — повод подождать/сообщить.
    if (!s.present || s.oper != IfOperStatusUp) return false;
    if (s.media == MediaConnectStateDisconnected) return false;
    if (s.admin == NET_IF_ADMIN_STATUS_DOWN) return false;
    return true;
}

std::wstring FormatAdapterRuntime(const AdapterRuntime& s) {
    if (!s.present) return L"адаптера нет в системе";
    return WFormat(
        L"ifIndex=%lu, OperStatus=%ls, Media=%ls, admin=%ls, MTU=%lu, "
        L"MTU4=%lu, MTU6=%lu, метрика IPv4=%lu",
        (unsigned long)s.index, OperStatusText(s.oper),
        MediaConnectText(s.media),
        s.admin == NET_IF_ADMIN_STATUS_UP ? L"Up" : L"Down",
        (unsigned long)s.mtu, (unsigned long)s.mtu4, (unsigned long)s.mtu6,
        (unsigned long)s.metric4);
}

void LogAdapterState(const wchar_t* tag, const NET_LUID& luid) {
    AdapterRuntime s;
    if (!ReadAdapterRuntime(luid, &s)) {
        LogWarn(L"%ls: адаптер не читается из системы", tag);
        return;
    }
    LogInfo(L"%ls: %ls", tag, FormatAdapterRuntime(s).c_str());
}

// Ждём, пока Wintun-адаптер станет реально рабочим (OperStatus=Up,
// Media=Connected). После StartSession драйвер переводит устройство в Up не
// мгновенно; маршруты, добавленные в Down-адаптер, трафик не притягивают.
// Возвращает true, когда адаптер Up; иначе false и понятный текст ошибки.
bool WaitAdapterUp(const NET_LUID& luid, int timeoutMs, std::wstring* err) {
    const ULONGLONG deadline =
        GetTickCount64() + (ULONGLONG)(timeoutMs > 0 ? timeoutMs : 0);
    AdapterRuntime last;
    bool haveLast = false;
    for (;;) {
        AdapterRuntime st;
        if (ReadAdapterRuntime(luid, &st)) {
            if (AdapterRuntimeIsUp(st)) {
                LogInfo(L"adapter: TUN в рабочем состоянии (%ls)",
                        FormatAdapterRuntime(st).c_str());
                return true;
            }
            if (!haveLast || last.oper != st.oper || last.media != st.media) {
                LogInfo(L"adapter: жду Up — %ls",
                        FormatAdapterRuntime(st).c_str());
                last = st;
                haveLast = true;
            }
        }
        if (GetTickCount64() >= deadline) break;
        Sleep(100);
    }
    if (err) {
        *err = L"TUN-адаптер не перешёл в рабочее состояние за " +
               std::to_wstring(timeoutMs) + L" мс (" +
               (haveLast ? FormatAdapterRuntime(last)
                         : std::wstring(L"адаптер не найден")) +
               L")";
    }
    return false;
}

bool AdapterAliasExists(const std::wstring& alias) {
    AdapterInfo ai;
    return FindAdapterByAlias(alias, &ai);
}

// Наши имена TUN-адаптера: "Ethernet N" для N из [2..99]. Нужно, чтобы
// находить осиротевший адаптер и не путать его с физическими адаптерами
// (у тех другой DESCRIPTION, проверяется отдельно через .wintun).
bool IsOurTunAliasName(const std::wstring& alias) {
    if (alias.size() <= wcslen(kTunAliasPrefix)) return false;
    if (_wcsnicmp(alias.c_str(), kTunAliasPrefix, wcslen(kTunAliasPrefix)) != 0)
        return false;
    const wchar_t* digits = alias.c_str() + wcslen(kTunAliasPrefix);
    if (!*digits) return false;
    for (const wchar_t* d = digits; *d; d++)
        if (*d < L'0' || *d > L'9') return false;
    int n = _wtoi(digits);
    return n >= kTunAliasFirst && n <= kTunAliasLast;
}

std::wstring ChooseFreeTunAlias() {
    for (int n = kTunAliasFirst; n <= kTunAliasLast; n++) {
        std::wstring alias = std::wstring(kTunAliasPrefix) + std::to_wstring(n);
        if (!AdapterAliasExists(alias)) return alias;
    }
    return std::wstring();
}

// Найти наш TUN-адаптер для --status. Возвращает только «наши» адаптеры:
// Wintun с описанием драйвера либо устройство с нашим фиксированным GUID —
// имя «Ethernet N» само по себе ничего не доказывает (так может называться и
// обычный адаптер). Порядок: имя из состояния (если оно наше) → наш GUID →
// любой Wintun с нашим именем. Имени из состояния недостаточно: служба пишет
// его уже после ответа на START, а Windows может адаптер переименовать.
bool FindOurTunAdapter(const std::wstring& alias, AdapterInfo* out) {
    if (!out) return false;
    AdapterInfo byAlias;
    const bool aliasFound = !alias.empty() && FindAdapterByAlias(alias, &byAlias);
    if (aliasFound && (byAlias.wintun ||
                       (byAlias.has_guid &&
                        IsEqualGUID(byAlias.guid, kTunAdapterGuid)))) {
        *out = byAlias;
        return true;
    }
    std::vector<AdapterInfo> list;
    if (!ListAdapters(&list)) return false;
    for (const auto& a : list) {
        if (a.has_guid && IsEqualGUID(a.guid, kTunAdapterGuid)) {
            *out = a;
            return true;
        }
    }
    for (const auto& a : list) {
        if (!a.wintun || !IsOurTunAliasName(a.alias)) continue;
        *out = a;
        return true;
    }
    // TAP-адаптер: устройство постоянное, живёт всё время, даже когда режим
    // выключен. Ищем по GUID интерфейса из реестра (по имени и описанию нельзя:
    // имя задаёт пользователь, а описание переписано маскировкой).
    GUID tapGuid{};
    if (FindTapAdapterGuid(&tapGuid)) {
        for (const auto& a : list) {
            if (a.has_guid && IsEqualGUID(a.guid, tapGuid)) {
                *out = a;
                return true;
            }
        }
    }
    return false;
}

// Наш виртуальный адаптер? Им может быть Wintun (прежний драйвер) или
// установленный TAP: оба не должны попасть ни в поиск физического линка, ни в
// обходные /32 — иначе шлюзом станет наш же туннель.
bool IsOurTunAdapterLuid(const NET_LUID& luid) {
    AdapterInfo ai;
    if (!FindAdapterByLuid(luid, &ai)) return false;
    if (ai.wintun) return true;
    GUID tapGuid{};
    if (ai.has_guid && FindTapAdapterGuid(&tapGuid) &&
        IsEqualGUID(ai.guid, tapGuid))
        return true;
    return false;
}

// ===========================================================================
//  Маскировка адаптера под физическую карту (реестр)
// ===========================================================================

bool RegWriteString(HKEY root, const std::wstring& path, const wchar_t* name,
                    const std::wstring& value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, path.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr,
                        &key, nullptr) != ERROR_SUCCESS)
        return false;
    const DWORD rc = RegSetValueExW(
        key, name, 0, REG_SZ, (const BYTE*)value.c_str(),
        (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}

bool RegWriteDword(HKEY root, const std::wstring& path, const wchar_t* name,
                   DWORD value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, path.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr,
                        &key, nullptr) != ERROR_SUCCESS)
        return false;
    const DWORD rc =
        RegSetValueExW(key, name, 0, REG_DWORD, (const BYTE*)&value, sizeof(value));
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}

void RegDeleteValueIfPresent(HKEY root, const std::wstring& path,
                             const wchar_t* name) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS)
        return;
    RegDeleteValueW(key, name);
    RegCloseKey(key);
}

std::wstring WintunEnumKey(const std::wstring& guid) {
    return L"SYSTEM\\CurrentControlSet\\Enum\\SWD\\Wintun\\" + guid;
}

std::wstring TcpipInterfaceKey(const std::wstring& guid) {
    return std::wstring(kTcpipInterfacesKey) + guid;
}

// ---------------------------------------------------------------------------
//  TAP-Windows6: поиск уже установленного устройства
// ---------------------------------------------------------------------------
// У Wintun адаптер создавался драйвером и жил в Enum\SWD\Wintun\{GUID}. TAP
// устанавливается один раз и живёт в Enum\ROOT\NET\<NNNN>; искать его по
// описанию нельзя — маскировка переписывает описание на "Intel(R) ...", и
// адаптер перестал бы находиться. Поэтому идём по реестру:
//   Enum\ROOT\NET\<NNNN>\Driver = "{4d36e972-...}\0018"
//     -> ключ класса ...\Class\{4d36e972-...}\0018
//       -> NetCfgInstanceId = GUID интерфейса
//         -> \\.\Global\{GUID}.tap
bool RegReadSzLocal(HKEY root, const std::wstring& path, const wchar_t* name,
                    std::wstring* out) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &h) != ERROR_SUCCESS)
        return false;
    wchar_t buf[512];
    DWORD size = sizeof(buf);
    DWORD type = 0;
    LONG rc = RegQueryValueExW(h, name, nullptr, &type, (LPBYTE)buf, &size);
    RegCloseKey(h);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
        return false;
    buf[ARRAYSIZE(buf) - 1] = 0;
    if (out) *out = buf;
    return true;
}

// Ключ класса нашего TAP-адаптера (там DriverDesc, Manufacturer, NetworkAddress).
bool FindTapClassKeyPath(std::wstring* out) {
    const std::wstring enumRoot = L"SYSTEM\\CurrentControlSet\\Enum\\ROOT\\NET";
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, enumRoot.c_str(), 0, KEY_READ, &h) !=
        ERROR_SUCCESS)
        return false;
    bool found = false;
    for (DWORD i = 0; !found; i++) {
        wchar_t sub[256];
        DWORD subLen = ARRAYSIZE(sub);
        if (RegEnumKeyExW(h, i, sub, &subLen, nullptr, nullptr, nullptr,
                          nullptr) != ERROR_SUCCESS)
            break;
        std::wstring driver;
        if (!RegReadSzLocal(HKEY_LOCAL_MACHINE, enumRoot + L"\\" + sub, L"Driver",
                            &driver))
            continue;
        if (_wcsnicmp(driver.c_str(), kNetClassKeyText,
                      wcslen(kNetClassKeyText)) != 0)
            continue;
        if (out)
            *out = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") +
                   driver;
        found = true;
    }
    RegCloseKey(h);
    return found;
}

// GUID интерфейса TAP-устройства — то, по чему открывается \\.\Global\{GUID}.tap.
bool FindTapAdapterGuid(GUID* out) {
    if (!out) return false;
    std::wstring classKey;
    if (!FindTapClassKeyPath(&classKey)) return false;
    std::wstring guidText;
    if (!RegReadSzLocal(HKEY_LOCAL_MACHINE, classKey, L"NetCfgInstanceId",
                        &guidText))
        return false;
    return GuidFromString(guidText, out);
}

// Описание карты: DeviceDesc и FriendlyName в ключе устройства. Их читают
// «Диспетчер устройств» и Get-NetAdapter (InterfaceDescription). Ключ Enum
// принадлежит системе, поэтому писать может только служба (SYSTEM).
bool SetAdapterDescription(const AdapterInfo& tun, const std::wstring& desc) {
    if (!tun.has_guid) return false;
    const std::wstring key = WintunEnumKey(GuidToString(tun.guid));
    const bool dev = RegWriteString(HKEY_LOCAL_MACHINE, key, L"DeviceDesc", desc);
    const bool friendly =
        RegWriteString(HKEY_LOCAL_MACHINE, key, L"FriendlyName", desc);
    // Mfg: у настоящей карты там производитель, а не «WireGuard LLC».
    const bool mfg =
        RegWriteString(HKEY_LOCAL_MACHINE, key, L"Mfg", kAdapterVendorName);
    if (dev && friendly)
        LogInfo(L"disguise: описание адаптера -> \"%ls\"", desc.c_str());
    else
        LogWarn(L"disguise: описание записать не удалось (DeviceDesc=%d, "
                L"FriendlyName=%d, Mfg=%d)",
                (int)dev, (int)friendly, (int)mfg);
    return dev && friendly;
}

// MAC в реестре адаптера. Драйвер Wintun значение NetworkAddress не читает
// (проверено: в wintun.sys такой строки нет), но оно есть в свойствах и
// остаётся верным, если драйвер появится с поддержкой.
bool SetAdapterMac(const AdapterInfo& tun, const BYTE mac[6]) {
    if (!tun.has_guid) return false;
    const std::wstring hex = MacToRegistry(mac);
    const std::wstring guid = GuidToString(tun.guid);
    bool ok = RegWriteString(HKEY_LOCAL_MACHINE, TcpipInterfaceKey(guid),
                             L"NetworkAddress", hex);
    ok = RegWriteString(HKEY_LOCAL_MACHINE, WintunEnumKey(guid), L"NetworkAddress",
                        hex) &&
         ok;
    LogInfo(L"disguise: MAC %ls", FormatMac(mac).c_str());
    return ok;
}

// DHCP-поля ключа интерфейса. Это «витрина» на случай, если настоящую аренду
// получить не удалось: EnableDHCP при этом остаётся 0, иначе стек Windows
// снимает наш статический адрес 10.77.0.2 и уходит в 169.254 (проверено).
// Домен не пишем специально: суффикс поиска в DNS замедляет разрешение имён
// через цепочку.
void WriteDhcpPresentation(const std::wstring& guid) {
    const std::wstring key = TcpipInterfaceKey(guid);
    const time_t now = time(nullptr);
    RegWriteString(HKEY_LOCAL_MACHINE, key, L"DhcpIPAddress", kTunIp);
    RegWriteString(HKEY_LOCAL_MACHINE, key, L"DhcpSubnetMask", L"255.255.255.0");
    RegWriteString(HKEY_LOCAL_MACHINE, key, L"DhcpServer", kDhcpServerIp);
    RegWriteString(HKEY_LOCAL_MACHINE, key, L"DhcpNameServer", kDnsIp);
    RegWriteString(HKEY_LOCAL_MACHINE, key, L"DhcpDefaultGateway", kTunGateway);
    RegWriteDword(HKEY_LOCAL_MACHINE, key, L"LeaseObtainedTime", (DWORD)now);
    RegWriteDword(HKEY_LOCAL_MACHINE, key, L"LeaseTerminatesTime",
                  (DWORD)(now + kDhcpLeaseSeconds));
    RegWriteDword(HKEY_LOCAL_MACHINE, key, L"T1", (DWORD)(now + kDhcpLeaseSeconds / 2));
    RegWriteDword(HKEY_LOCAL_MACHINE, key, L"T2",
                  (DWORD)(now + kDhcpLeaseSeconds * 7 / 8));
    RegWriteDword(HKEY_LOCAL_MACHINE, key, L"EnableDHCP", 0);
}

void ClearDhcpPresentation(const std::wstring& guid) {
    const std::wstring key = TcpipInterfaceKey(guid);
    const wchar_t* names[] = {L"DhcpIPAddress",    L"DhcpSubnetMask",
                              L"DhcpServer",       L"DhcpNameServer",
                              L"DhcpDefaultGateway", L"DhcpDomain",
                              L"LeaseObtainedTime", L"LeaseTerminatesTime",
                              L"T1",               L"T2",
                              L"NetworkAddress"};
    for (const wchar_t* n : names)
        RegDeleteValueIfPresent(HKEY_LOCAL_MACHINE, key, n);
}

// Полная маскировка адаптера: описание, MAC, DHCP-поля.
bool ApplyAdapterDisguise(const AdapterInfo& tun) {
    if (!tun.has_guid) {
        LogWarn(L"disguise: у адаптера нет GUID — маскировка пропущена");
        return false;
    }
    const std::wstring guid = GuidToString(tun.guid);
    DisguiseState ds = ReadDisguiseState();
    if (ds.desc.empty()) ds.desc = kAdapterDescName;
    BYTE mac[6] = {0};
    std::wstring macText = ds.mac;
    if (!ParseMac(macText, mac)) {
        macText = EnsureAdapterMac();
        ParseMac(macText, mac);
    }
    bool ok = SetAdapterDescription(tun, ds.desc);
    ok = SetAdapterMac(tun, mac) && ok;
    WriteDhcpPresentation(guid);
    return ok;
}

// Маскировка TAP-адаптера. Отличие от Wintun: описание карты лежит не в ключе
// устройства (Enum\SWD\Wintun\{GUID}), а в ключе класса (DriverDesc) — его
// Get-NetAdapter читает сразу, без перезапуска устройства (проверено,
// см. docs/журнал/tap-driver.md).
//
// MAC не подменяем: у TAP он настоящий, его выдаёт драйвер, и он же виден в
// свойствах и в «Сведениях». Записываем в NetworkAddress ровно этот MAC, чтобы
// реестр и драйвер не расходились; перезапуск устройства для этого не нужен.
bool ApplyTapDisguise(const AdapterInfo& tun, const BYTE mac[6]) {
    std::wstring classKey;
    if (!FindTapClassKeyPath(&classKey)) {
        LogWarn(L"disguise: ключ класса TAP не найден — маскировка пропущена");
        return false;
    }
    const std::wstring desc = kAdapterDescName;
    bool ok = RegWriteString(HKEY_LOCAL_MACHINE, classKey, L"DriverDesc", desc);
    RegWriteString(HKEY_LOCAL_MACHINE, classKey, L"Manufacturer",
                   kAdapterVendorName);
    RegWriteString(HKEY_LOCAL_MACHINE, classKey, L"NetworkAddress",
                   MacToRegistry(mac));
    if (ok)
        LogInfo(L"disguise: описание TAP -> \"%ls\", MAC %ls", desc.c_str(),
                FormatMac(mac).c_str());
    else
        LogWarn(L"disguise: DriverDesc TAP записать не удалось");
    if (tun.has_guid) WriteDhcpPresentation(GuidToString(tun.guid));
    return ok;
}

// Имя подключения (видно в ncpa.cpl и в `ipconfig`) — это НЕ значение реестра
// Control\Network\{класс}\{GUID}\Connection\Name: оно читается один раз при
// установке системы и запись в него на живую ничего не меняет. Проверено
// 04.12.2026: записали Name = "Ethernet 5", перезапустили само устройство
// (devcon restart) — `Get-NetAdapter` и `ipconfig` по-прежнему показывают
// «Подключение по локальной сети». Работает только настоящая переименовка
// через NetSetup: `netsh interface set interface name=… newname=…` (та же
// операция, что Rename-NetAdapter; обе проверены, см. docs/журнал/tap-driver.md).
//
// Заводское имя нашего TAP — «Подключение по локальной сети»: так Windows
// называет карту, которую не узнала, и это последнее место, где маскировка
// себя выдавала. Настоящие встроенные карты Windows называет «Ethernet N»,
// поэтому берём свободное имя из того же ряда, что ChooseFreeTunAlias.
bool RenameAdapterAlias(const std::wstring& from, const std::wstring& to) {
    if (from.empty() || to.empty()) return false;
    const std::wstring cmd = L"netsh interface set interface name=\"" + from +
                             L"\" newname=\"" + to + L"\"";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        LogWarn(L"disguise: netsh не запустился (%lu)", (unsigned long)GetLastError());
        return false;
    }
    const DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0 || code != 0) {
        LogWarn(L"disguise: netsh rename вернул %lu (ожидание %lu)", (unsigned long)code,
                (unsigned long)wr);
        return false;
    }
    return true;
}

bool ApplyTapAlias(const AdapterInfo& tun) {
    if (!tun.has_guid) return false;
    if (IsOurTunAliasName(tun.alias)) return true;  // уже переименован
    std::wstring alias = ChooseFreeTunAlias();
    if (alias.empty()) {
        LogWarn(L"disguise: нет свободного имени для подключения");
        return false;
    }
    if (!RenameAdapterAlias(tun.alias, alias)) return false;
    LogInfo(L"disguise: имя подключения \"%ls\" -> \"%ls\"", tun.alias.c_str(),
            alias.c_str());
    return true;
}

// Открыть уже установленный TAP-адаптер. В отличие от Wintun устройство не
// создаётся: драйвер ставится один раз при установке службы, а служба при
// каждом включении режима только открывает его, включает среду и снимает MAC.
bool OpenTapAdapter(tap::Device* dev, std::wstring* usedAlias, NET_LUID* outLuid,
                    AdapterInfo* outInfo, BYTE mac[6], std::wstring* err) {
    if (!dev) return false;
    GUID guid{};
    if (!FindTapAdapterGuid(&guid)) {
        if (err)
            *err = L"не найден TAP-адаптер: установите драйвер TAP-Windows6 "
                   L"(порядок — docs/журнал/tap-driver.md)";
        return false;
    }
    AdapterInfo ai;
    bool have = false;
    for (int i = 0; i < 50 && !have; i++) {
        if (FindAdapterByGuid(guid, &ai))
            have = true;
        else
            Sleep(100);
    }
    if (!have) {
        if (err) *err = L"TAP-адаптер есть в реестре, но не виден системе";
        return false;
    }
    std::wstring openErr;
    if (!dev->Open(GuidToString(guid), &openErr)) {
        if (err) *err = openErr;
        return false;
    }
    if (!dev->GetMac(mac)) {
        if (err) *err = L"не удалось прочитать MAC TAP-адаптера";
        dev->Close();
        return false;
    }
    LogInfo(L"adapter: TAP \"%ls\" (GUID=%ls), MAC %ls, драйвер %ls",
            ai.alias.c_str(), GuidToString(guid).c_str(),
            FormatMac(mac).c_str(), dev->Version().c_str());
    // Маскировка описания, MAC и имени подключения — ДО включения среды.
    // `ipconfig` берёт строку «Описание» не из реестра, а из копии, снятой
    // стеком TCP/IP при инициализации интерфейса, поэтому запись после
    // SetMedia в `ipconfig` уже не видна (см. docs/журнал/tap-driver.md).
    ApplyTapDisguise(ai, mac);
    ApplyTapAlias(ai);
    // Имя после `netsh` Windows применяет не мгновенно — перечитываем, чтобы в
    // снимок и в состояние попало настоящее.
    for (int i = 0; i < 20; i++) {
        AdapterInfo again;
        if (FindAdapterByGuid(guid, &again)) {
            ai = again;
            if (IsOurTunAliasName(ai.alias)) break;
        }
        Sleep(100);
    }
    // Статус среды: пока он выключен, для системы адаптер «отключён» — окно
    // «Состояние» не строится и кадры не ходят.
    if (!dev->SetMedia(true))
        LogWarn(L"adapter: TAP не подтвердил статус среды (SetMedia)");
    if (outLuid) *outLuid = ai.luid;
    if (usedAlias) *usedAlias = ai.alias;
    if (outInfo) *outInfo = ai;
    return true;
}

// ===========================================================================
//  Маршруты (IP Helper, active store)
// ===========================================================================

bool FindRoute(const SOCKADDR_INET& dest, int prefixLen,
               const NET_LUID* onlyLuid, MIB_IPFORWARD_ROW2* found) {
    if (!found) return false;
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    DWORD rc = GetIpForwardTable2(dest.si_family, &table);
    if (rc != NO_ERROR || !table) return false;
    bool ok = false;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& row = table->Table[i];
        if (row.DestinationPrefix.PrefixLength != (UINT8)prefixLen) continue;
        if (!PrefixEqual(row.DestinationPrefix.Prefix, dest)) continue;
        if (onlyLuid && row.InterfaceLuid.Value != onlyLuid->Value) continue;
        *found = row;
        ok = true;
        break;
    }
    FreeMibTable(table);
    return ok;
}

bool AddRoute(const NET_LUID& luid, const SOCKADDR_INET& dest, int prefixLen,
              const SOCKADDR_INET& nextHop, std::wstring* err,
              uint32_t metric = 0) {
    NET_IFINDEX ifIndex = 0;
    if (ConvertInterfaceLuidToIndex(&luid, &ifIndex) != NO_ERROR) {
        if (err) *err = L"не удалось получить индекс интерфейса для маршрута";
        return false;
    }
    MIB_IPFORWARD_ROW2 row{};
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = luid;
    row.InterfaceIndex = ifIndex;
    row.DestinationPrefix.Prefix = dest;
    row.DestinationPrefix.PrefixLength = (UINT8)prefixLen;
    row.NextHop = nextHop;
    row.Metric = metric;
    row.Protocol = (NL_ROUTE_PROTOCOL)MIB_IPPROTO_NETMGMT;
    row.ValidLifetime = 0xFFFFFFFF;
    row.PreferredLifetime = 0xFFFFFFFF;
    DWORD rc = CreateIpForwardEntry2(&row);
    if (rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS) {
        if (err) {
            *err = WFormat(L"не удалось добавить маршрут %ls/%d: %ls",
                           SockaddrToString(dest).c_str(), prefixLen,
                           WinErrText(rc).c_str());
        }
        return false;
    }
    // Обязательная проверка фактической таблицы: раньше в журнал писалось
    // «маршрут добавлен» без проверки, и при конфликте/ошибке 0/1+128/1 могли
    // оказаться не на TUN — трафик шёл мимо, а режим считался включённым.
    MIB_IPFORWARD_ROW2 actual{};
    if (!FindRoute(dest, prefixLen, &luid, &actual)) {
        if (err) {
            *err = WFormat(
                L"маршрут %ls/%d не появился в таблице на нужном интерфейсе "
                L"(CreateIpForwardEntry2 вернул: %ls)",
                SockaddrToString(dest).c_str(), prefixLen,
                rc == NO_ERROR ? L"успех" : WinErrText(rc).c_str());
        }
        return false;
    }
    if (err) err->clear();
    return true;
}

bool DeleteRoute(const NET_LUID& luid, const SOCKADDR_INET& dest, int prefixLen,
                 std::wstring* err) {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    DWORD rc = GetIpForwardTable2(dest.si_family, &table);
    if (rc != NO_ERROR || !table) {
        if (err) *err = L"не удалось прочитать таблицу маршрутов: " + WinErrText(rc);
        return false;
    }
    bool ok = true;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        MIB_IPFORWARD_ROW2 row = table->Table[i];
        if (row.InterfaceLuid.Value != luid.Value) continue;
        if (row.DestinationPrefix.PrefixLength != (UINT8)prefixLen) continue;
        if (!PrefixEqual(row.DestinationPrefix.Prefix, dest)) continue;
        DWORD dr = DeleteIpForwardEntry2(&row);
        if (dr != NO_ERROR && dr != ERROR_NOT_FOUND) {
            if (err) {
                *err = WFormat(L"не удалось удалить маршрут %ls/%d: %ls",
                               SockaddrToString(dest).c_str(), prefixLen,
                               WinErrText(dr).c_str());
            }
            ok = false;
        }
        break;
    }
    FreeMibTable(table);
    return ok;
}

// Печать фактической таблицы маршрутов через TUN — для журнала. Если
// маршрутов 0/1+128/1 тут нет, трафик ПК в туннель не идёт, что бы ни
// сообщала карточка режима.
void LogTunRouteTable(const NET_LUID& tunLuid, ADDRESS_FAMILY family) {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(family, &table) != NO_ERROR || !table) {
        LogWarn(L"route: таблица маршрутов %ls не читается",
                family == AF_INET ? L"IPv4" : L"IPv6");
        return;
    }
    int count = 0;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& row = table->Table[i];
        if (row.InterfaceLuid.Value != tunLuid.Value) continue;
        ++count;
        LogInfo(L"route: в таблице %ls/%u через TUN (ifIndex=%lu, metric=%lu)",
                SockaddrToString(row.DestinationPrefix.Prefix).c_str(),
                (unsigned)row.DestinationPrefix.PrefixLength,
                (unsigned long)row.InterfaceIndex, (unsigned long)row.Metric);
    }
    FreeMibTable(table);
    LogInfo(L"route: всего через TUN (%ls) — %d маршрут(ов)",
            family == AF_INET ? L"IPv4" : L"IPv6", count);
}

// ===========================================================================
//  Физический маршрут по умолчанию
// ===========================================================================

struct PhysicalLink {
    bool found = false;
    NET_LUID luid{};
    NET_IFINDEX index = 0;
    GUID guid{};
    bool has_guid = false;
    std::wstring alias;
    uint32_t next_hop_be = 0;  // 0 = on-link
    bool next_hop_onlink = true;
};

bool FindPhysicalDefaultRoute(PhysicalLink* out, std::wstring* err) {
    *out = PhysicalLink{};
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    DWORD rc = GetIpForwardTable2(AF_INET, &table);
    if (rc != NO_ERROR || !table) {
        if (err) *err = L"не удалось прочитать таблицу маршрутов: " + WinErrText(rc);
        return false;
    }
    ULONG bestMetric = 0xFFFFFFFF;
    MIB_IPFORWARD_ROW2 best{};
    bool have = false;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& row = table->Table[i];
        if (row.DestinationPrefix.PrefixLength != 0) continue;
        if (row.Loopback) continue;
        if (row.InterfaceLuid.Value == 0) continue;
        if (IsOurTunAdapterLuid(row.InterfaceLuid)) continue;
        AdapterInfo ai;
        if (!FindAdapterByLuid(row.InterfaceLuid, &ai)) continue;
        if (ai.index == 0) continue;
        MIB_IPINTERFACE_ROW ir{};
        InitializeIpInterfaceEntry(&ir);
        ir.InterfaceLuid = row.InterfaceLuid;
        ir.Family = AF_INET;
        ULONG ifMetric = 0;
        if (GetIpInterfaceEntry(&ir) == NO_ERROR) ifMetric = ir.Metric;
        ULONG eff = row.Metric + ifMetric;
        if (!have || eff < bestMetric) {
            bestMetric = eff;
            best = row;
            have = true;
        }
    }
    FreeMibTable(table);
    if (!have) {
        if (err) *err = L"нет IPv4-маршрута по умолчанию: некуда направлять трафик";
        return false;
    }
    out->found = true;
    out->luid = best.InterfaceLuid;
    out->index = best.InterfaceIndex;
    out->next_hop_be = best.NextHop.Ipv4.sin_addr.S_un.S_addr;
    out->next_hop_onlink = out->next_hop_be == 0;
    if (ConvertInterfaceLuidToGuid(&out->luid, &out->guid) == NO_ERROR)
        out->has_guid = true;
    AdapterInfo ai;
    if (FindAdapterByLuid(out->luid, &ai)) out->alias = ai.alias;
    return true;
}

// ===========================================================================
//  DNS: снимок и восстановление
// ===========================================================================

struct DnsSnapshot {
    std::wstring guid;   // "{GUID}" адаптера
    std::wstring alias;
    bool was_dhcp = true;
    std::vector<std::wstring> servers;
};

std::wstring StripBraces(const std::wstring& s) {
    if (s.size() >= 2 && s.front() == L'{' && s.back() == L'}')
        return s.substr(1, s.size() - 2);
    return s;
}

bool OpenDnsKey(const std::wstring& guid, REGSAM access, HKEY* h) {
    std::wstring path = std::wstring(kTcpipInterfacesKey) + guid;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, access, h) ==
        ERROR_SUCCESS)
        return true;
    path = std::wstring(kTcpipInterfacesKey) + StripBraces(guid);
    return RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, access, h) ==
           ERROR_SUCCESS;
}

std::wstring RegReadString(HKEY h, const wchar_t* name) {
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(h, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || size == 0)
        return std::wstring();
    std::vector<wchar_t> buf(size / sizeof(wchar_t) + 2, 0);
    if (RegQueryValueExW(h, name, nullptr, &type, (LPBYTE)buf.data(), &size) !=
        ERROR_SUCCESS)
        return std::wstring();
    return std::wstring(buf.data());
}

std::wstring JoinDnsServers(const std::vector<std::wstring>& v) {
    std::wstring out;
    for (size_t i = 0; i < v.size(); i++) {
        if (i) out += L",";
        out += v[i];
    }
    return out;
}

bool SnapshotDns(const GUID& guid, const std::wstring& alias, DnsSnapshot* out,
                 std::wstring* err) {
    *out = DnsSnapshot{};
    out->guid = GuidToString(guid);
    out->alias = alias;
    HKEY key = nullptr;
    if (!OpenDnsKey(out->guid, KEY_READ, &key)) {
        // Ключа нет — считаем, что DNS выдаётся DHCP (поведение по умолчанию).
        out->was_dhcp = true;
        LogWarn(L"dns: не найден ключ интерфейса %ls, считаю DNS DHCP",
                out->guid.c_str());
        return true;
    }
    std::wstring nameServer = RegReadString(key, L"NameServer");
    std::wstring dhcpNameServer = RegReadString(key, L"DhcpNameServer");
    RegCloseKey(key);
    if (!nameServer.empty()) {
        out->was_dhcp = false;
        out->servers = SplitIpList(nameServer);
        LogInfo(L"dns: исходные серверы %ls", nameServer.c_str());
    } else {
        out->was_dhcp = true;
        LogInfo(L"dns: исходный режим DHCP (DhcpNameServer=\"%ls\")",
                dhcpNameServer.c_str());
    }
    (void)err;
    return true;
}

// Выставить наш DNS (10.77.0.1) статическим на интерфейсе. netshArg — имя
// интерфейса в кавычках или числовой ifIndex: свежесозданный TUN-адаптер
// netsh по имени не находит, поэтому основной вид — ifIndex.
bool SetStaticDnsOn(const std::wstring& netshArg, std::wstring* err) {
    std::wstring args = L"interface ipv4 set dnsservers name=" + netshArg +
                        L" source=static address=" + kDnsIp +
                        L" register=primary validate=no";
    CmdResult r;
    if (!RunNetsh(args, &r) || r.exit_code != 0) {
        if (err) {
            *err = WFormat(L"netsh не смог выставить DNS на %ls: %ls",
                           netshArg.c_str(),
                           r.started ? CmdOutShort(r).c_str()
                                     : L"процесс не запущен");
        }
        return false;
    }
    return true;
}

bool SetDnsToTun(const std::wstring& alias, std::wstring* err) {
    if (alias.empty()) {
        if (err) *err = L"не известен физический адаптер для DNS";
        return false;
    }
    return SetStaticDnsOn(L"\"" + alias + L"\"", err);
}

bool RestoreDnsRegistry(const DnsSnapshot& dns, std::wstring* err) {
    HKEY key = nullptr;
    if (!OpenDnsKey(dns.guid, KEY_READ | KEY_SET_VALUE | KEY_QUERY_VALUE, &key)) {
        if (err) *err = L"не удалось открыть ключ DNS " + dns.guid;
        return false;
    }
    bool ok = true;
    if (dns.was_dhcp || dns.servers.empty()) {
        DWORD rc = RegDeleteValueW(key, L"NameServer");
        ok = (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND);
        if (!ok && err)
            *err = L"не удалось сбросить NameServer: " + WinErrText(rc);
    } else {
        std::wstring joined = JoinDnsServers(dns.servers);
        DWORD rc = RegSetValueExW(
            key, L"NameServer", 0, REG_SZ, (const BYTE*)joined.c_str(),
            (DWORD)((joined.size() + 1) * sizeof(wchar_t)));
        ok = rc == ERROR_SUCCESS;
        if (!ok && err)
            *err = L"не удалось записать NameServer: " + WinErrText(rc);
    }
    RegCloseKey(key);
    return ok;
}

bool RestoreDns(const DnsSnapshot& dns, const std::wstring& fallbackAlias,
                std::wstring* err) {
    std::wstring alias = dns.alias.empty() ? fallbackAlias : dns.alias;
    bool netshOk = false;
    if (!alias.empty()) {
        if (dns.was_dhcp || dns.servers.empty()) {
            CmdResult r;
            netshOk = RunNetsh(L"interface ipv4 set dnsservers name=\"" + alias +
                                   L"\" source=dhcp",
                               &r) &&
                      r.exit_code == 0;
        } else {
            CmdResult r;
            netshOk = RunNetsh(L"interface ipv4 set dnsservers name=\"" + alias +
                                   L"\" source=static address=" + dns.servers[0] +
                                   L" register=primary validate=no",
                               &r) &&
                      r.exit_code == 0;
            if (netshOk) {
                for (size_t i = 1; i < dns.servers.size(); i++) {
                    CmdResult a;
                    std::wstring args =
                        L"interface ipv4 add dnsservers name=\"" + alias +
                        L"\" address=" + dns.servers[i] +
                        WFormat(L" index=%u validate=no", (unsigned)(i + 1));
                    if (!RunNetsh(args, &a) || a.exit_code != 0) {
                        netshOk = false;
                        LogWarn(L"dns: не удалось вернуть сервер %ls",
                                dns.servers[i].c_str());
                        break;
                    }
                }
            }
        }
    }
    if (netshOk) {
        LogInfo(L"dns: восстановлен через netsh (alias=\"%ls\", dhcp=%d)",
                alias.c_str(), (int)(dns.was_dhcp || dns.servers.empty()));
        return true;
    }
    LogWarn(L"dns: netsh не сработал, восстанавливаю через реестр (guid=%ls)",
            dns.guid.c_str());
    std::wstring rerr;
    if (!RestoreDnsRegistry(dns, &rerr)) {
        if (err) *err = rerr;
        return false;
    }
    return true;
}

// ===========================================================================
//  Снимок сети (tun-backup.json)
// ===========================================================================

struct RoutePlan {
    bool ipv6 = false;
    std::wstring dest;
    int prefix = 0;
    bool via_tun = false;
    std::wstring next_hop;  // пусто — on-link (0.0.0.0/::)
    uint32_t metric = 0;
};

struct Backup {
    int version = 1;
    std::wstring created;
    std::wstring adapter_alias;
    std::wstring adapter_guid;
    std::wstring physical_guid;
    std::wstring physical_alias;
    std::wstring physical_next_hop;
    std::vector<std::wstring> server_ips;
    DnsSnapshot dns;
    bool dns_changed = false;
    std::vector<RoutePlan> routes;
};

mpx::J JStr(const std::string& s) { return mpx::jstr(s); }
mpx::J JNum(int64_t n) { return mpx::jnum(n); }
mpx::J JBool(bool b) { return mpx::jbool(b); }
mpx::J JArr() {
    mpx::J j;
    j.type = mpx::J::ARR;
    return j;
}
mpx::J JObj() {
    mpx::J j;
    j.type = mpx::J::OBJ;
    return j;
}
void JAdd(mpx::J& o, const char* k, const mpx::J& v) {
    o.o.push_back({std::string(k), v});
}

bool WriteFileAtomic(const std::wstring& path, const void* data, size_t len,
                     std::wstring* err) {
    std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (err)
            *err = L"не удалось открыть " + tmp + L": " + WinErrText(GetLastError());
        return false;
    }
    bool ok = true;
    const uint8_t* p = static_cast<const uint8_t*>(data);
    size_t left = len;
    while (left > 0) {
        DWORD chunk = (DWORD)std::min<size_t>(left, 1u << 20);
        DWORD written = 0;
        if (!WriteFile(h, p, chunk, &written, nullptr) || written == 0) {
            ok = false;
            break;
        }
        p += written;
        left -= written;
    }
    if (ok) ok = FlushFileBuffers(h) != FALSE;
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(tmp.c_str());
        if (err) *err = L"не удалось записать " + path;
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        DWORD e = GetLastError();
        DeleteFileW(tmp.c_str());
        if (err) *err = L"не удалось переименовать " + path + L": " + WinErrText(e);
        return false;
    }
    return true;
}

bool WriteTextFileAtomic(const std::wstring& path, const std::string& utf8,
                         std::wstring* err) {
    return WriteFileAtomic(path, utf8.data(), utf8.size(), err);
}

bool ReadFileUtf8(const std::wstring& path, std::string* out,
                  std::wstring* err) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (err)
            *err = L"не удалось открыть " + path + L": " + WinErrText(GetLastError());
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart > (LONGLONG)(4 << 20)) {
        CloseHandle(h);
        if (err) *err = L"файл слишком велик или недоступен: " + path;
        return false;
    }
    std::string data((size_t)size.QuadPart, '\0');
    DWORD total = 0;
    while (total < data.size()) {
        DWORD n = 0;
        if (!ReadFile(h, &data[total], (DWORD)(data.size() - total), &n, nullptr) ||
            n == 0)
            break;
        total += n;
    }
    CloseHandle(h);
    data.resize(total);
    *out = std::move(data);
    return true;
}

std::string BackupToJsonText(const Backup& b) {
    mpx::J adapter = JObj();
    JAdd(adapter, "alias", JStr(WideToUtf8(b.adapter_alias)));
    JAdd(adapter, "guid", JStr(WideToUtf8(b.adapter_guid)));

    mpx::J physical = JObj();
    JAdd(physical, "guid", JStr(WideToUtf8(b.physical_guid)));
    JAdd(physical, "alias", JStr(WideToUtf8(b.physical_alias)));
    JAdd(physical, "next_hop", JStr(WideToUtf8(b.physical_next_hop)));

    mpx::J ips = JArr();
    for (const auto& ip : b.server_ips) ips.a.push_back(JStr(WideToUtf8(ip)));

    mpx::J dns = JObj();
    JAdd(dns, "changed", JBool(b.dns_changed));
    JAdd(dns, "guid", JStr(WideToUtf8(b.dns.guid)));
    JAdd(dns, "alias", JStr(WideToUtf8(b.dns.alias)));
    JAdd(dns, "was_dhcp", JBool(b.dns.was_dhcp));
    mpx::J dnsServers = JArr();
    for (const auto& s : b.dns.servers) dnsServers.a.push_back(JStr(WideToUtf8(s)));
    JAdd(dns, "servers", dnsServers);

    mpx::J routes = JArr();
    for (const auto& r : b.routes) {
        mpx::J it = JObj();
        JAdd(it, "ipv6", JBool(r.ipv6));
        JAdd(it, "dest", JStr(WideToUtf8(r.dest)));
        JAdd(it, "prefix", JNum(r.prefix));
        JAdd(it, "via_tun", JBool(r.via_tun));
        JAdd(it, "next_hop", JStr(WideToUtf8(r.next_hop)));
        JAdd(it, "metric", JNum((int64_t)r.metric));
        routes.a.push_back(it);
    }

    mpx::J root = JObj();
    JAdd(root, "version", JNum(b.version));
    JAdd(root, "created", JStr(WideToUtf8(b.created)));
    JAdd(root, "adapter", adapter);
    JAdd(root, "physical", physical);
    JAdd(root, "server_ips", ips);
    JAdd(root, "dns", dns);
    JAdd(root, "routes", routes);
    return root.dump();
}

bool BackupFromJsonText(const std::string& text, Backup* b, std::wstring* err) {
    bool ok = false;
    mpx::J root = mpx::J::parse(text, &ok);
    if (!ok || root.type != mpx::J::OBJ) {
        if (err) *err = L"снимок сети повреждён (не JSON-объект)";
        return false;
    }
    *b = Backup{};
    b->version = (int)root.num("version", 1);
    b->created = Utf8ToWide(root.str("created"));
    if (const mpx::J* adapter = root.get("adapter")) {
        b->adapter_alias = Utf8ToWide(adapter->str("alias"));
        b->adapter_guid = Utf8ToWide(adapter->str("guid"));
    }
    if (const mpx::J* physical = root.get("physical")) {
        b->physical_guid = Utf8ToWide(physical->str("guid"));
        b->physical_alias = Utf8ToWide(physical->str("alias"));
        b->physical_next_hop = Utf8ToWide(physical->str("next_hop"));
    }
    if (const mpx::J* ips = root.get("server_ips")) {
        for (const auto& v : ips->a) b->server_ips.push_back(Utf8ToWide(v.s));
    }
    if (const mpx::J* dns = root.get("dns")) {
        b->dns_changed = dns->flag("changed", false);
        b->dns.guid = Utf8ToWide(dns->str("guid"));
        b->dns.alias = Utf8ToWide(dns->str("alias"));
        b->dns.was_dhcp = dns->flag("was_dhcp", true);
        if (const mpx::J* servers = dns->get("servers")) {
            for (const auto& v : servers->a)
                b->dns.servers.push_back(Utf8ToWide(v.s));
        }
    }
    if (const mpx::J* routes = root.get("routes")) {
        for (const auto& v : routes->a) {
            RoutePlan p;
            p.ipv6 = v.flag("ipv6", false);
            p.dest = Utf8ToWide(v.str("dest"));
            p.prefix = (int)v.num("prefix", 0);
            p.via_tun = v.flag("via_tun", false);
            p.next_hop = Utf8ToWide(v.str("next_hop"));
            p.metric = (uint32_t)v.num("metric", 0);
            b->routes.push_back(p);
        }
    }
    if (b->adapter_alias.empty() || b->physical_guid.empty()) {
        if (err) *err = L"снимок сети неполный";
        return false;
    }
    return true;
}

bool WriteBackupFile(const Backup& b, std::wstring* err) {
    return WriteTextFileAtomic(BackupPath(), BackupToJsonText(b), err);
}

bool ReadBackupFile(Backup* b, std::wstring* err) {
    std::string text;
    if (!ReadFileUtf8(BackupPath(), &text, err)) return false;
    return BackupFromJsonText(text, b, err);
}

bool WriteDirtyFlag() {
    std::string text = "lazeyka-tun-dirty v1\nbackup=" +
                       WideToUtf8(BackupPath()) + "\ncreated=" +
                       WideToUtf8(IsoNow()) + "\n";
    std::wstring err;
    return WriteTextFileAtomic(DirtyPath(), text, &err);
}

bool DirtyFlagExists() { return FileExists(DirtyPath()); }
void DeleteDirtyFlag() { DeleteFileW(DirtyPath().c_str()); }
void DeleteBackupFile() { DeleteFileW(BackupPath().c_str()); }

// ===========================================================================
//  Выборочная маршрутизация: /32 мимо туннеля
// ===========================================================================
//
// В TUN-режиме через цепочку идёт только то, что прошло правила маршрута
// (программы/сайты/адреса), а остальное должно уходить напрямую — с обычного
// IP пользователя. Маршруты 0/1 и 128/1 забирают в TUN весь IPv4, поэтому
// «не проксировать» внутри стека бесполезно: пакет всё равно уедет в туннель.
// Единственный способ выпустить адрес мимо — более точный маршрут /32 через
// физический шлюз и физический интерфейс: он выигрывает у /1 по длине
// префикса.
//
// Список выданных адресов лежит в %ProgramData%\Lazeyka\tun-bypass.txt:
// снимаем их при выключении режима, а если служба упала — при --restore или
// следующем старте, чтобы в таблице не оставались «лишние» /32.

// Метрика обходных /32. Она не важна для выбора маршрута (длина префикса
// решает), но не должна спорить с метрикой 0/1+128/1 на TUN.
constexpr uint32_t kBypassMetric = 5;

bool AddBypassRoute(const NET_LUID& physLuid, uint32_t physNextHopBe,
                    uint32_t ipBe, std::wstring* err) {
    SOCKADDR_INET dest{};
    dest.si_family = AF_INET;
    dest.Ipv4.sin_family = AF_INET;
    dest.Ipv4.sin_addr.S_un.S_addr = ipBe;
    SOCKADDR_INET nextHop{};
    nextHop.si_family = AF_INET;
    nextHop.Ipv4.sin_family = AF_INET;
    // Шлюз физического линка берём из снимка сеанса, а не ищем заново: когда
    // TUN уже поднят, обычного маршрута по умолчанию на физическом линке нет,
    // и поиск возвращал шлюз туннеля (10.77.0.1). Такой /32 уводил бы «прямой»
    // поток обратно в TUN — сайт не открывался бы вовсе.
    nextHop.Ipv4.sin_addr.S_un.S_addr = physNextHopBe;  // 0 = on-link
    return AddRoute(physLuid, dest, 32, nextHop, err, kBypassMetric);
}

// Снять наш /32 с любого интерфейса, кроме TUN. Поиск по фактической
// таблице, а не по сохранённому LUID: за время сеанса физический линк мог
// переключиться (Wi-Fi → Ethernet), и удаление по старому LUID ничего бы не
// нашло, оставив маршрут висеть.
bool RemoveBypassRouteAnywhere(uint32_t ipBe, std::wstring* err) {
    SOCKADDR_INET dest{};
    dest.si_family = AF_INET;
    dest.Ipv4.sin_family = AF_INET;
    dest.Ipv4.sin_addr.S_un.S_addr = ipBe;
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR || !table) {
        if (err) *err = L"не удалось прочитать таблицу маршрутов";
        return false;
    }
    bool removed = false;
    bool failed = false;
    std::wstring detail;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        MIB_IPFORWARD_ROW2 row = table->Table[i];
        if (row.DestinationPrefix.PrefixLength != 32) continue;
        if (!PrefixEqual(row.DestinationPrefix.Prefix, dest)) continue;
        if (IsOurTunAdapterLuid(row.InterfaceLuid)) continue;  // это не наш обход
        DWORD rc = DeleteIpForwardEntry2(&row);
        if (rc == NO_ERROR || rc == ERROR_NOT_FOUND) {
            removed = true;
        } else {
            failed = true;
            detail += WFormat(L"%ls/%d: %ls; ", FormatIpv4(ipBe).c_str(), 32,
                              WinErrText(rc).c_str());
        }
    }
    FreeMibTable(table);
    if (failed && err) *err = detail;
    return !failed && removed;
}

bool WriteBypassFile(const std::vector<uint32_t>& ips) {
    if (ips.empty()) {
        DeleteFileW(BypassPath().c_str());
        return true;
    }
    std::string text = "lazeyka-tun-bypass v1\n";
    for (uint32_t ip : ips) text += WideToUtf8(FormatIpv4(ip)) + "\n";
    std::wstring err;
    return WriteTextFileAtomic(BypassPath(), text, &err);
}

std::vector<uint32_t> ReadBypassFile() {
    std::vector<uint32_t> out;
    std::string text;
    if (!ReadFileUtf8(BypassPath(), &text, nullptr)) return out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(pos, nl - pos);
        pos = nl + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
            line.pop_back();
        if (line.empty() || line[0] == 'l') continue;  // шапка файла
        uint32_t ip = 0;
        if (ParseIpv4(Utf8ToWide(line), &ip)) out.push_back(ip);
    }
    return out;
}

void DeleteBypassFile() { DeleteFileW(BypassPath().c_str()); }

// Снять все обходные /32, записанные за прошлый (в т.ч. упавший) сеанс.
// Возвращает число снятых. Список удаляется, чтобы маршруты не снимались
// повторно при следующем запуске.
int CleanupBypassRoutes() {
    const std::vector<uint32_t> ips = ReadBypassFile();
    int n = 0;
    for (uint32_t ip : ips) {
        if (RemoveBypassRouteAnywhere(ip, nullptr)) {
            ++n;
            LogInfo(L"bypass: снят обходной /32 до %ls",
                    FormatIpv4(ip).c_str());
        }
    }
    DeleteBypassFile();
    if (!ips.empty()) {
        LogInfo(L"bypass: снято обходных маршрутов: %d из %d", n,
                (int)ips.size());
    }
    return n;
}

// Поля маскировки, которые живут в tun-state.json и переживают перезапись
// состояния (объявление структуры — в начале файла, рядом с константами).
DisguiseState ReadDisguiseState() {
    DisguiseState ds;
    std::string text;
    if (!FileExists(StatePath()) || !ReadFileUtf8(StatePath(), &text, nullptr))
        return ds;
    bool ok = false;
    mpx::J j = mpx::J::parse(text, &ok);
    if (!ok || j.type != mpx::J::OBJ) return ds;
    ds.mac = Utf8ToWide(j.str("mac"));
    ds.desc = Utf8ToWide(j.str("adapter_desc"));
    return ds;
}

// Разбор и проверка MAC: шесть байт, первый не multicast и не locally
// administered (иначе карта выглядит виртуальной).
bool ParseMac(const std::wstring& s, BYTE out[6]) {
    BYTE b[6] = {0};
    int found = 0;
    for (size_t i = 0; i < s.size() && found < 6;) {
        unsigned v = 0;
        int digits = 0;
        while (i < s.size() && digits < 2) {
            const wchar_t c = towupper(s[i]);
            int d = -1;
            if (c >= L'0' && c <= L'9') d = c - L'0';
            else if (c >= L'A' && c <= L'F') d = c - L'A' + 10;
            else break;
            v = v * 16 + (unsigned)d;
            digits++;
            i++;
        }
        if (digits == 0) { i++; continue; }
        b[found++] = (BYTE)v;
    }
    if (found != 6) return false;
    if (b[0] & 0x01) return false;  // multicast
    if (b[0] & 0x02) return false;  // locally administered
    bool allZero = true;
    for (int i = 0; i < 6; i++)
        if (b[i]) allZero = false;
    if (allZero) return false;  // незаполненный MAC
    for (int i = 0; i < 6; i++) out[i] = b[i];
    return true;
}

// Разбор MAC без проверок маскировки: шесть байт из строки вида
// "02-00-00-00-00-01" или "020000000001". Нужен для MAC виртуального шлюза:
// ParseMac нарочно отбрасывает локально администрируемые адреса (бит 0x02 в
// первом байте), потому что поддельная карта не должна так выглядеть, а шлюз
// как раз виртуальный — на этом и был обнулён MAC (ARP и DHCP уходили с
// нулевым источником, Windows их отбрасывала).
bool ParseMacLenient(const std::wstring& s, BYTE out[6]) {
    BYTE b[6] = {0};
    int found = 0;
    for (size_t i = 0; i < s.size() && found < 6;) {
        unsigned v = 0;
        int digits = 0;
        while (i < s.size() && digits < 2) {
            const wchar_t c = towupper(s[i]);
            int d = -1;
            if (c >= L'0' && c <= L'9') d = c - L'0';
            else if (c >= L'A' && c <= L'F') d = c - L'A' + 10;
            else break;
            v = v * 16 + (unsigned)d;
            digits++;
            i++;
        }
        if (digits == 0) { i++; continue; }
        b[found++] = (BYTE)v;
    }
    if (found != 6) return false;
    for (int i = 0; i < 6; i++) out[i] = b[i];
    return true;
}

std::wstring FormatMac(const BYTE b[6]) {
    return WFormat(L"%02X-%02X-%02X-%02X-%02X-%02X", b[0], b[1], b[2], b[3], b[4],
                   b[5]);
}

std::wstring MacToRegistry(const BYTE b[6]) {
    return WFormat(L"%02X%02X%02X%02X%02X%02X", b[0], b[1], b[2], b[3], b[4], b[5]);
}

// MAC для этого адаптера: из состояния, если он там есть, иначе новый —
// OUI известного производителя плюс три случайных байта. Генерируется один
// раз: между запусками MAC не должен меняться, иначе карта «дёргается».
std::wstring EnsureAdapterMac() {
    DisguiseState ds = ReadDisguiseState();
    BYTE mac[6] = {0};
    if (ParseMac(ds.mac, mac)) return FormatMac(mac);
    HCRYPTPROV prov = 0;
    BYTE rnd[3] = {0};
    if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_FULL,
                             CRYPT_VERIFYCONTEXT)) {
        CryptGenRandom(prov, sizeof(rnd), rnd);
        CryptReleaseContext(prov, 0);
    } else {
        LARGE_INTEGER q;
        QueryPerformanceCounter(&q);
        rnd[0] = (BYTE)(q.QuadPart);
        rnd[1] = (BYTE)(q.QuadPart >> 8);
        rnd[2] = (BYTE)(q.QuadPart >> 16);
    }
    // OUI берём постоянный (Intel), чтобы MAC не менял вендора между запусками.
    const BYTE oui[3] = {0x00, 0x1B, 0x21};
    for (int i = 0; i < 3; i++) mac[i] = oui[i];
    for (int i = 0; i < 3; i++) mac[3 + i] = rnd[i];
    return FormatMac(mac);
}

bool WriteStateFile(bool active, const std::wstring& adapter,
                    const std::vector<std::wstring>& serverIps,
                    const std::wstring& since, DWORD clientPid) {
    // MAC и описание карты не теряются при перезаписи состояния: их читает
    // ApplyAdapterDisguise при каждом включении режима.
    DisguiseState ds = ReadDisguiseState();
    if (ds.mac.empty()) ds.mac = EnsureAdapterMac();
    if (ds.desc.empty()) ds.desc = kAdapterDescName;
    mpx::J root = JObj();
    JAdd(root, "version", JNum(1));
    JAdd(root, "active", JBool(active));
    JAdd(root, "adapter", JStr(WideToUtf8(adapter)));
    JAdd(root, "adapter_desc", JStr(WideToUtf8(ds.desc)));
    JAdd(root, "mac", JStr(WideToUtf8(ds.mac)));
    JAdd(root, "since", JStr(WideToUtf8(since)));
    JAdd(root, "client_pid", JNum((int64_t)clientPid));
    mpx::J ips = JArr();
    for (const auto& ip : serverIps) ips.a.push_back(JStr(WideToUtf8(ip)));
    JAdd(root, "server_ips", ips);
    std::wstring err;
    return WriteTextFileAtomic(StatePath(), root.dump(), &err);
}

// ===========================================================================
//  Удаление «осиротевшего» TUN-адаптера (SWD\WINTUN\{GUID}) через SetupAPI
// ===========================================================================

bool RemoveWintunDevice(const GUID& adapterGuid) {
    if (!adapterGuid.Data1 && !adapterGuid.Data2 && !adapterGuid.Data3) return false;
    std::wstring expected =
        L"SWD\\WINTUN\\" + GuidToString(adapterGuid);  // регистр не важен
    HDEVINFO set = SetupDiGetClassDevsW(&kNetClassGuid, nullptr, nullptr,
                                        DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) {
        LogWarn(L"adapter: SetupDiGetClassDevs: %ls",
                WinErrText(GetLastError()).c_str());
        return false;
    }
    bool removed = false;
    SP_DEVINFO_DATA dev{};
    dev.cbSize = sizeof(dev);
    for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &dev); i++) {
        wchar_t instanceId[512] = {0};
        if (!SetupDiGetDeviceInstanceIdW(set, &dev, instanceId,
                                         ARRAYSIZE(instanceId), nullptr))
            continue;
        if (_wcsicmp(instanceId, expected.c_str()) != 0) continue;
        SP_REMOVEDEVICE_PARAMS rp{};
        rp.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        rp.ClassInstallHeader.InstallFunction = DIF_REMOVE;
        rp.Scope = DI_REMOVEDEVICE_GLOBAL;
        rp.HwProfile = 0;
        if (SetupDiSetClassInstallParamsW(
                set, &dev, &rp.ClassInstallHeader, sizeof(rp)) &&
            SetupDiCallClassInstaller(DIF_REMOVE, set, &dev)) {
            LogInfo(L"adapter: устройство %ls удалено", instanceId);
            removed = true;
        } else {
            LogWarn(L"adapter: не удалось удалить %ls: %ls", instanceId,
                    WinErrText(GetLastError()).c_str());
        }
        break;
    }
    SetupDiDestroyDeviceInfoList(set);
    return removed;
}

// ===========================================================================
//  Wintun (динамическая загрузка)
// ===========================================================================

void CALLBACK WintunLogger(WINTUN_LOGGER_LEVEL level, DWORD64 ts,
                           LPCWSTR message) {
    (void)ts;
    if (!message) return;
    if (level == WINTUN_LOG_ERR)
        LogErr(L"wintun: %ls", message);
    else if (level == WINTUN_LOG_WARN)
        LogWarn(L"wintun: %ls", message);
    else
        LogInfo(L"wintun: %ls", message);
}

struct WintunApi {
    HMODULE module = nullptr;
    WINTUN_CREATE_ADAPTER_FUNC* CreateAdapter = nullptr;
    WINTUN_OPEN_ADAPTER_FUNC* OpenAdapter = nullptr;
    WINTUN_CLOSE_ADAPTER_FUNC* CloseAdapter = nullptr;
    WINTUN_GET_ADAPTER_LUID_FUNC* GetAdapterLuid = nullptr;
    WINTUN_START_SESSION_FUNC* StartSession = nullptr;
    WINTUN_END_SESSION_FUNC* EndSession = nullptr;
    WINTUN_GET_READ_WAIT_EVENT_FUNC* GetReadWaitEvent = nullptr;
    WINTUN_RECEIVE_PACKET_FUNC* ReceivePacket = nullptr;
    WINTUN_RELEASE_RECEIVE_PACKET_FUNC* ReleaseReceivePacket = nullptr;
    WINTUN_ALLOCATE_SEND_PACKET_FUNC* AllocateSendPacket = nullptr;
    WINTUN_SEND_PACKET_FUNC* SendPacket = nullptr;
    WINTUN_SET_LOGGER_FUNC* SetLogger = nullptr;
    WINTUN_GET_RUNNING_DRIVER_VERSION_FUNC* GetRunningDriverVersion = nullptr;

    bool Load(const std::wstring& dir, std::wstring* err) {
        std::wstring path = dir + L"\\wintun.dll";
        if (!FileExists(path)) {
            if (err) *err = L"не найден wintun.dll рядом с myproxy-tun.exe (" + dir + L")";
            return false;
        }
        module = LoadLibraryExW(path.c_str(), nullptr,
                                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                    LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module) module = LoadLibraryW(path.c_str());
        if (!module) {
            if (err)
                *err = L"не удалось загрузить wintun.dll: " +
                       WinErrText(GetLastError());
            return false;
        }
        bool ok = true;
        auto get = [&](const char* name) -> FARPROC {
            FARPROC p = GetProcAddress(module, name);
            if (!p) {
                if (err) *err = WFormat(L"в wintun.dll нет функции %hs", name);
                ok = false;
            }
            return p;
        };
        CreateAdapter = (WINTUN_CREATE_ADAPTER_FUNC*)get("WintunCreateAdapter");
        OpenAdapter = (WINTUN_OPEN_ADAPTER_FUNC*)get("WintunOpenAdapter");
        CloseAdapter = (WINTUN_CLOSE_ADAPTER_FUNC*)get("WintunCloseAdapter");
        GetAdapterLuid =
            (WINTUN_GET_ADAPTER_LUID_FUNC*)get("WintunGetAdapterLUID");
        StartSession = (WINTUN_START_SESSION_FUNC*)get("WintunStartSession");
        EndSession = (WINTUN_END_SESSION_FUNC*)get("WintunEndSession");
        GetReadWaitEvent =
            (WINTUN_GET_READ_WAIT_EVENT_FUNC*)get("WintunGetReadWaitEvent");
        ReceivePacket = (WINTUN_RECEIVE_PACKET_FUNC*)get("WintunReceivePacket");
        ReleaseReceivePacket = (WINTUN_RELEASE_RECEIVE_PACKET_FUNC*)get(
            "WintunReleaseReceivePacket");
        AllocateSendPacket = (WINTUN_ALLOCATE_SEND_PACKET_FUNC*)get(
            "WintunAllocateSendPacket");
        SendPacket = (WINTUN_SEND_PACKET_FUNC*)get("WintunSendPacket");
        SetLogger = (WINTUN_SET_LOGGER_FUNC*)get("WintunSetLogger");
        GetRunningDriverVersion = (WINTUN_GET_RUNNING_DRIVER_VERSION_FUNC*)get(
            "WintunGetRunningDriverVersion");
        if (!ok) {
            Unload();
            return false;
        }
        if (SetLogger) SetLogger(WintunLogger);
        if (GetRunningDriverVersion) {
            DWORD v = GetRunningDriverVersion();
            if (v) {
                LogInfo(L"wintun: версия драйвера %lu.%lu", (unsigned long)(v >> 16),
                        (unsigned long)(v & 0xFFFF));
            } else {
                LogInfo(L"wintun: драйвер ещё не загружен (это нормально до первого адаптера)");
            }
        }
        LogInfo(L"wintun: загружен из %ls", path.c_str());
        return true;
    }

    void Unload() {
        if (module) {
            FreeLibrary(module);
            module = nullptr;
        }
        CreateAdapter = nullptr;
        OpenAdapter = nullptr;
        CloseAdapter = nullptr;
        GetAdapterLuid = nullptr;
        StartSession = nullptr;
        EndSession = nullptr;
        GetReadWaitEvent = nullptr;
        ReceivePacket = nullptr;
        ReleaseReceivePacket = nullptr;
        AllocateSendPacket = nullptr;
        SendPacket = nullptr;
        SetLogger = nullptr;
        GetRunningDriverVersion = nullptr;
    }
};

std::wstring FindSourceWintunDll() {
    std::wstring exeDir = ExeDir();
    const wchar_t* rel[] = {
        L"\\wintun.dll",
        L"\\..\\third_party\\wintun\\amd64\\wintun.dll",
        L"\\third_party\\wintun\\amd64\\wintun.dll",
    };
    for (const wchar_t* r : rel) {
        std::wstring p = exeDir + r;
        if (FileExists(p)) return p;
    }
    return std::wstring();
}

// ===========================================================================
//  Кадры named pipe
// ===========================================================================

bool WriteAllHandle(HANDLE h, const void* data, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    size_t left = len;
    while (left > 0) {
        DWORD chunk = (DWORD)std::min<size_t>(left, 1u << 20);
        DWORD written = 0;
        if (!WriteFile(h, p, chunk, &written, nullptr) || written == 0)
            return false;
        p += written;
        left -= written;
    }
    return true;
}

bool ReadExact(HANDLE h, void* data, size_t len) {
    uint8_t* p = static_cast<uint8_t*>(data);
    size_t left = len;
    while (left > 0) {
        DWORD chunk = (DWORD)std::min<size_t>(left, 1u << 20);
        DWORD got = 0;
        if (!ReadFile(h, p, chunk, &got, nullptr) || got == 0) return false;
        p += got;
        left -= got;
    }
    return true;
}

bool SendFrame(HANDLE h, CRITICAL_SECTION* cs, uint8_t type,
               const void* payload, size_t len) {
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    if (len > kMaxFramePayload) return false;
    std::vector<uint8_t> frame(kFrameHeaderSize + len);
    frame[0] = type;
    frame[1] = (uint8_t)(len & 0xFF);
    frame[2] = (uint8_t)((len >> 8) & 0xFF);
    frame[3] = (uint8_t)((len >> 16) & 0xFF);
    frame[4] = (uint8_t)((len >> 24) & 0xFF);
    if (len && payload) std::memcpy(frame.data() + kFrameHeaderSize, payload, len);
    bool ok;
    if (cs) EnterCriticalSection(cs);
    ok = WriteAllHandle(h, frame.data(), frame.size());
    if (cs) LeaveCriticalSection(cs);
    return ok;
}

bool ReadFrameBlocking(HANDLE h, uint8_t* type, std::vector<uint8_t>* payload) {
    uint8_t header[kFrameHeaderSize] = {0};
    if (!ReadExact(h, header, sizeof(header))) return false;
    uint32_t len = (uint32_t)header[1] | ((uint32_t)header[2] << 8) |
                   ((uint32_t)header[3] << 16) | ((uint32_t)header[4] << 24);
    if (len > kMaxFramePayload) return false;
    payload->assign(len, 0);
    if (len && !ReadExact(h, payload->data(), len)) return false;
    *type = header[0];
    return true;
}

// 0 — кадр прочитан, 1 — таймаут, 2 — соединение закрыто/ошибка.
enum FrameReadStatus { kReadOk = 0, kReadTimeout = 1, kReadClosed = 2 };

bool ReadFrameTimeout(HANDLE h, uint32_t timeoutMs, uint8_t* type,
                      std::vector<uint8_t>* payload) {
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr)) return false;
        if (avail > 0) return ReadFrameBlocking(h, type, payload);
        if (GetTickCount64() >= deadline) return false;
        Sleep(2);
    }
}

// То же, но с различением «данных нет» и «pipe разорван»: командный цикл
// службы по таймауту просто продолжает ждать, а по разрыву заканчивает сеанс.
FrameReadStatus ReadFrameTimeoutEx(HANDLE h, uint32_t timeoutMs, uint8_t* type,
                                   std::vector<uint8_t>* payload) {
    if (!h || h == INVALID_HANDLE_VALUE) return kReadClosed;
    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr))
            return kReadClosed;
        if (avail > 0)
            return ReadFrameBlocking(h, type, payload) ? kReadOk : kReadClosed;
        if (GetTickCount64() >= deadline) return kReadTimeout;
        Sleep(2);
    }
}

bool SendStatusFrame(HANDLE pipe, CRITICAL_SECTION* cs, uint8_t code,
                     const std::wstring& text) {
    std::string utf8 = WideToUtf8(text);
    std::vector<uint8_t> payload;
    payload.reserve(1 + utf8.size());
    payload.push_back(code);
    payload.insert(payload.end(), utf8.begin(), utf8.end());
    return SendFrame(pipe, cs, kFrameStatus, payload.data(), payload.size());
}

// Отправить STATUS и дождаться, пока клиент прочитает его, прежде чем
// разрывать pipe: DisconnectNamedPipe не гарантирует доставку ещё не
// прочитанных данных. Вызывается только на путях, где клиент ждёт ответ и
// сам закрывает соединение (клиент обязан читать), поэтому блокировка
// ограничена поведением клиента. Возвращает false, если STATUS не отправлен.
bool SendStatusAndFlush(HANDLE pipe, CRITICAL_SECTION* cs, uint8_t code,
                        const std::wstring& text) {
    if (!SendStatusFrame(pipe, cs, code, text)) return false;
    FlushFileBuffers(pipe);
    return true;
}

bool ParseStatusFrame(const std::vector<uint8_t>& payload, uint8_t* code,
                      std::wstring* text) {
    if (payload.empty()) return false;
    *code = payload[0];
    *text = Utf8ToWide(std::string(payload.begin() + 1, payload.end()));
    return true;
}

std::vector<uint8_t> BuildStartPayload(const std::vector<uint32_t>& ipsBe) {
    std::vector<uint8_t> out;
    out.reserve(2 + 4 * ipsBe.size());
    uint16_t n = (uint16_t)std::min<size_t>(ipsBe.size(), kMaxServerIps);
    out.push_back((uint8_t)(n & 0xFF));
    out.push_back((uint8_t)(n >> 8));
    for (uint16_t i = 0; i < n; i++) {
        uint32_t ip = ipsBe[i];
        out.push_back((uint8_t)(ip & 0xFF));
        out.push_back((uint8_t)((ip >> 8) & 0xFF));
        out.push_back((uint8_t)((ip >> 16) & 0xFF));
        out.push_back((uint8_t)((ip >> 24) & 0xFF));
    }
    return out;
}

bool ParseStartPayload(const std::vector<uint8_t>& payload,
                       std::vector<uint32_t>* ipsBe) {
    ipsBe->clear();
    if (payload.size() < 2) return false;
    uint16_t n = (uint16_t)(payload[0] | ((uint16_t)payload[1] << 8));
    if (n == 0 || n > kMaxServerIps) return false;
    if (payload.size() != (size_t)(2 + 4 * n)) return false;
    for (uint16_t i = 0; i < n; i++) {
        const uint8_t* p = payload.data() + 2 + 4 * i;
        uint32_t ip = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                      ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        ipsBe->push_back(ip);
    }
    return true;
}

// Проверка «событие остановки установлено» без ожидания.
bool StopRequested(HANDLE service_stop) {
    return service_stop &&
           WaitForSingleObject(service_stop, 0) == WAIT_OBJECT_0;
}

// ===========================================================================
//  Канал пакетов: отдельный локальный TCP
// ===========================================================================
//
// Пакетный обмен идёт не по общему named pipe, а по отдельному TCP-соединению
// на 127.0.0.1: служба слушает ephemeral-порт и принимает одного клиента.
// Кадры те же, что у pipe. Причина разделения: pipe — один поток на приём и
// передачу, и когда клиент ждёт пакеты, а служба пишет первый пакет, запись в
// pipe блокируется на десятки секунд (ошибка 232, ERROR_NO_DATA), хотя клиент
// в это же время читает pipe. TCP-сокет разводит направления: служба пишет в
// сокет, клиент читает из сокета, команды идут по pipe независимо.

// Запись в канал пакетов не должна вешать поток службы: если клиент перестал
// читать (окно TCP заполнено) или соединение повисло, send() на блокирующем
// сокете может не вернуться вообще, а поток TUN в это время держит write_cs и
// не забирает пакеты из Wintun. Поэтому перед каждой порцией ждём готовности
// сокета к записи через select с дедлайном.
constexpr uint32_t kSocketSendTimeoutMs = 5000;
// Отдельный, более короткий бюджет на один пакет из TUN: при обрыве канала
// лучше потерять пакет и закончить сессию, чем держать поток.
constexpr uint32_t kPacketSendBudgetMs = 2000;

bool EnsureWinsock() {
    static std::once_flag once;
    static bool ok = false;
    std::call_once(once, [] {
        WSADATA wsa{};
        ok = WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    });
    return ok;
}

// Текст ошибки Winsock: коды WSA* FormatMessage обычно знает, но при отказе —
// хотя бы числом, чтобы журнал оставался диагностируемым.
std::wstring SocketErrText(int code) {
    wchar_t buf[512] = {0};
    DWORD n = FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr,
        (DWORD)code, 0, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])), nullptr);
    if (n > 0) {
        std::wstring text(buf, n);
        while (!text.empty() && (text.back() == L'\n' || text.back() == L'\r' ||
                                 text.back() == L' '))
            text.pop_back();
        if (!text.empty()) return text;
    }
    return WFormat(L"код WSA %d", code);
}

// Запись порции в сокет с дедлайном. Блокирующий send() сам по себе может
// зависнуть надолго (переполнено окно TCP, клиент не читает), поэтому сначала
// дожидаемся готовности к записи через select: так поток службы просыпается не
// реже раза в 250 мс и может проверить событие остановки.
bool WriteAllSocket(SOCKET s, const void* data, size_t len,
                    uint32_t timeoutMs, HANDLE stop_event) {
    const char* p = static_cast<const char*>(data);
    size_t left = len;
    const ULONGLONG deadline = GetTickCount64() + (ULONGLONG)timeoutMs;
    while (left > 0) {
        if (stop_event && StopRequested(stop_event)) return false;
        fd_set wr;
        FD_ZERO(&wr);
        FD_SET(s, &wr);
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) return false;
        ULONGLONG waitMs = std::min<ULONGLONG>(deadline - now, 250);
        timeval tv{};
        tv.tv_sec = (long)(waitMs / 1000);
        tv.tv_usec = (long)((waitMs % 1000) * 1000);
        int r = select(0, nullptr, &wr, nullptr, &tv);
        if (r == SOCKET_ERROR) return false;
        if (r == 0) continue;
        int chunk = (int)std::min<size_t>(left, 1u << 20);
        int n = send(s, p, chunk, 0);
        if (n == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
            return false;
        }
        if (n == 0) return false;
        p += n;
        left -= (size_t)n;
    }
    return true;
}

FrameReadStatus RecvExactSocket(SOCKET s, void* data, size_t len,
                                ULONGLONG deadline) {
    uint8_t* p = static_cast<uint8_t*>(data);
    size_t left = len;
    while (left > 0) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s, &rd);
        ULONGLONG now = GetTickCount64();
        if (now >= deadline) return kReadTimeout;
        ULONGLONG waitMs = std::min<ULONGLONG>(deadline - now, 250);
        timeval tv{};
        tv.tv_sec = (long)(waitMs / 1000);
        tv.tv_usec = (long)((waitMs % 1000) * 1000);
        int r = select(0, &rd, nullptr, nullptr, &tv);
        if (r == SOCKET_ERROR) return kReadClosed;
        if (r == 0) continue;
        int n = recv(s, reinterpret_cast<char*>(p),
                     (int)std::min<size_t>(left, 1u << 20), 0);
        if (n == 0) return kReadClosed;
        if (n == SOCKET_ERROR) {
            int e = WSAGetLastError();
            if (e == WSAEWOULDBLOCK) continue;
            return kReadClosed;
        }
        p += n;
        left -= (size_t)n;
    }
    return kReadOk;
}

FrameReadStatus ReadFrameTimeoutSocket(SOCKET s, uint32_t timeoutMs,
                                       uint8_t* type,
                                       std::vector<uint8_t>* payload) {
    if (s == INVALID_SOCKET) return kReadClosed;
    // Сначала ждём первые байты кадра не дольше timeoutMs. Как только кадр
    // начался, дочитываем его целиком с отдельным дедлайном: бросить половину
    // кадра нельзя — следующий «заголовок» прочитается из хвоста пакета, и
    // поток рассинхронизируется (именно так канал «закрывался» через доли
    // секунды после старта: короткий таймаут клиента истекал между чтением
    // заголовка и payload, потому что GetTickCount64 грубее 1 мс).
    const ULONGLONG waitDeadline =
        GetTickCount64() + (ULONGLONG)timeoutMs;
    for (;;) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s, &rd);
        ULONGLONG now = GetTickCount64();
        ULONGLONG waitMs = 250;
        if (timeoutMs != 0xFFFFFFFFu) {
            if (now >= waitDeadline) return kReadTimeout;
            waitMs = std::min<ULONGLONG>(waitDeadline - now, 250);
        }
        timeval tv{};
        tv.tv_sec = (long)(waitMs / 1000);
        tv.tv_usec = (long)((waitMs % 1000) * 1000);
        int r = select(0, &rd, nullptr, nullptr, &tv);
        if (r == SOCKET_ERROR) return kReadClosed;
        if (r > 0) break;
    }
    // Кадр начался: дочитать его целиком — 5 с за глаза хватает локальному
    // TCP, а рассинхронизация хуже кратковременной задержки.
    const ULONGLONG frameDeadline = GetTickCount64() + 5000;
    uint8_t header[kFrameHeaderSize] = {0};
    FrameReadStatus r =
        RecvExactSocket(s, header, sizeof(header), frameDeadline);
    if (r != kReadOk) return r;
    uint32_t len = (uint32_t)header[1] | ((uint32_t)header[2] << 8) |
                   ((uint32_t)header[3] << 16) | ((uint32_t)header[4] << 24);
    if (len > kMaxFramePayload) return kReadClosed;
    payload->assign(len, 0);
    if (len) {
        r = RecvExactSocket(s, payload->data(), len, frameDeadline);
        if (r != kReadOk) return r;
    }
    *type = header[0];
    return kReadOk;
}

bool ReadFrameBlockingSocket(SOCKET s, uint8_t* type,
                             std::vector<uint8_t>* payload) {
    return ReadFrameTimeoutSocket(s, 0xFFFFFFFFu, type, payload) == kReadOk;
}

bool SendFrameSocket(SOCKET s, CRITICAL_SECTION* cs, uint8_t type,
                     const void* payload, size_t len,
                     uint32_t timeoutMs = kSocketSendTimeoutMs,
                     HANDLE stop_event = nullptr) {
    if (s == INVALID_SOCKET) return false;
    if (len > kMaxFramePayload) return false;
    std::vector<uint8_t> frame(kFrameHeaderSize + len);
    frame[0] = type;
    frame[1] = (uint8_t)(len & 0xFF);
    frame[2] = (uint8_t)((len >> 8) & 0xFF);
    frame[3] = (uint8_t)((len >> 16) & 0xFF);
    frame[4] = (uint8_t)((len >> 24) & 0xFF);
    if (len && payload) std::memcpy(frame.data() + kFrameHeaderSize, payload, len);
    bool ok;
    if (cs) EnterCriticalSection(cs);
    ok = WriteAllSocket(s, frame.data(), frame.size(), timeoutMs, stop_event);
    if (cs) LeaveCriticalSection(cs);
    return ok;
}

std::vector<uint8_t> BuildPortPayload(uint16_t port) {
    return {uint8_t(port & 0xFF), uint8_t((port >> 8) & 0xFF)};
}

bool ParsePortPayload(const std::vector<uint8_t>& payload, uint16_t* port) {
    if (payload.size() != 2 || !port) return false;
    *port = (uint16_t)(payload[0] | ((uint16_t)payload[1] << 8));
    return *port != 0;
}

// Слушающий сокет канала пакетов: 127.0.0.1:0, порт узнаём у системы.
SOCKET CreatePacketListener(uint16_t* port, std::wstring* err) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        if (err) *err = SocketErrText(WSAGetLastError());
        return INVALID_SOCKET;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
        SOCKET_ERROR) {
        if (err) *err = L"bind 127.0.0.1:0: " + SocketErrText(WSAGetLastError());
        closesocket(s);
        return INVALID_SOCKET;
    }
    if (listen(s, 1) == SOCKET_ERROR) {
        if (err) *err = L"listen: " + SocketErrText(WSAGetLastError());
        closesocket(s);
        return INVALID_SOCKET;
    }
    int n = sizeof(addr);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&addr), &n) ==
        SOCKET_ERROR) {
        if (err)
            *err = L"getsockname: " + SocketErrText(WSAGetLastError());
        closesocket(s);
        return INVALID_SOCKET;
    }
    *port = ntohs(addr.sin_port);
    return s;
}

// Принять одного клиента с ограничением по времени. select с шагом 200 мс,
// чтобы поток можно было остановить событием, не закрывая сокет из другого
// потока (закрытие сокета под чужим select в Winsock не документировано).
SOCKET AcceptPacketClient(SOCKET listener, uint32_t timeoutMs,
                          HANDLE session_stop, HANDLE service_stop,
                          std::wstring* err) {
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        if (StopRequested(session_stop) || StopRequested(service_stop)) {
            if (err) *err = L"остановлено";
            return INVALID_SOCKET;
        }
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(listener, &rd);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 200 * 1000;
        int r = select(0, &rd, nullptr, nullptr, &tv);
        if (r == SOCKET_ERROR) {
            if (err) *err = SocketErrText(WSAGetLastError());
            return INVALID_SOCKET;
        }
        if (r > 0) {
            SOCKET c = accept(listener, nullptr, nullptr);
            if (c == INVALID_SOCKET) {
                if (err) *err = SocketErrText(WSAGetLastError());
                return INVALID_SOCKET;
            }
            if (StopRequested(session_stop) || StopRequested(service_stop)) {
                closesocket(c);
                if (err) *err = L"остановлено";
                return INVALID_SOCKET;
            }
            return c;
        }
        if (GetTickCount64() >= deadline) {
            if (err) *err = L"клиент не подключился к каналу пакетов";
            return INVALID_SOCKET;
        }
    }
}

// Подключение клиента к каналу пакетов: неблокирующий connect + select,
// чтобы уложиться в таймаут (5 с) даже на «молчащем» адресе.
SOCKET ConnectPacketChannel(uint16_t port, int timeoutMs,
                            std::wstring* err) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        if (err) *err = SocketErrText(WSAGetLastError());
        return INVALID_SOCKET;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    u_long nonblock = 1;
    ioctlsocket(s, FIONBIO, &nonblock);
    bool connected = connect(s, reinterpret_cast<sockaddr*>(&addr),
                             sizeof(addr)) == 0;
    if (!connected) {
        int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK && e != WSAEINPROGRESS) {
            if (err)
                *err = WFormat(L"подключение к 127.0.0.1:%u: %ls", (unsigned)port,
                               SocketErrText(e).c_str());
            closesocket(s);
            return INVALID_SOCKET;
        }
        fd_set wr;
        FD_ZERO(&wr);
        FD_SET(s, &wr);
        int waitMs = timeoutMs > 0 ? timeoutMs : 5000;
        timeval tv{};
        tv.tv_sec = waitMs / 1000;
        tv.tv_usec = (waitMs % 1000) * 1000;
        int r = select(0, nullptr, &wr, nullptr, &tv);
        connected = false;
        if (r > 0) {
            int soErr = 0;
            int n = sizeof(soErr);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr),
                           &n) == 0 &&
                soErr == 0)
                connected = true;
        }
        if (!connected) {
            if (err)
                *err = WFormat(L"не удалось подключиться к каналу пакетов "
                               L"127.0.0.1:%u за %d мс",
                               (unsigned)port, waitMs);
            closesocket(s);
            return INVALID_SOCKET;
        }
    }
    nonblock = 0;
    ioctlsocket(s, FIONBIO, &nonblock);
    BOOL nodelay = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay),
               sizeof(nodelay));
    return s;
}


// ===========================================================================
//  Сетевое включение/откат
// ===========================================================================

// Аргумент интерфейса для netsh. Сразу после создания адаптера netsh по имени
// может его не найти, поэтому основной вид — числовой ifIndex (netsh
// принимает индекс везде, где принимает имя).
std::wstring NetshInterfaceArg(const AdapterInfo& tun) {
    if (tun.index != 0) return std::to_wstring(tun.index);
    return L"\"" + tun.alias + L"\"";
}

// DNS 10.77.0.1 и на самом TUN-адаптере, а не только на физическом.
// Windows DNS-клиент отправляет UDP-запросы через тот интерфейс, на котором
// задан сервер: если 10.77.0.1 прописан только на физическом адаптере, запросы
// уходят в физическую сеть (источник — адрес Wi-Fi/эфира) и до userspace-стека
// вообще не доходят. Тогда UDP-DNS молча не работает, Windows переходит на
// TCP-DNS (медленно, с задержками), а HTTPS спотыкается на проверке отзыва
// сертификата (OCSP не резолвится) — снаружи это выглядит как «TLS ломается на
// больших ответах». С DNS на TUN запросы идут от 10.77.0.2, стек их видит и
// отвечает. Ошибку не считаем смертельной: режим без DNS хуже, чем ничего.
bool ConfigureTunDns(const AdapterInfo& tun, std::wstring* err) {
    const std::wstring arg = NetshInterfaceArg(tun);
    for (int attempt = 0; attempt < 3; attempt++) {
        std::wstring e;
        if (SetStaticDnsOn(arg, &e)) {
            LogInfo(L"dns: %ls выставлен на TUN (ifIndex=%lu)", kDnsIp,
                    (unsigned long)tun.index);
            return true;
        }
        if (err) *err = e;
        Sleep(150);
    }
    return false;
}

// Адрес TUN — 10.77.0.2/24. Префикс /24 важен: из него Windows строит
// on-link маршрут 10.77.0.0/24, через который шлюз 10.77.0.1 считается
// достижимым для маршрутов 0/1 и 128/1.
bool ConfigureTunAddress(const AdapterInfo& tun, std::wstring* err) {
    uint32_t ipBe = 0;
    if (!ParseIpv4(kTunIp, &ipBe)) {
        if (err) *err = L"внутренняя ошибка: не разобран адрес TUN";
        return false;
    }
    MIB_UNICASTIPADDRESS_ROW row{};
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid = tun.luid;
    row.InterfaceIndex = tun.index;
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = ipBe;
    row.OnLinkPrefixLength = (UINT8)kTunPrefixLength;
    row.DadState = IpDadStatePreferred;
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.ValidLifetime = 0xFFFFFFFF;
    row.PreferredLifetime = 0xFFFFFFFF;
    DWORD rc = CreateUnicastIpAddressEntry(&row);
    if (rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS) {
        // Запасной путь: netsh (на случай, если IP Helper не принял
        // параметры свежесозданного адаптера).
        LogWarn(L"adapter: CreateUnicastIpAddressEntry: %ls — пробую netsh",
                WinErrText(rc).c_str());
        CmdResult r;
        std::wstring args = L"interface ipv4 set address interface=" +
                            NetshInterfaceArg(tun) + L" source=static address=" +
                            kTunIp + L" mask=255.255.255.0 gateway=none";
        if (!RunNetsh(args, &r) || r.exit_code != 0) {
            if (err) {
                *err = WFormat(L"не удалось назначить %ls/%d на TUN: %ls",
                               kTunIp, kTunPrefixLength,
                               r.started ? CmdOutShort(r).c_str()
                                         : WinErrText(rc).c_str());
            }
            return false;
        }
    }
    // Проверяем, что адрес действительно появился и именно с /24: если
    // останется /32, on-link 10.77.0.0/24 не возникнет и маршруты через
    // шлюз 10.77.0.1 будут недостижимы.
    for (int i = 0; i < 20; i++) {
        PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
        bool ok = false;
        if (GetUnicastIpAddressTable(AF_INET, &table) == NO_ERROR && table) {
            for (ULONG k = 0; k < table->NumEntries; k++) {
                const MIB_UNICASTIPADDRESS_ROW& r = table->Table[k];
                if (r.InterfaceLuid.Value != tun.luid.Value) continue;
                if (r.Address.Ipv4.sin_addr.S_un.S_addr != ipBe) continue;
                ok = r.OnLinkPrefixLength == (UINT8)kTunPrefixLength;
            }
            FreeMibTable(table);
        }
        if (ok) return true;
        Sleep(150);
    }
    if (err) {
        *err = WFormat(L"адрес %ls/%d не появился на TUN", kTunIp,
                       kTunPrefixLength);
    }
    return false;
}

// DHCP вместо статического адреса — ради правдоподобной карточки в
// ipconfig. Порядок: адрес и маршруты уже стоят (сеть рабочая), затем
// интерфейс переключается в режим DHCP, служба отвечает на DISCOVER/REQUEST
// (см. BuildDhcpReply), и адрес 10.77.0.2/24 приезжает уже настоящей арендой.
//
// Если аренды не будет за отведённое время, интерфейс возвращается к
// прежнему статическому адресу — ровно тому, что записал ConfigureTunAddress.
// Так худший исход = текущее поведение, и рабочий туннель не теряется.
bool RestoreStaticTunAddress(const AdapterInfo& tun) {
    // Сначала netsh: он же снимает режим DHCP. Если его не вышло (например,
    // интерфейс в этот момент уже удаляют), пробуем IP Helper напрямую —
    // адрес важнее, чем способ его вернуть.
    for (int attempt = 0; attempt < 3; attempt++) {
        CmdResult r;
        const std::wstring args = L"interface ipv4 set address name=" +
                                  NetshInterfaceArg(tun) + L" source=static address=" +
                                  kTunIp + L" mask=255.255.255.0 gateway=none";
        if (RunNetsh(args, &r) && r.exit_code == 0) return true;
        Sleep(250);
    }
    std::wstring e;
    return ConfigureTunAddress(tun, &e);
}

bool TryDhcpMode(const AdapterInfo& tun, std::wstring* err) {
    const std::wstring arg = NetshInterfaceArg(tun);
    CmdResult r;
    if (!RunNetsh(L"interface ipv4 set address name=" + arg + L" source=dhcp", &r) ||
        r.exit_code != 0) {
        if (err) *err = L"netsh не переключил адаптер в DHCP: " + CmdOutShort(r);
        return false;
    }
    LogInfo(L"dhcp: адаптер переключён в режим DHCP, жду аренду");
    uint32_t want = 0;
    ParseIpv4(kTunIp, &want);
    for (int i = 0; i < 60; i++) {  // до 9 секунд
        PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
        bool leased = false;
        if (GetUnicastIpAddressTable(AF_INET, &table) == NO_ERROR && table) {
            for (ULONG k = 0; k < table->NumEntries; k++) {
                const MIB_UNICASTIPADDRESS_ROW& row2 = table->Table[k];
                if (row2.InterfaceLuid.Value != tun.luid.Value) continue;
                if (row2.Address.Ipv4.sin_addr.S_un.S_addr != want) continue;
                if (row2.OnLinkPrefixLength == (UINT8)kTunPrefixLength) leased = true;
            }
            FreeMibTable(table);
        }
        if (leased) {
            LogInfo(L"dhcp: аренда %ls/%d получена", kTunIp, kTunPrefixLength);
            return true;
        }
        Sleep(150);
    }
    LogWarn(L"dhcp: аренды нет — возвращаю статический адрес");
    if (!RestoreStaticTunAddress(tun)) {
        if (err) *err = L"не удалось вернуть статический адрес после DHCP";
        return false;
    }
    if (err) *err = L"аренда DHCP не пришла, оставлен статический адрес";
    return false;
}

// Down, а netsh по имени свежесозданный адаптер не находит. Поэтому ставим
// после WaitAdapterUp: netsh строго по ifIndex плюс SetIpInterfaceEntry, и
// проверяем фактический NlMtu IPv4 — именно он определяет MTU IPv4-трафика.
// NDIS Mtu у Wintun остаётся 65535; это значение MIB_IF_ROW2, а не боевой MTU,
// поэтому ориентируемся на NlMtu.
//
// store=active, а не persistent: адаптер живёт до конца сеанса, а постоянная
// запись осталась бы в реестре после удаления устройства.
bool ConfigureTunMtu(const AdapterInfo& tun, std::wstring* err,
                     int maxAttempts = 6) {
    const std::wstring arg = NetshInterfaceArg(tun);
    const std::wstring mtu = std::to_wstring(kTunMtu);
    ULONG nlMtu4 = 0, ndisMtu = 0;
    auto read_state = [&]() {
        AdapterRuntime rt;
        if (ReadAdapterRuntime(tun.luid, &rt)) {
            ndisMtu = rt.mtu;
            nlMtu4 = rt.mtu4;
        }
    };
    auto set_via_api = [&]() {
        for (ADDRESS_FAMILY fam : {(ADDRESS_FAMILY)AF_INET,
                                   (ADDRESS_FAMILY)AF_INET6}) {
            MIB_IPINTERFACE_ROW ir{};
            InitializeIpInterfaceEntry(&ir);
            ir.InterfaceLuid = tun.luid;
            ir.Family = fam;
            if (GetIpInterfaceEntry(&ir) != NO_ERROR) continue;
            if (ir.NlMtu == kTunMtu) continue;
            ir.NlMtu = kTunMtu;
            ir.SitePrefixLength = 0;
            DWORD sr = SetIpInterfaceEntry(&ir);
            if (sr != NO_ERROR) {
                LogWarn(L"adapter: SetIpInterfaceEntry (MTU, %ls): %ls",
                        fam == AF_INET ? L"IPv4" : L"IPv6",
                        WinErrText(sr).c_str());
            }
        }
    };
    read_state();
    for (int attempt = 0; attempt < maxAttempts; attempt++) {
        if (nlMtu4 == kTunMtu) {
            LogInfo(L"adapter: MTU IPv4=%lu (NDIS %lu, ifIndex=%lu)",
                    (unsigned long)nlMtu4, (unsigned long)ndisMtu,
                    (unsigned long)tun.index);
            return true;
        }
        // 1. netsh по ifIndex — основной путь. Сначала позиционная форма,
        //    затем явная interface= (на разных сборках netsh ведут себя
        //    по-разному; имя интерфейса не используем).
        CmdResult r;
        bool nh1 = RunNetsh(L"interface ipv4 set subinterface " + arg +
                                L" mtu=" + mtu + L" store=active",
                            &r) && r.exit_code == 0;
        LogInfo(L"adapter: netsh MTU IPv4 (попытка %d): %ls", attempt + 1,
                nh1 ? L"ок" : CmdOutShort(r).c_str());
        if (!nh1) {
            CmdResult r2;
            bool nh2 = RunNetsh(L"interface ipv4 set subinterface interface=" +
                                    arg + L" mtu=" + mtu + L" store=active",
                                &r2) && r2.exit_code == 0;
            LogInfo(L"adapter: netsh MTU IPv4 (interface=, попытка %d): %ls",
                    attempt + 1,
                    nh2 ? L"ок" : CmdOutShort(r2).c_str());
        }
        // 2. IP Helper — дублируем, чтобы значение осталось и после
        //    перезапуска интерфейса в рамках сеанса.
        set_via_api();
        // 3. Что видит сама Windows — для журнала.
        CmdResult show;
        if (RunNetsh(L"interface ipv4 show subinterface " + arg, &show)) {
            LogInfo(L"adapter: netsh show subinterface: %ls",
                    CmdOutShort(show, 300).c_str());
        }
        read_state();
        if (nlMtu4 == kTunMtu) {
            LogInfo(L"adapter: MTU IPv4=%lu (NDIS %lu, ifIndex=%lu)",
                    (unsigned long)nlMtu4, (unsigned long)ndisMtu,
                    (unsigned long)tun.index);
            return true;
        }
        LogWarn(L"adapter: MTU IPv4 пока %lu (NDIS %lu) вместо %u (попытка %d)",
                (unsigned long)nlMtu4, (unsigned long)ndisMtu, kTunMtu,
                attempt + 1);
        Sleep(300);
    }
    // Последняя попытка: адаптер уже точно Up, поэтому ещё раз бьём API.
    set_via_api();
    read_state();
    if (nlMtu4 == kTunMtu) {
        LogInfo(L"adapter: MTU IPv4=%lu (NDIS %lu, ifIndex=%lu)",
                (unsigned long)nlMtu4, (unsigned long)ndisMtu,
                (unsigned long)tun.index);
        return true;
    }
    if (err) {
        *err = WFormat(L"MTU IPv4 на TUN остался %lu (NDIS %lu) вместо %u",
                       (unsigned long)nlMtu4, (unsigned long)ndisMtu, kTunMtu);
    }
    return false;
}

// Для журнала: что Windows считает соседями на интерфейсе TUN.
void LogTunNeighborTable(NET_IFINDEX index) {
    PMIB_IPNET_TABLE2 table = nullptr;
    DWORD rc = GetIpNetTable2(AF_INET, &table);
    if (rc != NO_ERROR || !table) {
        LogWarn(L"adapter: GetIpNetTable2: %ls", WinErrText(rc).c_str());
        return;
    }
    int count = 0;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        const MIB_IPNET_ROW2& row = table->Table[i];
        if (row.InterfaceIndex != index) continue;
        ++count;
        std::wstring mac;
        for (ULONG k = 0; k < row.PhysicalAddressLength && k < 8; k++) {
            mac += WFormat(L"%02x", (unsigned)row.PhysicalAddress[k]);
        }
        LogInfo(L"adapter: сосед %ls, mac=%ls, state=%d, интерфейс=%lu",
                SockaddrToString(row.Address).c_str(), mac.c_str(),
                (int)row.State, (unsigned long)row.InterfaceIndex);
    }
    FreeMibTable(table);
    LogInfo(L"adapter: всего соседей на ifIndex=%lu — %d",
            (unsigned long)index, count);
}

// Проверка через netsh (тот же инструмент, что и добавление): в выводе
// `show neighbors` должны быть и адрес шлюза, и его MAC. Оставлено только для
// журнала: вывод netsh зависит от локали и версии Windows, поэтому как
// критерий успеха не годится (раньше это давало ложные отказы старта).
void LogNetshNeighborState(const std::wstring& ifArg) {
    CmdResult r;
    if (!RunNetsh(L"interface ipv4 show neighbors " + ifArg, &r) ||
        r.exit_code != 0) {
        LogInfo(L"adapter: netsh show neighbors: %ls",
                CmdOutShort(r, 200).c_str());
        return;
    }
    std::wstring out = OemToWide(r.out);
    const bool found = out.find(kTunGateway) != std::wstring::npos &&
                       out.find(kTunGatewayMac) != std::wstring::npos;
    LogInfo(L"adapter: netsh show neighbors: сосед %ls",
            found ? L"виден" : L"не виден");
}

// Статическая ARP-запись для шлюза. Wintun — Ethernet-подобный адаптер, но
// на ARP не отвечает (userspace-стек отдаёт/принимает уже IP-пакеты), поэтому
// Windows, пытаясь ARP-ить шлюз/адреса, не получает ответа и не отдаёт
// IPv4-пакеты драйверу. Статический сосед убирает ARP из уравнения.

// Статическая ARP-запись шлюза через Windows API. Успех — это успешный
// CreateIpNetEntry2: чтение таблицы ниже только для журнала. GetIpNetTable2
// сразу после создания записи на свежеподнятом адаптере нередко её не видит
// (кэш/асинхронное применение в IP Helper), и раньше из-за этого старт
// откатывался целиком, хотя сосед уже был прописан.
bool SetTunGatewayNeighborApi(NET_IFINDEX index, std::wstring* err) {
    unsigned int mac[6] = {0, 0, 0, 0, 0, 0};
    if (swscanf_s(kTunGatewayMac, L"%x-%x-%x-%x-%x-%x", &mac[0], &mac[1],
                  &mac[2], &mac[3], &mac[4], &mac[5]) != 6) {
        if (err) *err = L"не разобрать MAC шлюза TUN";
        return false;
    }
    MIB_IPNET_ROW2 row{};
    row.InterfaceIndex = index;
    row.Address.si_family = AF_INET;
    if (InetPtonW(AF_INET, kTunGateway, &row.Address.Ipv4.sin_addr) != 1) {
        if (err) *err = L"не разобрать адрес шлюза TUN";
        return false;
    }
    row.PhysicalAddressLength = 6;
    for (int i = 0; i < 6; i++) row.PhysicalAddress[i] = (UCHAR)mac[i];
    row.State = NlnsPermanent;

    DWORD rc = CreateIpNetEntry2(&row);
    if (rc == ERROR_OBJECT_ALREADY_EXISTS) {
        DeleteIpNetEntry2(&row);
        rc = CreateIpNetEntry2(&row);
    }
    if (rc != NO_ERROR) {
        if (err) {
            *err = WFormat(L"CreateIpNetEntry2(%ls): %ls", kTunGateway,
                           WinErrText(rc));
        }
        return false;
    }

    // Диагностика: что видит таблица соседей сразу после создания записи.
    // Расхождение не считается ошибкой — запись уже создана.
    PMIB_IPNET_TABLE2 table = nullptr;
    if (GetIpNetTable2(AF_INET, &table) == NO_ERROR && table) {
        bool seen = false;
        for (ULONG i = 0; i < table->NumEntries && !seen; i++) {
            const MIB_IPNET_ROW2& r = table->Table[i];
            if (r.InterfaceIndex != index) continue;
            if (r.Address.si_family != AF_INET) continue;
            if (r.Address.Ipv4.sin_addr.s_addr !=
                row.Address.Ipv4.sin_addr.s_addr)
                continue;
            seen = true;
        }
        FreeMibTable(table);
        if (!seen) {
            LogWarn(L"adapter: сосед %ls создан, но GetIpNetTable2 его пока не "
                    L"видит (для работы не критично)",
                    kTunGateway);
        }
    }
    return true;
}

// Статическая ARP-запись шлюза. Успех — сам факт создания записи (API или
// netsh). Проверки «видно ли запись» ниже — только журнал: они ложно
// отрицательные на свежесозданном адаптере, а раньше именно из-за них старт
// откатывался целиком.
bool AddStaticNeighbors(const AdapterInfo& tun, std::wstring* err) {
    if (tun.index == 0) {
        if (err) *err = L"у TUN-адаптера нет ifIndex — нельзя прописать соседа";
        return false;
    }
    const std::wstring arg = NetshInterfaceArg(tun);
    std::wstring apiErr;
    if (SetTunGatewayNeighborApi(tun.index, &apiErr)) {
        LogInfo(L"adapter: статический сосед %ls -> %ls через API (ifIndex=%lu)",
                kTunGateway, kTunGatewayMac, (unsigned long)tun.index);
        LogTunNeighborTable(tun.index);
        return true;
    }
    LogWarn(L"adapter: API-сосед не удался (%ls), пробую netsh", apiErr.c_str());
    // Убрать прежнюю запись (динамическую/осиротевшую), чтобы новая точно
    // стала permanent. Ошибку удаления игнорируем: записи может не быть.
    CmdResult del;
    RunNetsh(L"interface ipv4 delete neighbors " + arg + L" " + kTunGateway, &del);
    bool added = false;
    for (int attempt = 0; attempt < 4 && !added; attempt++) {
        CmdResult add;
        bool started =
            RunNetsh(L"interface ipv4 add neighbors " + arg + L" " +
                         kTunGateway + L" " + kTunGatewayMac,
                     &add);
        if (!started || add.exit_code != 0) {
            LogWarn(L"adapter: netsh add neighbors (попытка %d): %ls",
                    attempt + 1,
                    started ? CmdOutShort(add).c_str() : L"процесс не запущен");
            Sleep(250);
            continue;
        }
        added = true;
    }
    if (!added) {
        if (err) {
            *err = WFormat(L"не удалось прописать статический ARP %ls -> %ls: "
                           L"Windows будет ARP-ить TUN и не получит ответа",
                           kTunGateway, kTunGatewayMac);
        }
        return false;
    }
    // Запись создана — этого достаточно. Дальше только диагностика.
    LogInfo(L"adapter: статический сосед %ls -> %ls через netsh (ifIndex=%lu)",
            kTunGateway, kTunGatewayMac, (unsigned long)tun.index);
    LogNetshNeighborState(arg);
    LogTunNeighborTable(tun.index);
    return true;
}

// Удалить статическую ARP-запись шлюза (лучшее усилие, для отката и остановки).
void DeleteTunNeighbor(NET_IFINDEX index) {
    if (index == 0) return;
    CmdResult r;
    RunNetsh(L"interface ipv4 delete neighbors " + std::to_wstring(index) + L" " +
                 kTunGateway,
             &r);
}

bool CreateTunAdapter(WintunApi* api, std::wstring* usedAlias,
                      WINTUN_ADAPTER_HANDLE* outAdapter, NET_LUID* outLuid,
                      std::wstring* err) {
    // Сначала пробуем переиспользовать уже существующее устройство с нашим
    // GUID. WintunOpenAdapter ничего не создаёт и не гоняется с драйвером:
    // раньше осиротевший адаптер всегда удалялся, и между DIF_REMOVE и
    // повторным созданием устройство «моргало» — сессия иногда садилась на
    // ещё не удалённый адаптер (симптом — «пакетов из TUN 0»).
    AdapterInfo existing;
    if (FindAdapterByGuid(kTunAdapterGuid, &existing) &&
        IsOurTunAliasName(existing.alias)) {
        WINTUN_ADAPTER_HANDLE reused = api->OpenAdapter(existing.alias.c_str());
        if (reused) {
            NET_LUID luid{};
            api->GetAdapterLuid(reused, &luid);
            *outAdapter = reused;
            *outLuid = luid;
            *usedAlias = existing.alias;
            LogInfo(L"adapter: переиспользую существующий \"%ls\" (LUID=%I64u)",
                    existing.alias.c_str(), (unsigned long long)luid.Value);
            return true;
        }
        LogWarn(L"adapter: открыть существующий \"%ls\" не удалось (%ls) — "
                L"удаляю устройство и создаю заново",
                existing.alias.c_str(), WinErrText(GetLastError()).c_str());
        RemoveWintunDevice(kTunAdapterGuid);
    }
    for (int n = kTunAliasFirst; n <= kTunAliasLast; n++) {
        std::wstring alias = std::wstring(kTunAliasPrefix) + std::to_wstring(n);
        if (AdapterAliasExists(alias)) continue;
        WINTUN_ADAPTER_HANDLE ad =
            api->CreateAdapter(alias.c_str(), kTunnelType, &kTunAdapterGuid);
        if (!ad) {
            DWORD e = GetLastError();
            LogWarn(L"adapter: WintunCreateAdapter(\"%ls\") не удался: %ls",
                    alias.c_str(), WinErrText(e).c_str());
            if (e == ERROR_ALREADY_EXISTS) {
                // Осиротевший адаптер с нашим GUID — убираем и пробуем ещё раз.
                LogWarn(L"adapter: удаляю осиротевшее устройство SWD\\WINTUN и пробую снова");
                RemoveWintunDevice(kTunAdapterGuid);
                // Ждём фактического исчезновения устройства: если сразу
                // создать адаптер заново, драйвер может отдать ещё не
                // удалённое устройство, и сессия окажется на «мёртвом»
                // адаптере (в журнале — «пакетов из TUN 0»). DIF_REMOVE на
                // занятом устройстве идёт не мгновенно, поэтому ждём до 8 с.
                for (int i = 0; i < 80; i++) {
                    AdapterInfo gone;
                    if (!FindAdapterByGuid(kTunAdapterGuid, &gone)) break;
                    Sleep(100);
                }
                // Повторяем создание несколько раз: драйвер освобождает
                // устройство не сразу после удаления из диспетчера.
                for (int attempt = 0; attempt < 5 && !ad; attempt++) {
                    ad = api->CreateAdapter(alias.c_str(), kTunnelType,
                                            &kTunAdapterGuid);
                    if (!ad) {
                        e = GetLastError();
                        if (e != ERROR_ALREADY_EXISTS) break;
                        Sleep(200);
                    }
                }
                if (!ad) {
                    LogWarn(L"adapter: повторная попытка не удалась: %ls",
                            WinErrText(e).c_str());
                    continue;
                }
            } else {
                if (e == ERROR_ACCESS_DENIED) {
                    if (err)
                        *err = L"нет прав на создание TUN-адаптера (служба должна "
                               L"работать от SYSTEM)";
                    return false;
                }
                continue;
            }
        }
        *outAdapter = ad;
        api->GetAdapterLuid(ad, outLuid);
        *usedAlias = alias;
        LogInfo(L"adapter: создан \"%ls\" (LUID=%I64u)", alias.c_str(),
                (unsigned long long)outLuid->Value);
        return true;
    }
    if (err) *err = L"не удалось создать TUN-адаптер: нет свободного имени";
    return false;
}

bool AddPlannedRoute(const RoutePlan& plan, const NET_LUID& tunLuid,
                     const NET_LUID& physLuid, uint32_t physNextHopBe,
                     std::wstring* err) {
    SOCKADDR_INET dest;
    if (!MakeSockaddr(plan.dest, &dest)) {
        if (err) *err = L"плохой префикс в снимке: " + plan.dest;
        return false;
    }
    SOCKADDR_INET nextHop = ZeroSockaddr(dest.si_family);
    NET_LUID target = plan.via_tun ? tunLuid : physLuid;
    if (!plan.via_tun && dest.si_family == AF_INET) {
        nextHop.Ipv4.sin_addr.S_un.S_addr = physNextHopBe;
    } else if (plan.via_tun && dest.si_family == AF_INET &&
               !plan.next_hop.empty()) {
        // Маршруты в TUN идут через шлюз 10.77.0.1, а не on-link: on-link
        // заставляет Windows ARP-ить каждый адрес, а Wintun молчит.
        uint32_t gwBe = 0;
        if (!ParseIpv4(plan.next_hop, &gwBe)) {
            if (err) *err = L"плохой шлюз в снимке: " + plan.next_hop;
            return false;
        }
        nextHop.Ipv4.sin_addr.S_un.S_addr = gwBe;
    }
    return AddRoute(target, dest, plan.prefix, nextHop, err, plan.metric);
}

// Сбросить кэш DNS-клиента Windows. Вызывается сразу после переключения DNS
// на виртуальный 10.77.0.1: в кэше остаются имена, разрешённые ДО TUN, в том
// числе AAAA. Windows затем пробует открыть IPv6-соединение по старому адресу,
// которого в TUN нет, и getaddrinfo/приложение висит до таймаута (симптом:
// https по имени — 000 за 8 с, по IP — работает). Новые AAAA-запросы стек уже
// гасит пустым ответом (см. tun_stack), но старый кэш этим не лечится.
void FlushDnsCache() {
    using Fn = BOOL(WINAPI*)();
    bool ok = false;
    HMODULE dns = LoadLibraryW(L"dnsapi.dll");
    if (dns != nullptr) {
        Fn fn = reinterpret_cast<Fn>(
            GetProcAddress(dns, "DnsFlushResolverCache"));
        if (fn != nullptr) ok = fn() != FALSE;
        FreeLibrary(dns);
    }
    if (!ok) {
        wchar_t sys[MAX_PATH] = {0};
        CmdResult r;
        if (GetSystemDirectoryW(sys, ARRAYSIZE(sys)) != 0) {
            ok = RunProcessCapture(L"\"" + std::wstring(sys) +
                                       L"\\ipconfig.exe\" /flushdns",
                                   &r) &&
                 r.exit_code == 0;
        }
    }
    LogInfo(L"dns: кэш %ls", ok ? L"сброшен" : L"сбросить не удалось");
}

bool ApplyNetwork(const Backup& b, const NET_LUID& tunLuid,
                  const AdapterInfo& tun, const NET_LUID& physLuid,
                  const PhysicalLink& phys, std::wstring* err) {
    for (const auto& plan : b.routes) {
        if (!AddPlannedRoute(plan, tunLuid, physLuid, phys.next_hop_be, err)) {
            return false;
        }
        // Пишем в журнал реальный результат: маршрут обязан быть в таблице
        // именно на нужном интерфейсе, а не просто «Create вернул успех».
        SOCKADDR_INET dest;
        if (MakeSockaddr(plan.dest, &dest)) {
            NET_LUID target = plan.via_tun ? tunLuid : physLuid;
            MIB_IPFORWARD_ROW2 row{};
            if (FindRoute(dest, plan.prefix, &target, &row)) {
                LogInfo(L"route: добавлен %ls/%d (%ls, ifIndex=%lu, metric=%lu, "
                        L"nextHop=%ls)",
                        plan.dest.c_str(), plan.prefix,
                        plan.via_tun ? L"TUN" : L"физический",
                        (unsigned long)row.InterfaceIndex,
                        (unsigned long)row.Metric,
                        SockaddrToString(row.NextHop).c_str());
            } else {
                if (err) {
                    *err = WFormat(L"маршрут %ls/%d отсутствует в таблице "
                                   L"после добавления",
                                   plan.dest.c_str(), plan.prefix);
                }
                return false;
            }
        }
    }
    if (b.dns_changed && !SetDnsToTun(phys.alias, err)) return false;
    LogInfo(L"dns: выставлен %ls на \"%ls\"", kDnsIp, phys.alias.c_str());
    // Тот же DNS — ещё и на TUN-адаптере: иначе Windows DNS-клиент шлёт
    // UDP-запросы через физический интерфейс, и до userspace-стека они не
    // доходят (подробности — в ConfigureTunDns). Ошибку не считаем смертельной.
    {
        std::wstring dnsErr;
        if (!ConfigureTunDns(tun, &dnsErr)) {
            LogErr(L"dns: %ls — UDP-DNS через TUN может не работать",
                   dnsErr.c_str());
        }
    }
    // Кэш, набранный до TUN, содержит и AAAA; приложение по нему полезло бы в
    // несуществующий IPv6 мимо стека. Гасим кэш сразу после смены DNS.
    FlushDnsCache();
    // Полный список маршрутов через TUN: по нему видно, попали ли 0/1 и
    // 128/1 куда надо, даже если сообщение «добавлен» окажется оптимистичным.
    LogTunRouteTable(tunLuid, AF_INET);
    LogTunRouteTable(tunLuid, AF_INET6);
    return true;
}

bool RemoveWintunDeviceByAlias(const std::wstring& alias) {
    AdapterInfo ai;
    if (!FindAdapterByAlias(alias, &ai)) return false;
    if (!ai.has_guid) return false;
    return RemoveWintunDevice(ai.guid);
}

bool RollbackNetwork(const Backup& b, std::wstring* err) {
    bool ok = true;
    std::wstring detail;
    AdapterInfo phys;
    AdapterInfo tun;
    bool physFound = !b.physical_guid.empty() &&
                     GuidFromString(b.physical_guid, &phys.guid) &&
                     FindAdapterByGuid(phys.guid, &phys);
    bool tunFound = !b.adapter_alias.empty() &&
                    FindAdapterByAlias(b.adapter_alias, &tun);
    // Имя подключения может смениться между записью снимка и откатом (мы сами
    // его маскируем, а Windows применяет переименование не мгновенно). Тогда
    // поиск по имени промахнётся и маршруты TUN остались бы висеть без
    // транспорта, поэтому запасной путь — по GUID адаптера из снимка.
    if (!tunFound && !b.adapter_guid.empty() && GuidFromString(b.adapter_guid, &tun.guid) &&
        FindAdapterByGuid(tun.guid, &tun)) {
        tunFound = true;
        LogWarn(L"rollback: адаптер найден по GUID (имя \"%ls\" не совпало)",
                b.adapter_alias.c_str());
    }
    // 1. Свои маршруты — точно по списку, до удаления адаптера.
    for (const auto& plan : b.routes) {
        SOCKADDR_INET dest;
        if (!MakeSockaddr(plan.dest, &dest)) continue;
        std::wstring e;
        if (plan.via_tun) {
            if (tunFound && !DeleteRoute(tun.luid, dest, plan.prefix, &e)) {
                ok = false;
                detail += e + L"; ";
            }
        } else {
            if (physFound && !DeleteRoute(phys.luid, dest, plan.prefix, &e)) {
                ok = false;
                detail += e + L"; ";
            }
        }
    }
    // 2. DNS.
    if (b.dns_changed) {
        std::wstring e;
        if (!RestoreDns(b.dns, b.physical_alias, &e)) {
            ok = false;
            detail += e + L"; ";
        }
    }
    // 3. Статический ARP-сосед — до удаления адаптера (потом запись исчезнет
    //    вместе с интерфейсом, но так откат не зависит от этого).
    if (tunFound) DeleteTunNeighbor(tun.index);
    // 4. Адаптер: закрытый в этом процессе уже удалён; для осиротевшего —
    //    DIF_REMOVE по нашему GUID (и по имени, если GUID не совпал).
    GUID guid{};
    if (GuidFromString(b.adapter_guid, &guid)) RemoveWintunDevice(guid);
    // TAP-устройство постоянное: его нельзя удалять, иначе режим перестанет
    // включаться, пока драйвер не установят заново. Удаляем только Wintun.
    if (tunFound && tun.wintun) RemoveWintunDevice(tun.guid);
    // 4b. Убрать за собой «витрину» DHCP и MAC: ключ интерфейса остаётся в
    //     системе после удаления устройства, и мусор в нём видели бы другие
    //     адаптеры с тем же GUID при следующем включении.
    ClearDhcpPresentation(b.adapter_guid);
    // 5. Флаг снимаем только при успехе критичной части; снимок после
    //    успешного отката больше не нужен (чтобы не переприменять его
    //    повторно и не затирать DNS, который пользователь поменял позже).
    if (ok) {
        DeleteDirtyFlag();
        DeleteBackupFile();
        WriteStateFile(false, b.adapter_alias, {}, IsoNow(), 0);
        LogInfo(L"rollback: сеть восстановлена");
    } else {
        if (err) *err = detail;
        LogErr(L"rollback: не всё восстановлено: %ls", detail.c_str());
    }
    return ok;
}

bool RollbackFromFile(std::wstring* report) {
    // Обходные /32 (выборочная маршрутизация) снимаем даже если снимка нет:
    // они живут на физическом линке и после падения службы остались бы в
    // таблице навсегда.
    CleanupBypassRoutes();
    if (!FileExists(BackupPath())) {
        if (report) *report = L"снимок сети не найден";
        return false;
    }
    Backup b;
    std::wstring err;
    if (!ReadBackupFile(&b, &err)) {
        LogErr(L"rollback: снимок не прочитан: %ls", err.c_str());
        if (report) *report = err;
        return false;
    }
    std::wstring rerr;
    bool ok = RollbackNetwork(b, &rerr);
    if (report) *report = ok ? L"сеть восстановлена из снимка" : rerr;
    return ok;
}

// Аварийная очистка, если снимок отсутствует/повреждён. DNS восстановить
// нечем — честно сообщаем об этом; маршруты и адаптер убираем.
void EmergencyCleanup() {
    LogErr(L"cleanup: снимок сети отсутствует или повреждён — аварийная очистка");
    // Обходные /32 выборочной маршрутизации — по списку, до всего остального.
    CleanupBypassRoutes();
    struct Prefix {
        const wchar_t* dest;
        int len;
    };
    const Prefix prefixes[] = {
        {L"0.0.0.0", 1}, {L"128.0.0.0", 1}, {L"::", 1}, {L"8000::", 1}};
    for (const auto& p : prefixes) {
        SOCKADDR_INET dest;
        if (!MakeSockaddr(p.dest, &dest)) continue;
        PMIB_IPFORWARD_TABLE2 table = nullptr;
        if (GetIpForwardTable2(dest.si_family, &table) != NO_ERROR || !table)
            continue;
        for (ULONG i = 0; i < table->NumEntries; i++) {
            MIB_IPFORWARD_ROW2 row = table->Table[i];
            if (row.DestinationPrefix.PrefixLength != (UINT8)p.len) continue;
            if (!PrefixEqual(row.DestinationPrefix.Prefix, dest)) continue;
            AdapterInfo ai;
            if (!FindAdapterByLuid(row.InterfaceLuid, &ai)) continue;
            if (!ai.wintun) continue;
            if (DeleteIpForwardEntry2(&row) == NO_ERROR) {
                LogWarn(L"cleanup: удалён маршрут %ls/%d с \"%ls\"",
                        p.dest, p.len, ai.alias.c_str());
            }
        }
        FreeMibTable(table);
    }
    // Убрать осиротевшие TUN-адаптеры с нашими именами.
    std::vector<AdapterInfo> adapters;
    if (ListAdapters(&adapters)) {
        for (const auto& ai : adapters) {
            if (!ai.wintun || !IsOurTunAliasName(ai.alias)) continue;
            if (ai.has_guid) RemoveWintunDevice(ai.guid);
        }
    }
    LogErr(L"cleanup: DNS вернуть нечем — проверьте настройки DNS вручную");
}

// ===========================================================================
//  Сессия TUN (внутри pipe-сервера)
// ===========================================================================

struct Session {
    // Управляющий named pipe: по нему приходят PING/STOP и уходит STATUS.
    HANDLE pipe = nullptr;
    CRITICAL_SECTION write_cs{};
    HANDLE session_stop = nullptr;
    // Канал пакетов: слушающий сокет, принятое соединение и поток приёма.
    // По сокету идут только кадры PACKET/PING/PONG (см. шапку файла).
    SOCKET listener = INVALID_SOCKET;
    SOCKET sock = INVALID_SOCKET;
    uint16_t packet_port = 0;
    HANDLE accept_thread = nullptr;
    DWORD accept_thread_id = 0;
    std::atomic<bool> accepted{false};
    // Рабочие потоки. Поток чтения пакетов блокируется на приёме из сокета,
    // поток Wintun — на Wintun/отправке в сокет, поэтому при teardown сокет
    // сначала shutdown(), а потоки дополнительно отменяются CancelSynchronousIo.
    HANDLE reader_thread = nullptr;
    DWORD reader_thread_id = 0;
    HANDLE tun_thread = nullptr;
    DWORD tun_thread_id = 0;
    HANDLE tun_read_event = nullptr;
    WintunApi* api = nullptr;
    // Устройство канального уровня (TAP-Windows6) и состояние L2.
    tap::Device tap;
    bool tap_open = false;
    BYTE tap_mac[6] = {0};    // MAC нашего устройства (источник наших кадров)
    BYTE gw_mac[6] = {0};     // MAC виртуального шлюза 10.77.0.1
    BYTE host_mac[6] = {0};   // MAC стороны Windows (адресат наших кадров)
    bool host_mac_known = false;
    uint32_t tun_ip_be = 0;   // адрес адаптера: на ARP про него не отвечаем
    // Буфер отложенного чтения из устройства: между вызовами он должен жить.
    BYTE frame_buf[tap::kMaxFrameLen] = {0};
    NET_LUID tun_luid{};
    AdapterInfo tun_info;
    bool dhcp_flip_pending = false;
    std::wstring adapter_alias;
    Backup backup;
    bool backup_written = false;
    std::vector<std::wstring> server_ips_text;
    // Выборочная маршрутизация: адреса, которые клиент попросил пустить мимо
    // туннеля (/32 через физический шлюз). Снимаются при выключении режима и
    // пишутся в tun-bypass.txt, чтобы их убрал и аварийный --restore.
    std::vector<uint32_t> bypass_ips;
    CRITICAL_SECTION bypass_cs{};
    bool bypass_cs_ready = false;
    bool bypass_dirty = false;   // список менялся — надо переписать файл
    NET_LUID phys_luid{};        // физический линк сеанса (для обходных /32)
    // Шлюз физического линка на момент старта сеанса. Хранится отдельно:
    // после поднятия TUN обычного маршрута по умолчанию уже нет, и найти
    // шлюз заново нельзя (см. AddBypassRoute).
    uint32_t phys_next_hop_be = 0;
    // Счётчики транспорта для журнала: по ним видно, на каком участке пропал
    // трафик — адаптер не отдаёт пакеты, канал их не доносит или клиент не
    // присылает. Пишутся в журнал службы раз в 5 с.
    std::atomic<uint64_t> rx_packets{0};   // пакетов из Wintun
    std::atomic<uint64_t> tx_packets{0};   // пакетов в Wintun
    std::atomic<uint64_t> rx_frames{0};    // кадров PACKET от клиента
    std::atomic<uint64_t> tx_frames{0};    // кадров PACKET клиенту
    std::atomic<uint64_t> errors{0};       // ошибок Wintun/канала
};

// Обработка kFrameBypass: клиент просит пустить адрес мимо туннеля или
// вернуть его обратно. Отвечаем kFrameBypassAck тем же адресом: клиент ждёт
// ответ синхронно и до него обычный сокет к этому адресу не открывает.
void HandleBypassFrame(Session* ses, const std::vector<uint8_t>& payload) {
    uint8_t code = 1;  // 1 — не вышло
    uint32_t ipBe = 0;
    if (payload.size() >= 5 && ses && ses->bypass_cs_ready) {
        const bool on = payload[0] != 0;
        std::memcpy(&ipBe, payload.data() + 1, 4);
        bool known = false;
        {
            EnterCriticalSection(&ses->bypass_cs);
            auto it = std::find(ses->bypass_ips.begin(), ses->bypass_ips.end(),
                                ipBe);
            known = it != ses->bypass_ips.end();
            if (on && !known) ses->bypass_ips.push_back(ipBe);
            if (!on && known) ses->bypass_ips.erase(it);
            if (on != known) ses->bypass_dirty = true;
            LeaveCriticalSection(&ses->bypass_cs);
        }
        std::wstring e;
        bool ok = true;
        if (on && !known) {
            ok = AddBypassRoute(ses->phys_luid, ses->phys_next_hop_be, ipBe, &e);
            if (ok) {
                LogInfo(L"bypass: %ls идёт напрямую (свой /32 мимо TUN)",
                        FormatIpv4(ipBe).c_str());
            } else {
                LogWarn(L"bypass: не удалось выпустить %ls мимо туннеля: %ls",
                        FormatIpv4(ipBe).c_str(), e.c_str());
            }
        } else if (!on && known) {
            ok = RemoveBypassRouteAnywhere(ipBe, &e);
            if (!ok) {
                LogWarn(L"bypass: /32 до %ls не снят: %ls",
                        FormatIpv4(ipBe).c_str(), e.c_str());
            }
        }
        if (ok) code = 0;
    }
    uint8_t ack[5] = {code, 0, 0, 0, 0};
    std::memcpy(ack + 1, &ipBe, 4);
    SendFrame(ses ? ses->pipe : nullptr, nullptr, kFrameBypassAck, ack,
              sizeof(ack));
}

bool StartTunSession(WintunApi* api, const std::vector<uint32_t>& serverIpsBe,
                     Session* ses, std::wstring* err) {
    if (!IsElevated()) {
        if (err)
            *err = L"служба запущена без прав администратора — TUN-режим "
                   L"невозможен (служба должна работать от SYSTEM)";
        return false;
    }
    // 0b. Не начинать поверх невосстановленной сети: иначе перезапишем
    //     снимок текущим (сломанным) состоянием и потеряем исходный DNS.
    if (DirtyFlagExists()) {
        if (err) {
            *err = L"сеть не восстановлена после предыдущего сбоя: сначала "
                   L"выполните восстановление (--restore от администратора)";
        }
        return false;
    }
    // 1. Физический линк.
    PhysicalLink phys;
    if (!FindPhysicalDefaultRoute(&phys, err)) return false;
    LogInfo(L"tun: физический линк \"%ls\", шлюз %ls", phys.alias.c_str(),
            phys.next_hop_onlink ? L"on-link"
                                 : FormatIpv4(phys.next_hop_be).c_str());
    // 2. Снимок DNS (до любых изменений).
    DnsSnapshot dns;
    if (!SnapshotDns(phys.guid, phys.alias, &dns, err)) return false;
    // 3. Имя адаптера.
    std::wstring alias = ChooseFreeTunAlias();
    if (alias.empty()) {
        if (err) *err = L"нет свободного имени для TUN-адаптера (Ethernet 2..9)";
        return false;
    }
    // 4. План маршрутов с проверкой конфликтов (только чтение).
    Backup b;
    b.version = 1;
    b.created = IsoNow();
    b.adapter_alias = alias;
    b.adapter_guid = GuidToString(kTunAdapterGuid);
    b.physical_guid = GuidToString(phys.guid);
    b.physical_alias = phys.alias;
    b.physical_next_hop = FormatIpv4(phys.next_hop_be);
    b.dns = dns;
    b.dns_changed = true;
    for (uint32_t ip : serverIpsBe) {
        RoutePlan plan;
        plan.dest = FormatIpv4(ip);
        plan.prefix = 32;
        plan.via_tun = false;
        SOCKADDR_INET dest;
        if (!MakeSockaddr(plan.dest, &dest)) continue;
        MIB_IPFORWARD_ROW2 existing{};
        if (FindRoute(dest, 32, nullptr, &existing)) {
            LogWarn(L"route: /32 до %ls уже есть (\"%ls\") — не трогаю, не добавляю",
                    plan.dest.c_str(), SockaddrToString(existing.DestinationPrefix.Prefix).c_str());
            continue;
        }
        b.server_ips.push_back(plan.dest);
        b.routes.push_back(plan);
    }
    if (b.server_ips.empty()) {
        if (err) {
            *err = L"не удалось проложить /32 ни до одного сервера — возможна петля; "
                   L"режим не включён";
        }
        return false;
    }
    struct RouteSplit {
        const wchar_t* dest;
        int prefix;
        bool required;
    };
    const RouteSplit splits[] = {
        {L"0.0.0.0", 1, true}, {L"128.0.0.0", 1, true},
        {L"::", 1, false}, {L"8000::", 1, false}};
    for (const auto& s : splits) {
        SOCKADDR_INET dest;
        if (!MakeSockaddr(s.dest, &dest)) continue;
        MIB_IPFORWARD_ROW2 existing{};
        if (FindRoute(dest, s.prefix, nullptr, &existing)) {
            if (s.required) {
                if (err) {
                    *err = WFormat(L"маршрут %ls/%d уже существует — возможно, "
                                   L"работает другой VPN; не перетираю",
                                   s.dest, s.prefix);
                }
                return false;
            }
            LogWarn(L"route: %ls/%d уже есть — IPv6-блокировка неполная", s.dest,
                    s.prefix);
            continue;
        }
        RoutePlan plan;
        plan.ipv6 = dest.si_family == AF_INET6;
        plan.dest = s.dest;
        plan.prefix = s.prefix;
        plan.via_tun = true;
        if (dest.si_family == AF_INET) {
            // Wintun — интерфейс без ARP: Windows не хранит MAC соседей для
            // него (arp -a показывает пустой MAC), поэтому маршруты должны
            // быть on-link — тогда TCP/IP отдаёт IP-пакеты прямо драйверу.
            plan.metric = kTunRouteMetric;
        }
        b.routes.push_back(plan);
    }
    // 5. Снимок + грязный флаг — до изменений.
    if (!WriteBackupFile(b, err)) return false;
    if (!WriteDirtyFlag()) {
        if (err) *err = L"не удалось создать грязный флаг — режим не включён";
        DeleteBackupFile();
        return false;
    }
    ses->backup = b;
    ses->backup_written = true;
    ses->api = api;
    // Физический линк сеанса: через него пойдут обходные /32 (выборочная
    // маршрутизация). Запоминаем до поднятия TUN: позже маршрут по умолчанию
    // будет уже перекрыт 0/1, и найти физический шлюз стало бы сложнее.
    ses->phys_luid = phys.luid;
    ses->phys_next_hop_be = phys.next_hop_be;
    LogInfo(L"tun: снимок сети сохранён (%ls)", BackupPath().c_str());
    // 6. Устройство TAP (уже установлено, не создаём).
    NET_LUID luid{};
    std::wstring usedAlias;
    AdapterInfo tunInfo;
    if (!OpenTapAdapter(&ses->tap, &usedAlias, &luid, &tunInfo, ses->tap_mac,
                        err)) {
        RollbackNetwork(ses->backup, nullptr);
        return false;
    }
    ses->tap_open = true;
    ses->tun_luid = luid;
    ses->adapter_alias = usedAlias;
    // В снимке должен лежать GUID настоящего адаптера: по нему откат чистит
    // DHCP-витрину и MAC в ключе интерфейса. Раньше здесь был GUID Wintun.
    if (tunInfo.has_guid) ses->backup.adapter_guid = GuidToString(tunInfo.guid);
    if (usedAlias != b.adapter_alias || tunInfo.has_guid) {
        ses->backup.adapter_alias = usedAlias;
        WriteBackupFile(ses->backup, nullptr);  // лучшее усилие, до сети
    }
    // MAC виртуального шлюза — тот, который уже прописан статическим соседом
    // (kTunGatewayMac). Им же подписываем ответы ARP: иначе arp -a, «Сведения»
    // и наши кадры расходились бы между собой.
    if (!ParseMacLenient(kTunGatewayMac, ses->gw_mac)) {
        LogWarn(L"adapter: не разобран MAC шлюза \"%ls\"", kTunGatewayMac);
    }
    // 6b. Маскировка под физическую карту (описание, MAC, имя подключения и
    // DHCP-поля) уже сделана в OpenTapAdapter — до включения среды, иначе
    // `ipconfig` показывает прежнее описание из кеша стека.
    bool addressOk = false;
    std::wstring addressErr;
    for (int attempt = 0; attempt < 10 && !addressOk; attempt++) {
        addressOk = ConfigureTunAddress(tunInfo, &addressErr);
        if (!addressOk) Sleep(200);  // адаптер может быть ещё не готов
    }
    if (!addressOk) {
        if (err) *err = addressErr;
        ses->tap.SetMedia(false);
        ses->tap.Close();
        ses->tap_open = false;
        RollbackNetwork(ses->backup, nullptr);
        return false;
    }
    if (!ParseIpv4(kTunIp, &ses->tun_ip_be)) ses->tun_ip_be = 0;
    LogInfo(L"tun: адрес %ls/%d, шлюз %ls (%ls), MTU %u", kTunIp,
            kTunPrefixLength, kTunGateway, kTunGatewayMac, kTunMtu);
    LogAdapterState(L"adapter: TUN после назначения адреса", luid);
    // 7. Устройство уже открыто и его среда включена (OpenTapAdapter): сессии
    //    отдельного драйвера, как у Wintun, здесь нет — кадры читаются прямо
    //    из устройства.
    // 7b. Дождаться рабочего состояния адаптера ДО маршрутов. Раньше маршруты
    //     добавлялись сразу; если устройство ещё не поднялось, 0/1+128/1
    //     висели на Down-адаптере и трафик в TUN не шёл (в журнале — «пакетов
    //     из TUN 0» при формально добавленных маршрутах).
    {
        std::wstring upErr;
        if (!WaitAdapterUp(luid, 8000, &upErr)) {
            if (err) *err = upErr;
            ses->tap.SetMedia(false);
            ses->tap.Close();
            ses->tap_open = false;
            RollbackNetwork(ses->backup, nullptr);
            return false;
        }
    }
    // 7c. MTU и статический ARP-сосед. Оба действия имеют смысл только на
    //     поднятом адаптере: до Up Wintun не принимает MTU, а ARP-записи
    //     Windows отбрасывает. Без соседа IPv4-трафик не уходит в драйвер —
    //     это и был диагноз «маршруты есть, пакетов из TUN нет».
    //     Маскировка и переход на DHCP стоят перед ними: смена адреса
    //     сбрасывает соседей, а MTU ставится уже на «арендованное» состояние.
    ses->tun_info = tunInfo;
    ses->dhcp_flip_pending = true;
    {
        std::wstring mtuErr;
        bool mtuOk = ConfigureTunMtu(tunInfo, &mtuErr);
        if (!mtuOk) {
            // Адаптер уже Up, но драйвер мог применить MTU с задержкой —
            // повторяем ещё раз после паузы, прежде чем считать неудачу
            // окончательной (второй заход короткий, чтобы не затягивать старт).
            LogWarn(L"adapter: MTU не встал с первого раза (%ls), повторяю",
                    mtuErr.c_str());
            Sleep(500);
            mtuOk = ConfigureTunMtu(tunInfo, &mtuErr, 2);
        }
        if (!mtuOk) {
            // MTU 65535 не смертелен для транспорта, но именно так выглядел
            // сломанный режим: фиксируем в журнале и продолжаем.
            LogErr(L"adapter: MTU TUN не выставлен — %ls", mtuErr.c_str());
        }
    }
    {
        std::wstring nbErr;
        // Сосед — важная часть: без него Windows ARP-ит TUN и не получает
        // ответа. Но ложное «не вижу записи» раньше роняло весь старт,
        // поэтому неудачу прописывания считаем предупреждением, а не
        // причиной откатывать уже поднятую сеть.
        if (!AddStaticNeighbors(tunInfo, &nbErr)) {
            LogWarn(L"adapter: статический сосед не прописан — %ls "
                    L"(IPv4 через TUN может не пойти)",
                    nbErr.c_str());
        }
    }
    LogAdapterState(L"adapter: TUN перед маршрутами", luid);
    // 8. Маршруты + DNS.
    if (!ApplyNetwork(ses->backup, luid, tunInfo, phys.luid, phys, err)) {
        ses->tap.SetMedia(false);
        ses->tap.Close();
        ses->tap_open = false;
        RollbackNetwork(ses->backup, nullptr);
        return false;
    }
    LogAdapterState(L"adapter: TUN после маршрутов", luid);
    ses->server_ips_text.clear();
    for (uint32_t ip : serverIpsBe) ses->server_ips_text.push_back(FormatIpv4(ip));
    LogInfo(L"tun: режим включён, серверы: %ls",
            Join(ses->server_ips_text, L", ").c_str());
    return true;
}

// Ограниченное ожидание завершения рабочего потока сессии. Перед первой
// отменой и после неё повторяем CancelSynchronousIo: поток мог начать новое
// синхронное ReadFile/WriteFile сразу после прошлой отмены.
bool WaitSessionThread(HANDLE thread, DWORD ms) {
    if (!thread) return true;
    if (WaitForSingleObject(thread, ms) == WAIT_OBJECT_0) return true;
    CancelSynchronousIo(thread);
    return WaitForSingleObject(thread, 1500) == WAIT_OBJECT_0;
}

// Возвращает true, если все потоки сессии завершились и сессию можно
// освобождать. false — сессия брошена: вызывающий не должен освобождать
// Session/WintunApi/сокеты, пока живы потоки (иначе use-after-free); служба в
// этом случае останавливается, а сеть всё равно откатывается.
bool TeardownTunSession(Session* ses) {
    if (!ses) return true;
    SetEvent(ses->session_stop);
    // Обходные /32 снимаем первыми: они лежат на физическом линке, откат их
    // не знает (в снимке их нет), а после выключения лишних маршрутов быть не
    // должно. Делаем это до удаления адаптера, пока таблица ещё наша.
    if (ses->bypass_cs_ready) {
        std::vector<uint32_t> ips;
        {
            EnterCriticalSection(&ses->bypass_cs);
            ips.swap(ses->bypass_ips);
            LeaveCriticalSection(&ses->bypass_cs);
        }
        int removed = 0;
        for (uint32_t ip : ips) {
            if (RemoveBypassRouteAnywhere(ip, nullptr)) ++removed;
        }
        if (!ips.empty()) {
            LogInfo(L"bypass: снято обходных /32: %d из %d", removed,
                    (int)ips.size());
        }
        DeleteBypassFile();
    }
    // Поток чтения висит в recv() на сокете канала пакетов, а
    // CancelSynchronousIo блокирующий recv не отменяет — будим shutdown().
    // Поток приёма TCP сам увидит session_stop (select с шагом 200 мс).
    if (ses->sock != INVALID_SOCKET) shutdown(ses->sock, SD_BOTH);
    if (ses->reader_thread) CancelSynchronousIo(ses->reader_thread);
    if (ses->tun_thread) CancelSynchronousIo(ses->tun_thread);
    bool acceptDone = true;
    if (ses->accept_thread) {
        acceptDone =
            WaitForSingleObject(ses->accept_thread, 3000) == WAIT_OBJECT_0;
    }
    bool readerDone = WaitSessionThread(ses->reader_thread, 2500);
    bool tunDone = WaitSessionThread(ses->tun_thread, 2500);
    if (!acceptDone) {
        LogErr(L"канал: поток приёма TCP не завершился за 3 с — сессия брошена");
    }
    if (!readerDone) {
        LogErr(L"канал: поток чтения пакетов не завершился за 4 с — сессия брошена");
    }
    if (!tunDone) {
        LogErr(L"tun: поток чтения Wintun не завершился за 4 с — сессия брошена");
    }
    if (!readerDone || !tunDone || !acceptDone) {
        // Сеть возвращаем в любом случае: маршруты/DNS не должны ждать
        // зависшие потоки. Потоки и их объекты оставляем живыми до выхода
        // процесса — освобождать память под ними нельзя.
        if (ses->backup_written) {
            std::wstring rerr;
            if (!RollbackNetwork(ses->backup, &rerr)) {
                LogErr(L"tun: откат неполный: %ls", rerr.c_str());
            }
            ses->backup_written = false;
        }
        return false;
    }
    if (ses->accept_thread) {
        CloseHandle(ses->accept_thread);
        ses->accept_thread = nullptr;
    }
    if (ses->reader_thread) {
        CloseHandle(ses->reader_thread);
        ses->reader_thread = nullptr;
    }
    if (ses->tun_thread) {
        CloseHandle(ses->tun_thread);
        ses->tun_thread = nullptr;
    }
    if (ses->sock != INVALID_SOCKET) {
        closesocket(ses->sock);
        ses->sock = INVALID_SOCKET;
    }
    if (ses->listener != INVALID_SOCKET) {
        closesocket(ses->listener);
        ses->listener = INVALID_SOCKET;
    }
    // Устройство TAP: сначала снимаем среду (для системы адаптер «отключён»,
    // как при выключенном кабеле), затем закрываем. Само устройство остаётся
    // в системе — оно установлено постоянно, в отличие от Wintun.
    if (ses->tap_open) {
        ses->tap.SetMedia(false);
        ses->tap.Close();
        ses->tap_open = false;
    }
    if (ses->backup_written) {
        std::wstring rerr;
        if (!RollbackNetwork(ses->backup, &rerr)) {
            LogErr(L"tun: откат неполный: %ls", rerr.c_str());
        }
        ses->backup_written = false;
    }
    return true;
}

// ===========================================================================
//  DHCP-сервер внутри службы
// ===========================================================================
//
// Зачем. Windows показывает «DHCP включён: Да», «Аренда получена/истекает»,
// «Сервер DHCP» и DNS только тогда, когда адрес действительно получен от
// DHCP-сервера: эти поля живут в стеке TCP/IP и в dhcp-клиенте, а не в
// реестре (проверено опытами: записи DhcpIPAddress и EnableDHCP=1 без
// настоящего сервера дают 169.254 и потерю рабочего адреса). Служба и так
// держит канал пакетов, поэтому она же отвечает на DHCP-запросы, которые
// приходят из адаптера: адрес 10.77.0.2/24, шлюз 10.77.0.1 и DNS 10.77.0.1
// выдаются штатной арендой на 30 суток.
//
// Пакеты DHCP идут широковещательной UDP с 0.0.0.0 на 255.255.255.255:67 и
// до клиентского стека (userspace) не доходят: их перехватывает эта служба.

uint32_t Csum16(const BYTE* data, size_t len, uint32_t sum) {
    for (size_t i = 0; i + 1 < len; i += 2)
        sum += ((uint32_t)data[i] << 8) | data[i + 1];
    if (len & 1) sum += ((uint32_t)data[len - 1] << 8);
    return sum;
}

uint16_t FoldSum(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

bool ParseUdpToPort(const BYTE* pkt, size_t len, int port, size_t* udpOff,
                    const BYTE** payload, size_t* payloadLen) {
    if (len < 20 || (pkt[0] >> 4) != 4) return false;
    const size_t ihl = (size_t)(pkt[0] & 0x0F) * 4;
    if (ihl < 20 || len < ihl + 8) return false;
    if (pkt[9] != 17) return false;  // UDP
    const size_t frag = ((size_t)(pkt[6] & 0x1F) << 8) | pkt[7];
    if (frag & 0x1FFF) return false;  // фрагменты DHCP не бывают такими
    const size_t off = ihl;
    const uint16_t dport = (uint16_t)(((uint16_t)pkt[off + 2] << 8) | pkt[off + 3]);
    if (dport != port) return false;
    const size_t ulen = ((size_t)pkt[off + 4] << 8) | pkt[off + 5];
    if (ulen < 8 || off + ulen > len) return false;
    *udpOff = off;
    *payload = pkt + off + 8;
    *payloadLen = ulen - 8;
    return true;
}

// Собрать ответ на DHCP-запрос. Возвращает длину пакета или 0, если это не
// запрос (DISCOVER/REQUEST) или он разобран не полностью.
size_t BuildDhcpReply(const BYTE* pkt, size_t len, BYTE* out, size_t cap) {
    size_t udpOff = 0, dhcpLen = 0;
    const BYTE* dhcp = nullptr;
    if (!ParseUdpToPort(pkt, len, kDhcpServerPort, &udpOff, &dhcp, &dhcpLen))
        return 0;
    // BOOTP: op(1) htype(1) hlen(1) hops(1) xid(4) secs(2) flags(2)
    //       ciaddr(4) yiaddr(4) siaddr(4) giaddr(4) chaddr(16) sname(64)
    //       file(128) — это 236 байт, дальше cookie(4) и параметры с 240.
    if (dhcpLen < 240) return 0;
    if (dhcp[0] != 1) return 0;  // BOOTREQUEST
    if (dhcp[236] != 0x63 || dhcp[237] != 0x82 || dhcp[238] != 0x53 ||
        dhcp[239] != 0x63)
        return 0;
    const BYTE* opts = dhcp + 240;
    const size_t optsLen = dhcpLen - 240;
    int msgType = 0;
    const BYTE* clientId = nullptr;
    size_t clientIdLen = 0;
    size_t i = 0;  // opts уже указывает на первый параметр, после cookie
    while (i < optsLen) {
        const BYTE code = opts[i];
        if (code == 255) break;
        if (code == 0) { i++; continue; }
        if (i + 1 >= optsLen) break;
        const size_t olen = opts[i + 1];
        if (i + 2 + olen > optsLen) break;
        if (code == 53 && olen >= 1) msgType = opts[i + 2];
        if (code == 61 && olen > 0) {
            clientId = opts + i + 2;
            clientIdLen = olen;
        }
        i += 2 + olen;
    }
    BYTE replyType = 0;
    if (msgType == 1) replyType = 2;       // DISCOVER -> OFFER
    else if (msgType == 3) replyType = 5;  // REQUEST  -> ACK
    else return 0;  // RELEASE/DECLINE и прочее нам не нужны

    const size_t total = 20 + 8 + 240 + 64;
    if (cap < total) return 0;
    std::memset(out, 0, total);
    BYTE* ip = out;
    BYTE* udp = out + 20;
    BYTE* bo = out + 28;

    // BOOTP
    bo[0] = 2;        // BOOTREPLY
    bo[1] = dhcp[1];  // htype
    bo[2] = dhcp[2];  // hlen
    bo[3] = 0;
    std::memcpy(bo + 4, dhcp + 4, 4);    // xid
    std::memcpy(bo + 8, dhcp + 8, 4);    // secs + flags
    std::memcpy(bo + 12, dhcp + 12, 4);  // ciaddr
    uint32_t yiaddr = 0;
    ParseIpv4(kTunIp, &yiaddr);
    std::memcpy(bo + 16, &yiaddr, 4);
    uint32_t serverId = 0;
    ParseIpv4(kDhcpServerIp, &serverId);
    std::memcpy(bo + 20, &serverId, 4);
    std::memcpy(bo + 28, dhcp + 28, 16);  // chaddr
    bo[236] = 0x63; bo[237] = 0x82; bo[238] = 0x53; bo[239] = 0x63;

    uint32_t netmask = 0;
    ParseIpv4(L"255.255.255.0", &netmask);
    uint32_t dns = 0;
    ParseIpv4(kDnsIp, &dns);
    uint32_t gw = 0;
    ParseIpv4(kTunGateway, &gw);
    BYTE* o = bo + 240;
    *o++ = 53; *o++ = 1; *o++ = replyType;
    *o++ = 54; *o++ = 4; std::memcpy(o, &serverId, 4); o += 4;
    *o++ = 51; *o++ = 4;
    { const uint32_t v = htonl(kDhcpLeaseSeconds); std::memcpy(o, &v, 4); o += 4; }
    *o++ = 58; *o++ = 4;
    { const uint32_t v = htonl(kDhcpLeaseSeconds / 2); std::memcpy(o, &v, 4); o += 4; }
    *o++ = 59; *o++ = 4;
    { const uint32_t v = htonl(kDhcpLeaseSeconds * 7 / 8); std::memcpy(o, &v, 4); o += 4; }
    *o++ = 1; *o++ = 4; std::memcpy(o, &netmask, 4); o += 4;
    *o++ = 3; *o++ = 4; std::memcpy(o, &gw, 4); o += 4;
    *o++ = 6; *o++ = 4; std::memcpy(o, &dns, 4); o += 4;
    *o++ = 28; *o++ = 4;
    { const uint32_t v = 0xFFFFFFFF; std::memcpy(o, &v, 4); o += 4; }
    // Идентификатор клиента возвращаем как был: по RFC 2131 сервер обязан
    // повторить его в ответе, а клиент Windows сверяет.
    if (clientId && clientIdLen >= 2 && total - (size_t)(o - out) > clientIdLen + 2) {
        *o++ = 61;
        *o++ = (BYTE)clientIdLen;
        std::memcpy(o, clientId, clientIdLen);
        o += clientIdLen;
    }
    *o++ = 255;
    const size_t boLen = (size_t)(o - bo);

    // UDP: из 10.77.0.1:67 широковещательно в 255.255.255.255:68
    const size_t udpLen = 8 + boLen;
    udp[0] = 0; udp[1] = 67;
    udp[2] = 0; udp[3] = 68;
    udp[4] = (BYTE)(udpLen >> 8); udp[5] = (BYTE)udpLen;
    udp[6] = 0; udp[7] = 0;  // контрольная сумма UDP в IPv4 необязательна
    // IPv4
    const size_t ipLen = 20 + udpLen;
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2] = (BYTE)(ipLen >> 8); ip[3] = (BYTE)ipLen;
    ip[4] = 0; ip[5] = 0;  // id
    ip[6] = 0; ip[7] = 0;  // flags/frag
    ip[8] = 64;            // TTL
    ip[9] = 17;            // UDP
    ip[10] = 0; ip[11] = 0;
    std::memcpy(ip + 12, &serverId, 4);  // src
    const uint32_t dst = 0xFFFFFFFF;     // широковещательный
    std::memcpy(ip + 16, &dst, 4);
    const uint16_t ipSum = FoldSum(Csum16(ip, 20, 0));
    ip[10] = (BYTE)(ipSum >> 8); ip[11] = (BYTE)ipSum;
    return ipLen;
}

// ===========================================================================
//  Потоки сессии: канал пакетов -> TUN и TUN -> канал пакетов
// ===========================================================================

// Надеть Ethernet-заголовок на IP-пакет и отдать кадр в устройство.
// Адресат — сторона Windows: её MAC запоминается из пришедших кадров. Пока ни
// одного кадра не видели (например, самый первый DHCP-ответ идёт на
// широковещательный запрос), шлём широковещательно: такой кадр примет любой
// получатель.
bool SendToAdapter(Session* ses, const uint8_t* ip, size_t len) {
    if (!ses || !ses->tap_open || !ip || len == 0) return false;
    BYTE dst[6];
    if (ses->host_mac_known)
        std::memcpy(dst, ses->host_mac, 6);
    else
        std::memset(dst, 0xFF, 6);
    std::vector<uint8_t> frame;
    if (!tap::BuildEther(dst, ses->tap_mac, tap::kEtherTypeIpv4, ip, len,
                         &frame))
        return false;
    return ses->tap.WriteFrame(frame.data(), frame.size());
}

// Ответ на ARP-запрос.
//
// Зачем это обязательно: в L2 система, прежде чем отправить первый IPv4-пакет,
// спрашивает «кто имеет адрес шлюза», и без ответа не отправит ничего —
// маршруты будут стоять, а трафика не будет. Wintun этого не требовал: он
// отдавал уже готовые IP-пакеты, и роль ARP играла статическая запись соседа.
//
// Отвечаем MAC виртуального шлюза (kTunGatewayMac) за тот адрес, о котором
// спросили: у нас точка-точка, и объявлять себя за любой адрес безопасно —
// кадры всё равно приходят только в это устройство. Исключение — собственный
// адрес адаптера: ответ на него Windows приняла бы за конфликт IP-адресов и
// выключила бы интерфейс.
bool HandleArpFrame(Session* ses, const uint8_t* frame, size_t len) {
    uint16_t ethertype = 0;
    const uint8_t* payload = nullptr;
    size_t payloadLen = 0;
    if (!tap::ParseEther(frame, len, &ethertype, &payload, &payloadLen, nullptr,
                         nullptr))
        return false;
    if (ethertype != tap::kEtherTypeArp) return false;
    tap::ArpPacket req;
    if (!tap::ParseArp(payload, payloadLen, &req)) return false;
    if (req.oper != 1) return false;  // нас интересуют только запросы
    if (ses->tun_ip_be != 0 && req.tpa == ses->tun_ip_be) return false;
    std::vector<uint8_t> reply;
    if (!tap::BuildArpReply(frame, len, ses->gw_mac, req.tpa, &reply))
        return false;
    if (!ses->tap.WriteFrame(reply.data(), reply.size())) {
        ses->errors.fetch_add(1, std::memory_order_relaxed);
        LogWarn(L"arp: ответ не отправлен");
        return false;
    }
    const uint32_t claimed = req.tpa;
    LogInfo(L"arp: ответ для %ls -> %ls", FormatIpv4(claimed).c_str(),
            FormatMac(ses->gw_mac).c_str());
    return true;
}

// Приём кадров из TCP-канала пакетов. Как и раньше для pipe, это отдельный
// поток: служба не ждёт пакеты и не мешает идти командам по pipe.
DWORD WINAPI SessionReaderThread(LPVOID param) {
    Session* ses = static_cast<Session*>(param);
    LogInfo(L"канал: поток чтения пакетов запущен");
    try {
    for (;;) {
        uint8_t type = 0;
        std::vector<uint8_t> payload;
        if (!ReadFrameBlockingSocket(ses->sock, &type, &payload)) {
            LogInfo(L"канал: соединение с клиентом закрыто (кадр не прочитан, "
                    L"WSA %d)",
                    WSAGetLastError());
            break;
        }
        if (type == kFramePacket) {
            ses->rx_frames.fetch_add(1, std::memory_order_relaxed);
            if (payload.size() < 20 || payload.size() > kMaxFramePayload) {
                ses->errors.fetch_add(1, std::memory_order_relaxed);
                LogWarn(L"tun: отброшен пакет недопустимого размера (%lu)",
                        (unsigned long)payload.size());
                continue;
            }
            // Клиент присылает IPv4-пакет; в устройство он уходит кадром.
            if (!SendToAdapter(ses, payload.data(), payload.size())) {
                ses->errors.fetch_add(1, std::memory_order_relaxed);
                LogWarn(L"tun: кадр в TAP не отправлен (%lu байт)",
                        (unsigned long)payload.size());
                continue;
            }
            ses->tx_packets.fetch_add(1, std::memory_order_relaxed);
        } else if (type == kFramePing) {
            SendFrameSocket(ses->sock, &ses->write_cs, kFramePong,
                            payload.data(), payload.size());
        } else if (type == kFrameStop) {
            LogInfo(L"канал: STOP по сокету пакетов");
            break;
        } else if (type == kFrameStart) {
            LogWarn(L"канал: START по сокету пакетов — игнорирую");
        } else {
            ses->errors.fetch_add(1, std::memory_order_relaxed);
            LogWarn(L"канал: неизвестный тип кадра %u", (unsigned)type);
            break;
        }
    }
    } catch (...) {
        LogErr(L"канал: необработанное исключение в потоке чтения пакетов");
    }
    SetEvent(ses->session_stop);
    LogInfo(L"канал: поток чтения пакетов завершён");
    return 0;
}

// Переключение адаптера на DHCP. Запускается отдельным потоком уже после
// того, как подняты рабочие потоки сессии: отвечать на DHCP-запросы может
// только поток чтения Wintun (BuildDhcpReply), а до его старта Windows успела
// бы уйти в 169.254. После получения аренды адрес тот же (10.77.0.2/24),
// поэтому маршруты 0/1 и 128/1 остаются рабочими; соседа и маршруты
// проверяем и при необходимости восстанавливаем.
DWORD WINAPI DhcpFlipThread(LPVOID param) {
    Session* ses = static_cast<Session*>(param);
    std::wstring err;
    if (!TryDhcpMode(ses->tun_info, &err)) {
        LogWarn(L"dhcp: %ls — оставлен статический %ls", err.c_str(), kTunIp);
        return 0;
    }
    LogInfo(L"dhcp: аренда %ls/%d, шлюз %ls, DNS %ls", kTunIp, kTunPrefixLength,
            kTunGateway, kDnsIp);
    // Смена адреса сбрасывает соседей и может уронить on-link маршрут:
    // возвращаем соседа и проверяем 0/1 + 128/1 на месте.
    std::wstring nbErr;
    if (!AddStaticNeighbors(ses->tun_info, &nbErr))
        LogWarn(L"dhcp: сосед после аренды не прописан — %ls", nbErr.c_str());
    for (const auto& plan : ses->backup.routes) {
        if (!plan.via_tun) continue;
        SOCKADDR_INET dest;
        if (!MakeSockaddr(plan.dest, &dest)) continue;
        MIB_IPFORWARD_ROW2 row{};
        if (!FindRoute(dest, plan.prefix, &ses->tun_luid, &row)) {
            LogWarn(L"dhcp: маршрут %ls/%d пропал после аренды — возвращаю",
                    plan.dest.c_str(), plan.prefix);
            std::wstring e;
            AddPlannedRoute(plan, ses->tun_luid, ses->tun_luid, 0, &e);
        }
    }
    return 0;
}

DWORD WINAPI SessionTunThread(LPVOID param) {
    Session* ses = static_cast<Session*>(param);
    LogInfo(L"tun: поток чтения TAP запущен");
    try {
    for (;;) {
        // Один Ethernet-кадр. Таймаут нужен, чтобы поток просыпался и видел
        // остановку, даже когда кадров нет.
        const int got = ses->tap.ReadFrame(ses->frame_buf,
                                           (DWORD)sizeof(ses->frame_buf),
                                           ses->session_stop, 1000);
        if (got < 0) break;      // остановка или устройство закрыто
        if (got == 0) continue;  // кадров нет — проверяем остановку
        const size_t frameLen = (size_t)got;
        uint16_t ethertype = 0;
        const uint8_t* ip = nullptr;
        size_t ipLen = 0;
        const uint8_t* srcMac = nullptr;
        if (!tap::ParseEther(ses->frame_buf, frameLen, &ethertype, &ip, &ipLen,
                             nullptr, &srcMac))
            continue;
        // MAC стороны Windows — адресат наших кадров (см. SendToAdapter).
        std::memcpy(ses->host_mac, srcMac, 6);
        ses->host_mac_known = true;
        if (ethertype == tap::kEtherTypeArp) {
            HandleArpFrame(ses, ses->frame_buf, frameLen);
            continue;
        }
        if (ethertype != tap::kEtherTypeIpv4) continue;  // IPv6 не поддерживаем
        const DWORD size = (DWORD)ipLen;
        const uint8_t* pkt = ip;
        {
            const uint64_t n =
                ses->rx_packets.fetch_add(1, std::memory_order_relaxed) + 1;
            if (n == 1) {
                LogInfo(L"tun: первый пакет из адаптера (%lu байт)",
                        (unsigned long)size);
            }
            if (n <= 20) {
                LogInfo(L"tun: пакет #%llu, %lu байт",
                        (unsigned long long)n, (unsigned long)size);
            }
            if (size > 0 && size <= kMaxFramePayload) {
                // DHCP-запросы гасим здесь же: ответ уходит обратно в
                // адаптер, клиенту они не нужны.
                BYTE dhcpReply[512];
                const size_t replyLen = BuildDhcpReply(pkt, size, dhcpReply,
                                                      sizeof(dhcpReply));
                if (replyLen) {
                    if (SendToAdapter(ses, dhcpReply, replyLen)) {
                        LogInfo(L"dhcp: ответ клиенту (%lu байт)",
                                (unsigned long)replyLen);
                    } else {
                        LogWarn(L"dhcp: ответ не отправлен");
                    }
                    continue;
                }
                const ULONGLONG sendStart = GetTickCount64();
                // Одна отправка с дедлайном вместо цикла повторов: прежний
                // цикл (200 x 10 мс) при обрыве канала держал поток до двух
                // секунд, и всё это время write_cs не отпускался, а пакеты из
                // адаптера не забирались.
                const bool sent = SendFrameSocket(
                    ses->sock, &ses->write_cs, kFramePacket, pkt, size,
                    kPacketSendBudgetMs, ses->session_stop);
                if (sent) {
                    if (n <= 5) {
                        LogInfo(L"tun: пакет #%llu отправлен клиенту за %llu мс",
                                (unsigned long long)n,
                                (unsigned long long)(GetTickCount64() -
                                                     sendStart));
                    }
                    ses->tx_frames.fetch_add(1, std::memory_order_relaxed);
                } else {
                    if (!StopRequested(ses->session_stop)) {
                        LogWarn(L"tun: SendFrameSocket клиенту не удался (пакет "
                                L"#%llu, ошибка: %ls)",
                                (unsigned long long)n,
                                SocketErrText(WSAGetLastError()).c_str());
                        ses->errors.fetch_add(1, std::memory_order_relaxed);
                    }
                    break;
                }
            } else {
                ses->errors.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }
    } catch (...) {
        LogErr(L"tun: необработанное исключение в потоке чтения TAP");
    }
    SetEvent(ses->session_stop);
    LogInfo(L"tun: поток чтения TAP завершён");
    return 0;
}

// ===========================================================================
//  Pipe-сервер службы
// ===========================================================================

struct Runtime {
    HANDLE stop_event = nullptr;
    HANDLE pipe_thread = nullptr;
    DWORD pipe_thread_id = 0;
    // true — сессию не удалось остановить и она брошена: в процессе могут
    // остаться живые потоки, поэтому при остановке службы нельзя освобождать
    // общие ресурсы (журнал, критическую секцию) под ними.
    bool abandoned = false;
    CRITICAL_SECTION cs{};
    bool cs_ready = false;
};

Runtime g_rt;

HANDLE CreatePipeInstance() {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    PSECURITY_DESCRIPTOR sd = nullptr;
    // SYSTEM и администраторы — полный доступ, обычные пользователи — чтение
    // и запись (им нужно управлять режимом из GUI).
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)", SDDL_REVISION_1, &sd,
            nullptr)) {
        sa.lpSecurityDescriptor = sd;
    }
    HANDLE h = CreateNamedPipeW(
        kPipeName, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1, 256 * 1024, 256 * 1024, 0, &sa);
    if (sd) LocalFree(sd);
    return h;
}

// Поток приёма клиента TCP-канала. Отдельный: pipe-сервер в это время уже
// обслуживает команды (PING/STOP) и не должен блокироваться на accept.
DWORD WINAPI PacketAcceptThread(LPVOID param) {
    Session* ses = static_cast<Session*>(param);
    LogInfo(L"канал: жду подключения клиента на 127.0.0.1:%u (10 с)",
            (unsigned)ses->packet_port);
    std::wstring err;
    SOCKET s = AcceptPacketClient(ses->listener, 10000, ses->session_stop,
                                  g_rt.stop_event, &err);
    if (s == INVALID_SOCKET) {
        if (StopRequested(ses->session_stop) || StopRequested(g_rt.stop_event)) {
            LogInfo(L"канал: приём клиента остановлен (%ls)", err.c_str());
            return 0;
        }
        LogErr(L"канал: клиент не подключился: %ls", err.c_str());
        SetEvent(ses->session_stop);
        return 0;
    }
    BOOL nodelay = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY,
               reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    ses->sock = s;
    ses->accepted.store(true, std::memory_order_release);
    LogInfo(L"канал: клиент подключился к 127.0.0.1:%u",
            (unsigned)ses->packet_port);
    return 0;
}

DWORD WINAPI PipeServerThread(LPVOID /*param*/) {
    LogInfo(L"pipe: сервер запущен");
    try {
    while (!StopRequested(g_rt.stop_event)) {
        HANDLE pipe = CreatePipeInstance();
        if (pipe == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            LogErr(L"pipe: CreateNamedPipe: %ls", WinErrText(e).c_str());
            Sleep(1000);
            continue;
        }
        bool connected = false;
        for (;;) {
            BOOL ok = ConnectNamedPipe(pipe, nullptr);
            DWORD e = GetLastError();
            if (ok || e == ERROR_PIPE_CONNECTED) {
                connected = true;
                break;
            }
            if (e == ERROR_OPERATION_ABORTED || e == ERROR_INVALID_HANDLE ||
                StopRequested(g_rt.stop_event)) {
                break;
            }
            LogWarn(L"pipe: ConnectNamedPipe: %ls", WinErrText(e).c_str());
            break;
        }
        if (!connected) {
            CloseHandle(pipe);
            if (StopRequested(g_rt.stop_event)) break;
            Sleep(200);
            continue;
        }
        LogInfo(L"pipe: клиент подключился");
        // Командная фаза: ждём START, отвечаем на PING, STOP до старта.
        std::vector<uint32_t> serverIps;
        bool gotStart = false;
        bool fatal = false;
        while (!StopRequested(g_rt.stop_event)) {
            uint8_t type = 0;
            std::vector<uint8_t> payload;
            if (!ReadFrameBlocking(pipe, &type, &payload)) {
                fatal = true;
                break;
            }
            if (type == kFramePing) {
                SendFrame(pipe, nullptr, kFramePong, payload.data(),
                          (unsigned long)payload.size());
            } else if (type == kFrameStart) {
                if (!ParseStartPayload(payload, &serverIps)) {
                    SendStatusFrame(pipe, nullptr, 1,
                                    L"START: некорректный список IP серверов");
                    continue;
                }
                gotStart = true;
                break;
            } else if (type == kFrameStop) {
                SendStatusAndFlush(pipe, nullptr, 0, L"остановлено");
                fatal = true;
                break;
            } else if (type == kFramePacket) {
                LogWarn(L"pipe: пакет до START — отброшен");
            } else {
                LogWarn(L"pipe: неизвестный тип кадра %u в командной фазе",
                        (unsigned)type);
                SendStatusFrame(pipe, nullptr, 1, L"неизвестный тип кадра");
            }
        }
        if (!gotStart || fatal || StopRequested(g_rt.stop_event)) {
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            continue;
        }
        // Запуск TUN и транспорт. Session и WintunApi — в куче: если teardown
        // не сможет дождаться рабочих потоков, их нельзя освобождать под
        // живыми потоками, поэтому такая сессия просто бросается до выхода
        // процесса (см. TeardownTunSession).
        Session* ses = new Session;
        ses->pipe = pipe;
        ses->session_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        InitializeCriticalSection(&ses->write_cs);
        InitializeCriticalSection(&ses->bypass_cs);
        ses->bypass_cs_ready = true;
        WintunApi* api = new WintunApi;
        std::wstring err;
        bool started = false;
        if (!api->Load(ExeDir(), &err)) {
            SendStatusAndFlush(pipe, nullptr, 1, L"wintun: " + err);
            LogErr(L"tun: %ls", err.c_str());
        } else {
            started = StartTunSession(api, serverIps, ses, &err);
            if (!started) {
                SendStatusAndFlush(pipe, nullptr, 1, err);
                LogErr(L"tun: включение не удалось: %ls", err.c_str());
            }
        }
        if (!started) {
            api->Unload();
            delete api;
            DeleteCriticalSection(&ses->write_cs);
            CloseHandle(ses->session_stop);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            delete ses;
            continue;
        }
        // Канал пакетов: слушаем 127.0.0.1:0 (ephemeral), клиенту сообщаем
        // порт кадром PORT и только потом — успешный STATUS. Обмен пакетами
        // идёт по TCP, pipe остаётся каналом команд/статуса.
        uint16_t packetPort = 0;
        std::wstring chanErr;
        if (!EnsureWinsock()) {
            chanErr = L"не удалось инициализировать Winsock";
        } else {
            ses->listener = CreatePacketListener(&packetPort, &chanErr);
        }
        bool statusSent = false;
        if (ses->listener == INVALID_SOCKET) {
            SendStatusAndFlush(pipe, nullptr, 1, L"канал пакетов: " + chanErr);
            LogErr(L"канал: не удалось открыть канал пакетов: %ls",
                   chanErr.c_str());
        } else {
            ses->packet_port = packetPort;
            std::vector<uint8_t> portPayload = BuildPortPayload(packetPort);
            statusSent =
                SendFrame(pipe, nullptr, kFramePort, portPayload.data(),
                          (unsigned long)portPayload.size()) &&
                SendStatusAndFlush(pipe, nullptr, 0, L"режим включён");
            if (!statusSent)
                LogErr(L"pipe: не удалось отправить порт канала/STATUS клиенту");
        }
        if (!statusSent) {
            // Сеть уже поднята START, но транспорт не собран — откатываем.
            SetEvent(ses->session_stop);
        } else {
            LogInfo(L"канал: слушаю 127.0.0.1:%u",
                    (unsigned)ses->packet_port);
            DWORD clientPid = 0;
            GetNamedPipeClientProcessId(pipe, &clientPid);
            std::wstring since = ses->backup.created;
            WriteStateFile(true, ses->adapter_alias, ses->server_ips_text, since,
                           clientPid);
            ses->accept_thread =
                CreateThread(nullptr, 0, PacketAcceptThread, ses, 0,
                             &ses->accept_thread_id);
            if (!ses->accept_thread) {
                LogErr(L"канал: не удалось создать поток приёма: %ls",
                       WinErrText(GetLastError()).c_str());
                SetEvent(ses->session_stop);
            }
        }
        // Командная фаза и наблюдение: пока сеанс жив, по pipe приходят
        // PING/STOP, а подключение клиента к TCP-каналу отслеживает поток
        // приёма. Счётчики пишем в журнал, чтобы было видно, на каком участке
        // пропал трафик. Данные по pipe больше не идут: пакет там — ошибка.
        bool dataStarted = false;
        uint64_t shownRx = ~0ull, shownTx = ~0ull, shownClient = ~0ull,
                 shownToClient = ~0ull, shownErrors = ~0ull;
        ULONGLONG lastCountsLog = 0;
        while (!StopRequested(g_rt.stop_event) &&
               !StopRequested(ses->session_stop)) {
            // Клиент подключился — поднимаем потоки данных. Делает это
            // pipe-поток: так создание потоков не гоняется с teardown.
            if (!dataStarted && ses->accepted.load(std::memory_order_acquire)) {
                dataStarted = true;
                if (ses->sock == INVALID_SOCKET) {
                    LogErr(L"канал: соединение закрылось до запуска потоков");
                    SetEvent(ses->session_stop);
                    break;
                }
                ses->reader_thread =
                    CreateThread(nullptr, 0, SessionReaderThread, ses, 0,
                                 &ses->reader_thread_id);
                ses->tun_thread = CreateThread(nullptr, 0, SessionTunThread, ses,
                                               0, &ses->tun_thread_id);
                if (!ses->reader_thread || !ses->tun_thread) {
                    LogErr(L"tun: не удалось создать рабочие потоки");
                    SetEvent(ses->session_stop);
                    break;
                }
                LogInfo(L"канал: обмен пакетами пошёл через TCP");
                // Теперь рабочий поток Wintun жив, и можно перевести адаптер
                // на DHCP: служба сама ответит на запрос (см. DhcpFlipThread).
                if (ses->dhcp_flip_pending) {
                    ses->dhcp_flip_pending = false;
                    HANDLE t = CreateThread(nullptr, 0, DhcpFlipThread, ses, 0,
                                            nullptr);
                    if (t) CloseHandle(t);
                }
                continue;
            }
            const ULONGLONG now = GetTickCount64();
            const uint64_t rx = ses->rx_packets.load(std::memory_order_relaxed);
            const uint64_t tx = ses->tx_packets.load(std::memory_order_relaxed);
            const uint64_t client =
                ses->rx_frames.load(std::memory_order_relaxed);
            const uint64_t toClient =
                ses->tx_frames.load(std::memory_order_relaxed);
            const uint64_t errors = ses->errors.load(std::memory_order_relaxed);
            const bool changed = rx != shownRx || tx != shownTx ||
                                 client != shownClient ||
                                 toClient != shownToClient ||
                                 errors != shownErrors;
            // При активном трафике счётчики меняются каждую секунду — пишем
            // не чаще раза в 5 с; без изменений — раз в 30 с.
            const bool due = lastCountsLog == 0 ||
                             now - lastCountsLog >= (changed ? 5000 : 30000);
            // Список обходных /32 переписываем только когда он менялся:
            // запись на диск на каждый новый сайт — лишняя работа.
            if (ses->bypass_cs_ready && ses->bypass_dirty) {
                std::vector<uint32_t> ips;
                {
                    EnterCriticalSection(&ses->bypass_cs);
                    ips = ses->bypass_ips;
                    ses->bypass_dirty = false;
                    LeaveCriticalSection(&ses->bypass_cs);
                }
                WriteBypassFile(ips);
            }
            if (due) {
                LogInfo(L"tun: счётчики: из адаптера %I64u, в адаптер %I64u, "
                        L"кадров от клиента %I64u, клиенту %I64u, ошибок %I64u",
                        (unsigned long long)rx, (unsigned long long)tx,
                        (unsigned long long)client, (unsigned long long)toClient,
                        (unsigned long long)errors);
                if (dataStarted) LogAdapterState(L"tun: адаптер", ses->tun_luid);
                shownRx = rx;
                shownTx = tx;
                shownClient = client;
                shownToClient = toClient;
                shownErrors = errors;
                lastCountsLog = now;
            }
            uint8_t type = 0;
            std::vector<uint8_t> payload;
            FrameReadStatus r = ReadFrameTimeoutEx(pipe, 500, &type, &payload);
            if (r == kReadClosed) {
                LogWarn(L"pipe: клиент отключился");
                SetEvent(ses->session_stop);
                break;
            }
            if (r == kReadTimeout) continue;
            if (type == kFramePing) {
                SendFrame(pipe, nullptr, kFramePong, payload.data(),
                          (unsigned long)payload.size());
            } else if (type == kFrameStop) {
                LogInfo(L"pipe: STOP от клиента");
                SendStatusAndFlush(pipe, nullptr, 0, L"остановлено");
                SetEvent(ses->session_stop);
            } else if (type == kFrameStart) {
                SendStatusFrame(pipe, nullptr, 1, L"режим уже включён");
            } else if (type == kFrameBypass) {
                HandleBypassFrame(ses, payload);
            } else if (type == kFramePacket) {
                ses->errors.fetch_add(1, std::memory_order_relaxed);
                LogWarn(L"pipe: пакет в обход TCP-канала — отброшен");
            } else {
                LogWarn(L"pipe: неизвестный тип кадра %u в командной фазе",
                        (unsigned)type);
            }
        }
        LogInfo(L"tun: выключение режима");
        if (!TeardownTunSession(ses)) {
            // Потоки не удалось остановить. Сеть уже откачена, память и
            // дескрипторы не трогаем: служба завершится, потоки умрут вместе
            // с процессом. Дальше pipe-сервер работать не может.
            LogErr(L"pipe: сессия брошена — останавливаю службу, повторный "
                   L"запуск восстановит сеть по «грязному» флагу");
            g_rt.abandoned = true;
            if (g_rt.stop_event) SetEvent(g_rt.stop_event);
            break;
        }
        api->Unload();
        delete api;
        DeleteCriticalSection(&ses->write_cs);
        CloseHandle(ses->session_stop);
        // При остановке службы не зовём DisconnectNamedPipe: если клиент
        // завис в WriteFile, отключение может ждать его. Клиент увидит
        // разрыв, когда мы закроем дескриптор.
        if (!StopRequested(g_rt.stop_event)) DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        delete ses;
        LogInfo(L"pipe: клиент отключён, режим выключен");
    }
    } catch (...) {
        // Без pipe-сервера служба бесполезна: просим SCM остановить её,
        // следующий старт сначала восстановит сеть по «грязному флагу».
        LogErr(L"pipe: необработанное исключение в pipe-сервере");
        if (g_rt.stop_event) SetEvent(g_rt.stop_event);
    }
    LogInfo(L"pipe: сервер остановлен");
    return 0;
}

// ===========================================================================
//  Служба Windows
// ===========================================================================

SERVICE_STATUS_HANDLE g_ss_handle = nullptr;
SERVICE_STATUS g_ss{};

std::wstring ServiceStateText(DWORD state) {
    switch (state) {
    case SERVICE_STOPPED: return L"остановлена";
    case SERVICE_START_PENDING: return L"запускается";
    case SERVICE_STOP_PENDING: return L"останавливается";
    case SERVICE_RUNNING: return L"работает";
    case SERVICE_CONTINUE_PENDING: return L"продолжается";
    case SERVICE_PAUSE_PENDING: return L"приостанавливается";
    case SERVICE_PAUSED: return L"приостановлена";
    default: return WFormat(L"неизвестное состояние %lu", (unsigned long)state);
    }
}

DWORD WINAPI ServiceCtrlHandler(DWORD ctrl, DWORD eventType, LPVOID eventData,
                               LPVOID context) {
    (void)eventType;
    (void)eventData;
    (void)context;
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
    case SERVICE_CONTROL_PRESHUTDOWN:
        if (g_ss.dwCurrentState == SERVICE_RUNNING) {
            g_ss.dwCurrentState = SERVICE_STOP_PENDING;
            g_ss.dwWaitHint = 45000;
            g_ss.dwCheckPoint = 1;
            SetServiceStatus(g_ss_handle, &g_ss);
        }
        if (g_rt.stop_event) SetEvent(g_rt.stop_event);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void WINAPI ServiceMain(DWORD /*argc*/, LPWSTR* /*argv*/) {
    g_ss_handle = RegisterServiceCtrlHandlerExW(kServiceName, ServiceCtrlHandler,
                                                nullptr);
    if (!g_ss_handle) return;
    std::memset(&g_ss, 0, sizeof(g_ss));
    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = SERVICE_START_PENDING;
    g_ss.dwWaitHint = 60000;
    g_ss.dwCheckPoint = 1;
    SetServiceStatus(g_ss_handle, &g_ss);

    std::wstring dirErr;
    EnsureDirectoryAcl(DataDir(), true, &dirErr);
    LogInit();
    LogInfo(L"служба: старт (версия %ls)", kHelperVersion);

    g_rt.stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    InitializeCriticalSection(&g_rt.cs);
    g_rt.cs_ready = true;

    // 1. Сначала — восстановление после падения/перезагрузки. Несколько
    //    попыток: на старте системы сеть/сетевые службы могут быть ещё не
    //    готовы, а оставлять чужой DNS/маршруты нельзя.
    if (DirtyFlagExists()) {
        LogWarn(L"служба: найден грязный флаг — восстанавливаю сеть из снимка");
        std::wstring report;
        bool restored = false;
        for (int attempt = 1; attempt <= 3 && !restored; attempt++) {
            restored = RollbackFromFile(&report);
            if (restored) {
                LogInfo(L"служба: сеть восстановлена (попытка %d)", attempt);
            } else {
                LogErr(L"служба: попытка %d восстановления не удалась: %ls",
                       attempt, report.c_str());
                if (attempt < 3) Sleep(2000);
            }
        }
        if (!restored) {
            LogErr(L"служба: ВНИМАНИЕ: сеть не восстановлена, TUN-режим будет "
                   L"отклонять START до успешного отката");
        }
    } else if (FileExists(BackupPath())) {
        LogWarn(L"служба: снимок без грязного флага (сеть не менялась) — удаляю");
        DeleteBackupFile();
    } else if (FileExists(StatePath())) {
        // После аварии state мог остаться active=true — сбрасываем.
        WriteStateFile(false, std::wstring(), {}, IsoNow(), 0);
    }

    g_ss.dwCurrentState = SERVICE_RUNNING;
    g_ss.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN |
                              SERVICE_ACCEPT_PRESHUTDOWN;
    g_ss.dwCheckPoint = 0;
    g_ss.dwWaitHint = 0;
    SetServiceStatus(g_ss_handle, &g_ss);

    // 2. Pipe-сервер.
    g_rt.pipe_thread =
        CreateThread(nullptr, 0, PipeServerThread, nullptr, CREATE_SUSPENDED, nullptr);
    if (!g_rt.pipe_thread) {
        LogErr(L"служба: не удалось создать поток pipe-сервера: %ls",
               WinErrText(GetLastError()).c_str());
        SetEvent(g_rt.stop_event);
    } else {
        g_rt.pipe_thread_id = GetThreadId(g_rt.pipe_thread);
        ResumeThread(g_rt.pipe_thread);
    }

    WaitForSingleObject(g_rt.stop_event, INFINITE);
    LogInfo(L"служба: остановка по запросу SCM");
    g_ss.dwCurrentState = SERVICE_STOP_PENDING;
    g_ss.dwWaitHint = 45000;
    g_ss.dwCheckPoint = 2;
    SetServiceStatus(g_ss_handle, &g_ss);

    if (g_rt.pipe_thread) {
        CancelSynchronousIo(g_rt.pipe_thread);
        // Teardown сессии ограничен ~10 с (см. TeardownTunSession), поэтому
        // 15 с достаточно; раньше ждали 60 с и всё это время сеть висела.
        DWORD w = WaitForSingleObject(g_rt.pipe_thread, 15000);
        if (w != WAIT_OBJECT_0)
            LogErr(L"служба: pipe-сервер не завершился за 15 секунд");
        CloseHandle(g_rt.pipe_thread);
        g_rt.pipe_thread = nullptr;
    }
    if (g_rt.abandoned) {
        // Брошенная сессия: её потоки могут быть ещё живы и обращаться к
        // журналу/сессии. Ничего не освобождаем — процесс завершится сам.
        g_ss.dwCurrentState = SERVICE_STOPPED;
        g_ss.dwCheckPoint = 0;
        g_ss.dwWaitHint = 0;
        SetServiceStatus(g_ss_handle, &g_ss);
        return;
    }
    if (g_rt.cs_ready) {
        DeleteCriticalSection(&g_rt.cs);
        g_rt.cs_ready = false;
    }
    CloseHandle(g_rt.stop_event);
    g_rt.stop_event = nullptr;

    LogInfo(L"служба: остановлена");
    LogShutdown();
    g_ss.dwCurrentState = SERVICE_STOPPED;
    g_ss.dwCheckPoint = 0;
    g_ss.dwWaitHint = 0;
    SetServiceStatus(g_ss_handle, &g_ss);
}

int RunService() {
    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(kServiceName), ServiceMain},
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        DWORD e = GetLastError();
        if (e == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            PrintErrorLine(L"myproxy-tun: режим --service запускается только "
                           L"диспетчером служб (SCM).");
            PrintLine(L"Для установки и запуска используйте --install.");
        } else {
            PrintErrorLine(L"myproxy-tun: StartServiceCtrlDispatcher: " +
                           WinErrText(e));
        }
        return kExitError;
    }
    return kExitOk;
}

// ===========================================================================
//  Управление службой (SCM)
// ===========================================================================

SC_HANDLE OpenSvcManager(DWORD access) {
    return OpenSCManagerW(nullptr, nullptr, access);
}

struct ServiceQuery {
    bool installed = false;
    bool access_denied = false;
    DWORD state = 0;
};

ServiceQuery QueryServiceState() {
    ServiceQuery q;
    SC_HANDLE scm = OpenSvcManager(SC_MANAGER_CONNECT);
    if (!scm) return q;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        if (e == ERROR_ACCESS_DENIED) {
            q.installed = true;
            q.access_denied = true;
        }
        CloseServiceHandle(scm);
        return q;
    }
    q.installed = true;
    SERVICE_STATUS_PROCESS ssp{};
    DWORD need = 0;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp,
                             sizeof(ssp), &need))
        q.state = ssp.dwCurrentState;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return q;
}

bool WaitServiceState(DWORD want, DWORD timeoutMs, std::wstring* err) {
    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        ServiceQuery q = QueryServiceState();
        if (q.state == want) return true;
        if (GetTickCount64() >= deadline) {
            if (err)
                *err = WFormat(L"служба не перешла в состояние \"%ls\" за %u мс",
                               ServiceStateText(want).c_str(), timeoutMs);
            return false;
        }
        Sleep(200);
    }
}

bool ServiceExists() {
    SC_HANDLE scm = OpenSvcManager(SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    bool exists = svc != nullptr;
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return exists;
}

bool StopServiceAndWait(DWORD timeoutMs, std::wstring* err) {
    SC_HANDLE scm = OpenSvcManager(SC_MANAGER_CONNECT);
    if (!scm) {
        if (err) *err = L"OpenSCManager: " + WinErrText(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName,
                                 SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_SERVICE_DOES_NOT_EXIST) return true;
        if (err) *err = L"OpenService(stop): " + WinErrText(e);
        return false;
    }
    SERVICE_STATUS st{};
    if (!ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_NOT_ACTIVE) {
            if (err) *err = L"ControlService(STOP): " + WinErrText(e);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return false;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (err) err->clear();
    std::wstring werr;
    if (!WaitServiceState(SERVICE_STOPPED, timeoutMs, &werr)) {
        if (err) *err = werr;
        return false;
    }
    return true;
}

bool StartServiceAndWait(DWORD timeoutMs, std::wstring* err) {
    SC_HANDLE scm = OpenSvcManager(SC_MANAGER_CONNECT);
    if (!scm) {
        if (err) *err = L"OpenSCManager: " + WinErrText(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName,
                                 SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        if (err) *err = L"OpenService(start): " + WinErrText(GetLastError());
        CloseServiceHandle(scm);
        return false;
    }
    if (!StartServiceW(svc, 0, nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_ALREADY_RUNNING) {
            if (err) *err = L"StartService: " + WinErrText(e);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return false;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    std::wstring werr;
    if (!WaitServiceState(SERVICE_RUNNING, timeoutMs, &werr)) {
        if (err) *err = werr;
        return false;
    }
    return true;
}

// ===========================================================================
//  Установка / удаление
// ===========================================================================

int RelaunchElevated(const std::wstring& args, bool wait) {
    std::wstring exe = ExePath();
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.lpParameters = args.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        DWORD e = GetLastError();
        if (e == ERROR_CANCELLED) return kExitCancelled;
        PrintErrorLine(L"не удалось запустить с правами администратора: " +
                       WinErrText(e));
        return kExitError;
    }
    if (!wait) {
        if (sei.hProcess) CloseHandle(sei.hProcess);
        return kExitOk;
    }
    WaitForSingleObject(sei.hProcess, 600000);
    DWORD ec = (DWORD)-1;
    GetExitCodeProcess(sei.hProcess, &ec);
    CloseHandle(sei.hProcess);
    return (int)ec;
}

bool CopyFileReplace(const std::wstring& src, const std::wstring& dst,
                     std::wstring* err) {
    if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
        if (err)
            *err = L"не удалось скопировать " + src + L" -> " + dst + L": " +
                   WinErrText(GetLastError());
        return false;
    }
    return true;
}

bool InstallFiles(std::wstring* err) {
    std::wstring srcExe = ExePath();
    std::wstring dstExe = InstallDir() + L"\\" + kHelperExeName;
    if (_wcsicmp(srcExe.c_str(), dstExe.c_str()) != 0) {
        if (!CopyFileReplace(srcExe, dstExe, err)) return false;
    }
    std::wstring srcDll = FindSourceWintunDll();
    if (srcDll.empty()) {
        if (err)
            *err = L"не найден wintun.dll (ожидался рядом с myproxy-tun.exe "
                   L"или в cpp\\third_party\\wintun\\amd64)";
        return false;
    }
    if (!CopyFileReplace(srcDll, InstallDir() + L"\\wintun.dll", err))
        return false;
    // Runtime-библиотеки MinGW: служба запускается с системным PATH, поэтому
    // libgcc/libstdc++ должны лежать рядом с exe, иначе SCM не сможет запустить
    // процесс (ошибка 1053 «служба не ответила своевременно»).
    const wchar_t* runtimeDlls[] = {L"libgcc_s_seh-1.dll", L"libstdc++-6.dll",
                                    L"libwinpthread-1.dll"};
    for (const wchar_t* dll : runtimeDlls) {
        std::wstring srcRuntime = ExeDir() + L"\\" + dll;
        if (!FileExists(srcRuntime)) continue;
        if (!CopyFileReplace(srcRuntime, InstallDir() + L"\\" + dll, err))
            return false;
        LogInfo(L"install: скопирована библиотека %ls", dll);
    }
    // Лицензия Wintun — кладём рядом для соблюдения условий распространения.
    std::wstring srcLic = ExeDir() + L"\\..\\third_party\\wintun\\LICENSE.txt";
    if (FileExists(srcLic))
        CopyFileW(srcLic.c_str(), (InstallDir() + L"\\wintun-LICENSE.txt").c_str(),
                  FALSE);
    return true;
}

bool ServiceCreateOrUpdate(std::wstring* err) {
    SC_HANDLE scm = OpenSvcManager(SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) {
        if (err) *err = L"OpenSCManager(CREATE): " + WinErrText(GetLastError());
        return false;
    }
    std::wstring bin = L"\"" + InstallDir() + L"\\" + kHelperExeName + L"\" --service";
    const DWORD rights = SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG |
                         SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP |
                         SERVICE_QUERY_STATUS;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, rights);
    bool ok = true;
    if (svc) {
        if (!ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                  SERVICE_NO_CHANGE, bin.c_str(), nullptr,
                                  nullptr, nullptr, nullptr, nullptr, nullptr)) {
            if (err) *err = L"ChangeServiceConfig: " + WinErrText(GetLastError());
            ok = false;
        }
    } else {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_DOES_NOT_EXIST) {
            if (err) *err = L"OpenService: " + WinErrText(e);
            CloseServiceHandle(scm);
            return false;
        }
        svc = CreateServiceW(
            scm, kServiceName, kServiceDisplayName, rights,
            SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
            bin.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!svc) {
            if (err) *err = L"CreateService: " + WinErrText(GetLastError());
            CloseServiceHandle(scm);
            return false;
        }
        LogInfo(L"install: служба %ls создана", kServiceName);
    }
    if (ok) {
        SERVICE_DESCRIPTIONW desc{};
        desc.lpDescription = const_cast<LPWSTR>(
            L"Служба TUN-режима «Лазейки»: создаёт TUN-адаптер Wintun, "
            L"настраивает сеть и гарантированно откатывает её при остановке.");
        if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc)) {
            LogWarn(L"install: не удалось задать описание службы: %ls",
                    WinErrText(GetLastError()).c_str());
        }
        SC_ACTION actions[3] = {{SC_ACTION_RESTART, 5000},
                                {SC_ACTION_RESTART, 15000},
                                {SC_ACTION_RESTART, 60000}};
        SERVICE_FAILURE_ACTIONSW fa{};
        fa.dwResetPeriod = 86400;
        fa.cActions = 3;
        fa.lpsaActions = actions;
        if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa)) {
            LogWarn(L"install: не удалось задать восстановление после падений: %ls",
                    WinErrText(GetLastError()).c_str());
        }
        SERVICE_FAILURE_ACTIONS_FLAG flag{};
        flag.fFailureActionsOnNonCrashFailures = TRUE;
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);
        SERVICE_PRESHUTDOWN_INFO psi{};
        psi.dwPreshutdownTimeout = 60000;
        if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_PRESHUTDOWN_INFO, &psi)) {
            LogWarn(L"install: pre-shutdown не задан: %ls",
                    WinErrText(GetLastError()).c_str());
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool WriteUninstallRegistry(std::wstring* err) {
    HKEY key = nullptr;
    DWORD disp = 0;
    LSTATUS st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kRegUninstallKey, 0, nullptr,
                                 0, KEY_WRITE | KEY_WOW64_64KEY, nullptr, &key,
                                 &disp);
    if (st != ERROR_SUCCESS) {
        if (err) *err = L"RegCreateKeyEx(Uninstall): " + WinErrText(st);
        return false;
    }
    std::wstring exe = InstallDir() + L"\\" + kHelperExeName;
    auto setStr = [&](const wchar_t* name, const std::wstring& value) {
        RegSetValueExW(key, name, 0, REG_SZ, (const BYTE*)value.c_str(),
                       (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    };
    setStr(L"DisplayName", L"Лазейка — служба TUN-режима");
    setStr(L"DisplayVersion", kHelperVersion);
    setStr(L"Publisher", L"Лазейка");
    setStr(L"InstallLocation", InstallDir());
    setStr(L"DisplayIcon", exe);
    setStr(L"UninstallString", L"\"" + exe + L"\" --uninstall");
    setStr(L"QuietUninstallString", L"\"" + exe + L"\" --uninstall --quiet");
    DWORD one = 1;
    RegSetValueExW(key, L"NoModify", 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
    RegSetValueExW(key, L"NoRepair", 0, REG_DWORD, (const BYTE*)&one, sizeof(one));
    RegCloseKey(key);
    return true;
}

void DeleteUninstallRegistry() {
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, kRegUninstallKey);
}

bool DeleteServiceIfExists(std::wstring* err) {
    SC_HANDLE scm = OpenSvcManager(SC_MANAGER_CONNECT);
    if (!scm) {
        if (err) *err = L"OpenSCManager: " + WinErrText(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_SERVICE_DOES_NOT_EXIST) return true;
        if (err) *err = L"OpenService(DELETE): " + WinErrText(e);
        return false;
    }
    bool ok = true;
    if (!DeleteService(svc)) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_MARKED_FOR_DELETE) {
            if (err) *err = L"DeleteService: " + WinErrText(e);
            ok = false;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (ok) LogInfo(L"uninstall: служба %ls удалена", kServiceName);
    return ok;
}

bool DeleteInstallFiles(std::wstring* err) {
    std::wstring dir = InstallDir();
    DeleteFileW((dir + L"\\wintun.dll").c_str());
    DeleteFileW((dir + L"\\wintun-LICENSE.txt").c_str());
    DeleteFileW((dir + L"\\libgcc_s_seh-1.dll").c_str());
    DeleteFileW((dir + L"\\libstdc++-6.dll").c_str());
    DeleteFileW((dir + L"\\libwinpthread-1.dll").c_str());
    std::wstring exe = dir + L"\\" + kHelperExeName;
    if (!DeleteFileW(exe.c_str()) && FileExists(exe)) {
        // exe запущен из этого каталога — удалим после перезагрузки.
        if (!MoveFileExW(exe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
            if (err)
                *err = L"не удалось удалить " + exe + L" (и запланировать): " +
                       WinErrText(GetLastError());
            return false;
        }
        LogWarn(L"uninstall: файл %ls будет удалён после перезагрузки", exe.c_str());
    }
    if (!RemoveDirectoryW(dir.c_str())) {
        DWORD e = GetLastError();
        if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) {
            MoveFileExW(dir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
            LogWarn(L"uninstall: каталог %ls будет удалён после перезагрузки",
                    dir.c_str());
        }
    }
    return true;
}

bool DeleteDataFiles() {
    DeleteFileW(DirtyPath().c_str());
    DeleteFileW(BackupPath().c_str());
    DeleteFileW(StatePath().c_str());
    std::wstring dir = DataDir();
    bool logDeleted = DeleteFileW(LogPath().c_str()) != FALSE;
    if (!logDeleted && FileExists(LogPath()))
        MoveFileExW(LogPath().c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    if (!RemoveDirectoryW(dir.c_str()) &&
        (GetLastError() != ERROR_FILE_NOT_FOUND &&
         GetLastError() != ERROR_PATH_NOT_FOUND)) {
        MoveFileExW(dir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        LogWarn(L"uninstall: каталог данных будет удалён после перезагрузки");
    }
    return true;
}

// ===========================================================================
//  Статус
// ===========================================================================

void ReadStateFile(bool* active, std::wstring* adapter, std::wstring* since,
                   std::vector<std::wstring>* ips, DWORD* clientPid) {
    *active = false;
    adapter->clear();
    since->clear();
    ips->clear();
    if (clientPid) *clientPid = 0;
    std::string text;
    if (!FileExists(StatePath()) || !ReadFileUtf8(StatePath(), &text, nullptr))
        return;
    bool ok = false;
    mpx::J j = mpx::J::parse(text, &ok);
    if (!ok || j.type != mpx::J::OBJ) return;
    *active = j.flag("active", false);
    *adapter = Utf8ToWide(j.str("adapter"));
    *since = Utf8ToWide(j.str("since"));
    if (clientPid) *clientPid = (DWORD)j.num("client_pid", 0);
    if (const mpx::J* arr = j.get("server_ips")) {
        for (const auto& v : arr->a) ips->push_back(Utf8ToWide(v.s));
    }
}

bool QueryStatusInternal(Status* out) {
    if (!out) return false;
    *out = Status{};
    out->admin = IsElevated();
    ServiceQuery q = QueryServiceState();
    out->installed = q.installed;
    out->access_denied = q.access_denied;
    out->service_state = q.state;
    out->running = q.state == SERVICE_RUNNING;
    out->stop_pending = q.state == SERVICE_STOP_PENDING;
    out->service_state_text = q.access_denied
                                  ? L"нет прав прочитать состояние"
                                  : (q.installed ? ServiceStateText(q.state)
                                                 : L"не установлена");
    const bool flag_present = DirtyFlagExists();
    out->backup_present = FileExists(BackupPath());
    bool active = false;
    std::wstring adapter, since;
    std::vector<std::wstring> ips;
    DWORD clientPid = 0;
    ReadStateFile(&active, &adapter, &since, &ips, &clientPid);
    out->since = since;
    if (!ips.empty()) out->server_ips = Join(ips, L", ");
    // Адаптер ищем не только по имени из состояния: его может не быть (служба
    // пишет файл уже после ответа на START) или Windows его переименует.
    // Дальше — по нашему GUID и по Wintun-описанию с нашим именем.
    std::wstring alias = adapter;
    if (alias.empty() && out->backup_present) {
        Backup b;
        if (ReadBackupFile(&b, nullptr)) alias = b.adapter_alias;
    }
    AdapterInfo ai;
    const bool adapter_found = FindOurTunAdapter(alias, &ai);
    if (adapter_found) {
        out->tun_adapter_present = true;
        out->tun_adapter_name = ai.alias;
    }
    // Туннель работает = служба держит сеанс и наш адаптер есть в системе.
    // Сеанс опознаём по грязному флагу: служба ставит его до изменений и снимает
    // только после откатa, то есть флаг есть всё время жизни сеанса. Без этого
    // условия осиротевший адаптер (после сбоя) выдавался бы за работающий
    // туннель, и восстановление сети не предлагалось бы.
    //
    // Достаточно присутствия адаптера, а не OperStatus=Up: Up у Wintun живёт
    // только между StartSession и EndSession, и жёсткое требование Up делало
    // ответ --status хрупким (один неудачный GetIfEntry2 — и живой туннель
    // объявлялся аварийным). Маршруты и DNS снимает только откат, а он идёт
    // вместе с флагом.
    const bool live = out->running && !out->stop_pending;
    out->tunnel_active = live && flag_present && adapter_found;
    // Грязный флаг — маркер «изменения применены, откат ещё не сделан»: во
    // время штатной работы он выставлен по делу и снимается вместе с откатом.
    // Поэтому dirty значит «флаг есть, а живого туннеля за ним нет», то есть
    // сеть осталась изменённой после аварии. Раньше dirty был просто «флаг
    // есть» — из-за этого при работающем туннеле окно и `--status` требовали
    // аварийный --restore, который гасил исправный режим.
    out->dirty = flag_present && !out->tunnel_active;
    if (out->dirty) {
        // active=true в файле состояния здесь означает, что сеанс оборвался,
        // не записав «выключено»: сеть почти наверняка осталась изменённой.
        out->message = active
                           ? L"прошлый сеанс TUN не завершился штатно: сеть "
                             L"осталась перенаправлена"
                           : L"найден грязный флаг: сеть могла остаться "
                             L"перенаправлена";
    } else if (!out->installed) {
        out->message = L"служба не установлена";
    } else if (!out->running) {
        out->message = L"служба остановлена";
    } else if (out->tunnel_active) {
        out->message = L"TUN-режим включён, сеть под управлением службы";
    } else {
        out->message = L"служба готова, TUN-режим выключен";
    }
    return true;
}

int CmdStatus(bool json) {
    Status st;
    QueryStatus(&st);
    // Автооткат с правами — только когда сеть действительно брошена, то есть
    // служба не работает: тогда откатывать больше некому. Пока служба жива,
    // откатом владеет она (TeardownTunSession по STOP/обрыву pipe, RecoveryIfNeeded
    // на старте), и второй откат из --status гонялся бы с ней за одни и те же
    // маршруты, DNS и адаптер — в том числе посреди включения, когда флаг уже
    // есть, а адаптер ещё создаётся. Для явного восстановления есть --restore.
    if (st.dirty && st.admin && !st.running) {
        std::wstring report;
        bool ok = RollbackFromFile(&report);
        PrintLine(L"--- аварийное восстановление сети ---");
        PrintLine(ok ? L"сеть восстановлена из снимка: " + report
                     : L"восстановить не удалось: " + report);
        QueryStatus(&st);
    }
    // Сырой флаг отдельно от dirty: при работающем туннеле файл есть, но это
    // нормальное состояние «снимок сохранён, откат впереди», а не авария.
    const bool flag_present = DirtyFlagExists();
    if (json) {
        mpx::J root = JObj();
        JAdd(root, "installed", JBool(st.installed));
        JAdd(root, "running", JBool(st.running));
        JAdd(root, "dirty", JBool(st.dirty));
        JAdd(root, "flag_present", JBool(flag_present));
        JAdd(root, "backup_present", JBool(st.backup_present));
        JAdd(root, "tun_adapter_present", JBool(st.tun_adapter_present));
        JAdd(root, "tunnel_active", JBool(st.tunnel_active));
        JAdd(root, "admin", JBool(st.admin));
        JAdd(root, "service_state", JNum((int64_t)st.service_state));
        JAdd(root, "service_state_text", JStr(WideToUtf8(st.service_state_text)));
        JAdd(root, "tun_adapter_name", JStr(WideToUtf8(st.tun_adapter_name)));
        JAdd(root, "server_ips", JStr(WideToUtf8(st.server_ips)));
        JAdd(root, "since", JStr(WideToUtf8(st.since)));
        JAdd(root, "message", JStr(WideToUtf8(st.message)));
        PrintLine(Utf8ToWide(root.dump()));
    } else {
        PrintLine(L"Служба LazeykaTun: " +
                  (st.installed
                       ? st.service_state_text
                       : std::wstring(L"не установлена")));
        PrintLine(L"TUN-адаптер:       " +
                  (st.tun_adapter_present
                       ? st.tun_adapter_name + L" (" + std::wstring(kTunIp) +
                             L"/" + std::to_wstring(kTunPrefixLength) + L")"
                       : std::wstring(L"нет")));
        PrintLine(L"Режим TUN:         " +
                  (st.tunnel_active
                       ? std::wstring(L"ВКЛЮЧЁН") +
                             (st.server_ips.empty() ? L"" : L", серверы: " + st.server_ips)
                       : std::wstring(L"выключен")));
        PrintLine(L"Снимок сети:       " +
                  (st.backup_present ? std::wstring(L"есть") : std::wstring(L"нет")));
        PrintLine(L"Грязный флаг:      " +
                  (st.dirty
                       ? std::wstring(L"ЕСТЬ — нужно восстановление сети")
                       : flag_present
                             ? std::wstring(L"есть — штатное состояние сеанса: "
                                            L"снимок сохранён, откат сделает служба")
                             : std::wstring(L"нет")));
        if (!st.message.empty()) PrintLine(L"Состояние:         " + st.message);
        if (st.tunnel_active) {
            PrintLine(L"Примечание:        туннель работает штатно, "
                      L"восстановление сети не нужно.");
        } else if (st.dirty) {
            PrintLine(L"Подсказка: выключите туннель в окне клиента, затем "
                      L"запустите \"myproxy-tun.exe --restore\" от администратора "
                      L"(UAC), чтобы вернуть сеть.");
        }
    }
    if (!st.installed) return kExitNotInstalled;
    if (st.dirty) return kExitNeedsRecovery;
    if (!st.running) return kExitServiceStopped;
    return kExitOk;
}

// ===========================================================================
//  Команды установки и восстановления
// ===========================================================================

bool RecoveryIfNeeded(const wchar_t* stage) {
    if (!DirtyFlagExists()) {
        // Снимок без грязного флага означает: либо изменения не успели
        // начаться, либо откат уже прошёл. Переприменять его нельзя —
        // удаляем, чтобы не затереть настройки, изменённые после отката.
        if (FileExists(BackupPath())) {
            LogInfo(L"%ls: снимок без грязного флага — удаляю как устаревший",
                    stage);
            DeleteBackupFile();
        }
        return true;
    }
    LogWarn(L"%ls: откатываю сеть по снимку", stage);
    std::wstring report;
    bool ok = RollbackFromFile(&report);
    if (ok) LogInfo(L"%ls: %ls", stage, report.c_str());
    else LogErr(L"%ls: откат не удался: %ls", stage, report.c_str());
    return ok;
}

int CmdInstall(bool quiet) {
    if (!IsElevated())
        return RelaunchElevated(quiet ? L"--install --quiet" : L"--install", true);
    std::wstring dirErr;
    EnsureDirectoryAcl(DataDir(), true, &dirErr);
    LogInit();
    LogInfo(L"install: начало");
    std::wstring err;
    if (!EnsureDirectoryAcl(InstallDir(), true, &err)) {
        PrintErrorLine(L"Установка не удалась: " + err);
        LogErr(L"install: %ls", err.c_str());
        LogShutdown();
        return kExitError;
    }
    if (ServiceExists()) {
        LogInfo(L"install: останавливаю существующую службу");
        std::wstring serr;
        if (!StopServiceAndWait(60000, &serr)) {
            PrintErrorLine(L"Установка не удалась: не удалось остановить службу: " +
                           serr);
            LogErr(L"install: stop service: %ls", serr.c_str());
            LogShutdown();
            return kExitError;
        }
    }
    if (!RecoveryIfNeeded(L"install")) {
        PrintErrorLine(L"Установка не удалась: сеть не удалось вернуть из снимка. "
                       L"Запустите myproxy-tun.exe --restore и проверьте сеть.");
        LogShutdown();
        return kExitError;
    }
    if (!InstallFiles(&err)) {
        PrintErrorLine(L"Установка не удалась: " + err);
        LogErr(L"install: %ls", err.c_str());
        LogShutdown();
        return kExitError;
    }
    if (!ServiceCreateOrUpdate(&err)) {
        PrintErrorLine(L"Установка не удалась: " + err);
        LogErr(L"install: %ls", err.c_str());
        LogShutdown();
        return kExitError;
    }
    WriteUninstallRegistry(&err);
    std::wstring serr;
    if (!StartServiceAndWait(30000, &serr))
        LogWarn(L"install: служба не запустилась сразу: %ls", serr.c_str());
    LogInfo(L"install: готово");
    if (!quiet) {
        PrintLine(L"Служба LazeykaTun установлена.");
        PrintLine(L"Файлы: " + InstallDir());
        PrintLine(L"Запуск TUN-режима — по команде клиента через pipe " +
                  std::wstring(kPipeName) + L".");
        if (!serr.empty()) PrintLine(L"Внимание: " + serr);
    }
    LogShutdown();
    return kExitOk;
}

int CmdUninstall(bool quiet) {
    if (!IsElevated())
        return RelaunchElevated(quiet ? L"--uninstall --quiet" : L"--uninstall",
                                true);
    LogInit();
    LogInfo(L"uninstall: начало");
    std::wstring err;
    if (ServiceExists()) {
        std::wstring serr;
        if (!StopServiceAndWait(60000, &serr)) {
            PrintErrorLine(L"Удаление не удалось: служба не остановилась: " + serr);
            LogErr(L"uninstall: stop: %ls", serr.c_str());
            LogShutdown();
            return kExitError;
        }
    }
    // Откатываем сеть, даже если служба уже не работает.
    RecoveryIfNeeded(L"uninstall");
    if (DirtyFlagExists()) {
        PrintErrorLine(L"Внимание: грязный флаг остался — сеть могла остаться "
                       L"изменённой. Проверьте маршруты и DNS вручную.");
    }
    if (!DeleteServiceIfExists(&err)) {
        PrintErrorLine(L"Удаление службы не удалось: " + err);
        LogErr(L"uninstall: %ls", err.c_str());
        LogShutdown();
        return kExitError;
    }
    DeleteUninstallRegistry();
    DeleteInstallFiles(&err);
    LogInfo(L"uninstall: готово");
    LogShutdown();
    DeleteDataFiles();
    if (!quiet) {
        PrintLine(L"Служба LazeykaTun удалена, сеть восстановлена.");
        if (!err.empty()) PrintLine(L"Внимание: " + err);
    }
    return kExitOk;
}

int CmdStartService() {
    if (!IsElevated()) return RelaunchElevated(L"--start", true);
    LogInit();
    std::wstring err;
    int rc = kExitError;
    if (!ServiceExists()) {
        PrintErrorLine(L"Служба LazeykaTun не установлена. Запустите --install.");
        rc = kExitNotInstalled;
    } else if (StartServiceAndWait(30000, &err)) {
        PrintLine(L"Служба LazeykaTun запущена.");
        rc = kExitOk;
    } else {
        PrintErrorLine(L"Не удалось запустить службу: " + err);
    }
    LogShutdown();
    return rc;
}

int CmdStopService() {
    if (!IsElevated()) return RelaunchElevated(L"--stop-service", true);
    LogInit();
    std::wstring err;
    int rc = kExitError;
    if (!ServiceExists()) {
        PrintErrorLine(L"Служба LazeykaTun не установлена.");
        rc = kExitNotInstalled;
    } else if (StopServiceAndWait(90000, &err)) {
        PrintLine(L"Служба LazeykaTun остановлена, сеть восстановлена.");
        rc = kExitOk;
    } else {
        PrintErrorLine(L"Не удалось остановить службу: " + err);
    }
    LogShutdown();
    return rc;
}

int CmdRestore() {
    if (!IsElevated()) return RelaunchElevated(L"--restore", true);
    LogInit();
    LogInfo(L"restore: начало");
    // Живой туннель намеренно НЕ блокирует откат: --restore — последняя линия
    // обороны для зависшего режима, когда служба уже не отвечает, а сеть
    // осталась перенаправленной. По живому туннелю его не должен звать UI —
    // это обеспечивает честный QueryStatus (dirty = «сеть брошена», а не
    // «режим включён»). Прямой вызов из консоли предупреждаем и всё равно
    // выполняем: сначала штатно останавливаем службу, и она сама откатывает
    // сеть своим откатом, без аварийной очистки.
    bool was_active = false;
    {
        Status st;
        if (QueryStatus(&st) && st.tunnel_active) {
            was_active = true;
            LogWarn(L"restore: TUN-режим сейчас работает — сначала остановлю "
                    L"службу, сеть вернёт её штатный откат");
            PrintLine(L"TUN-режим сейчас работает: сначала остановлю службу, "
                      L"сеть вернёт её штатный откат.");
        }
    }
    if (ServiceExists()) {
        std::wstring serr;
        StopServiceAndWait(60000, &serr);
    }
    bool needed = DirtyFlagExists() || FileExists(BackupPath());
    int rc = kExitOk;
    if (!needed) {
        PrintLine(was_active
                      ? L"Сеть уже возвращена штатным откатом службы — "
                        L"восстанавливать нечего."
                      : L"Восстанавливать нечего: снимок сети отсутствует.");
    } else {
        std::wstring report;
        if (RollbackFromFile(&report)) {
            PrintLine(L"Сеть восстановлена: " + report);
        } else {
            PrintErrorLine(L"Восстановить не удалось: " + report);
            EmergencyCleanup();
            PrintErrorLine(L"Выполнена аварийная очистка маршрутов/адаптера. "
                           L"Проверьте DNS вручную.");
            rc = kExitNeedsRecovery;
        }
    }
    // Службу возвращаем в RUNNING здесь же, под уже полученными правами
    // администратора: останавливали её только чтобы безопасно откатить сеть.
    // Иначе следующее включение TUN снова требовало бы UAC (--start).
    if (ServiceExists()) {
        std::wstring serr;
        if (StartServiceAndWait(30000, &serr)) {
            LogInfo(L"restore: служба снова запущена — следующее включение TUN без UAC");
            PrintLine(L"Служба LazeykaTun снова запущена.");
        } else {
            LogWarn(L"restore: служба не запустилась после откатa: %ls", serr.c_str());
            PrintLine(L"Внимание: служба LazeykaTun не запустилась: " + serr);
        }
    }
    LogShutdown();
    return rc;
}

// ===========================================================================
//  Самопроверки
// ===========================================================================

int CmdSelftestInternal() {
    int fails = 0;
    auto check = [&](bool ok, const char* name) {
        PrintLine(std::wstring(ok ? L"[ OK ] " : L"[FAIL] ") + Utf8ToWide(name));
        if (!ok) fails++;
    };

    // Пути.
    PrintLine(L"ProgramFiles: " + InstallDir());
    PrintLine(L"ProgramData:  " + DataDir());
    check(!InstallDir().empty() && !DataDir().empty(), "пути каталогов");

    // UTF-8 roundtrip.
    std::wstring ru = L"Проверка сети \"Ethernet 2\" — Лазейка";
    check(Utf8ToWide(WideToUtf8(ru)) == ru, "UTF-8 roundtrip");

    // IPv4.
    uint32_t ip = 0;
    check(ParseIpv4(L"185.164.163.90", &ip) && FormatIpv4(ip) == L"185.164.163.90",
          "IPv4 parse/format");
    check(!ParseIpv4(L"300.1.1.1", &ip), "IPv4 отклоняет мусор");

    // START payload.
    std::vector<uint32_t> ips = {ip};
    std::vector<uint32_t> back;
    check(ParseStartPayload(BuildStartPayload(ips), &back) && back == ips,
          "START payload roundtrip");

    // Кадры через анонимный pipe.
    bool framingOk = true;
    {
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE rd = INVALID_HANDLE_VALUE, wr = INVALID_HANDLE_VALUE;
        if (CreatePipe(&rd, &wr, &sa, 256 * 1024)) {
            std::vector<uint8_t> pkt(1400);
            for (size_t i = 0; i < pkt.size(); i++) pkt[i] = (uint8_t)(i * 7);
            uint8_t type = 0;
            std::vector<uint8_t> payload;
            framingOk = SendFrame(wr, nullptr, kFramePacket, pkt.data(),
                                  pkt.size()) &&
                        ReadFrameBlocking(rd, &type, &payload) &&
                        type == kFramePacket && payload == pkt;
            // Максимальный кадр.
            std::vector<uint8_t> big(kMaxFramePayload);
            for (size_t i = 0; i < big.size(); i++) big[i] = (uint8_t)(i * 13);
            framingOk = framingOk &&
                        SendFrame(wr, nullptr, kFramePacket, big.data(),
                                  big.size()) &&
                        ReadFrameBlocking(rd, &type, &payload) &&
                        type == kFramePacket && payload == big;
            CloseHandle(rd);
            CloseHandle(wr);
        } else {
            framingOk = false;
        }
    }
    check(framingOk, "кадры pipe (обычный и максимальный)");

    // Снимок: JSON roundtrip.
    Backup b;
    b.created = IsoNow();
    b.adapter_alias = L"Ethernet 2";
    b.adapter_guid = GuidToString(kTunAdapterGuid);
    b.physical_guid = GuidToString(kTunAdapterGuid);
    b.physical_alias = L"Ethernet";
    b.physical_next_hop = L"192.168.1.1";
    b.server_ips = {L"185.164.163.90"};
    b.dns.guid = GuidToString(kTunAdapterGuid);
    b.dns.alias = L"Ethernet";
    b.dns.was_dhcp = false;
    b.dns.servers = {L"8.8.8.8", L"1.1.1.1"};
    b.dns_changed = true;
    b.routes.push_back({false, L"0.0.0.0", 1, true});
    b.routes.push_back({false, L"185.164.163.90", 32, false});
    Backup parsed;
    bool backupOk = BackupFromJsonText(BackupToJsonText(b), &parsed, nullptr);
    backupOk = backupOk && parsed.adapter_alias == b.adapter_alias &&
               parsed.physical_next_hop == b.physical_next_hop &&
               parsed.server_ips == b.server_ips &&
               parsed.dns.servers == b.dns.servers &&
               parsed.routes.size() == b.routes.size() &&
               parsed.routes[1].dest == b.routes[1].dest;
    check(backupOk, "снимок сети JSON roundtrip");

    // Read-only осмотр системы.
    PhysicalLink phys;
    std::wstring perr;
    bool physOk = FindPhysicalDefaultRoute(&phys, &perr);
    PrintLine(physOk ? L"физический линк: \"" + phys.alias + L"\", шлюз " +
                           (phys.next_hop_onlink ? std::wstring(L"on-link")
                                                 : FormatIpv4(phys.next_hop_be))
                     : L"физический линк не найден: " + perr);
    check(physOk, "поиск физического маршрута по умолчанию");

    if (physOk) {
        DnsSnapshot dns;
        bool dnsOk = SnapshotDns(phys.guid, phys.alias, &dns, nullptr);
        PrintLine(L"DNS: " + (dnsOk
                                 ? (dns.was_dhcp ? std::wstring(L"DHCP")
                                                 : Join(dns.servers, L", "))
                                 : std::wstring(L"не прочитан")));
        check(dnsOk, "снимок DNS (только чтение)");
    }

    std::vector<AdapterInfo> adapters;
    bool listOk = ListAdapters(&adapters);
    PrintLine(WFormat(L"адаптеров в системе: %lu", (unsigned long)adapters.size()));
    check(listOk, "перечисление адаптеров");

    std::wstring alias = ChooseFreeTunAlias();
    PrintLine(L"свободное имя для TUN: " + (alias.empty() ? L"нет" : alias));
    check(!alias.empty(), "выбор имени TUN-адаптера");

    // Wintun DLL (без создания адаптера).
    WintunApi api;
    std::wstring werr;
    bool wOk = api.Load(ExeDir(), &werr);
    if (!wOk) PrintLine(L"wintun: " + werr);
    check(wOk, "загрузка wintun.dll и всех функций");
    api.Unload();

    // Кадры STATUS.
    uint8_t code = 0;
    std::wstring text;
    check(ParseStatusFrame({0, 'o', 'k'}, &code, &text) && code == 0 &&
              text == L"ok",
          "STATUS payload");

    PrintLine(fails == 0 ? L"ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ"
                         : WFormat(L"ПРОВАЛЕНО ПРОВЕРОК: %d", fails));
    return fails == 0 ? kExitOk : kExitError;
}

int CmdSelftest(const std::vector<std::wstring>& ips) {
    Client client;
    if (!client.connect(5000)) {
        PrintErrorLine(L"selftest: служба не отвечает: " + client.last_error());
        return kExitError;
    }
    std::wstring err;
    if (!client.ping(&err)) {
        PrintErrorLine(L"selftest: PING не прошёл: " + err);
        return kExitError;
    }
    PrintLine(L"selftest: PING ок");
    std::vector<std::wstring> servers = ips;
    if (servers.empty()) servers.push_back(L"1.1.1.1");
    if (!client.start(servers, &err)) {
        PrintErrorLine(L"selftest: START не прошёл: " + err);
        return kExitError;
    }
    PrintLine(L"selftest: START ок, ждём 2 секунды");
    Sleep(2000);
    std::vector<uint8_t> packet;
    while (client.receive_packet(&packet, 200)) {
        PrintLine(WFormat(L"selftest: получен пакет %lu байт", (unsigned long)packet.size()));
    }
    if (!client.stop(&err)) {
        PrintErrorLine(L"selftest: STOP не прошёл: " + err);
        return kExitError;
    }
    PrintLine(L"selftest: STOP ок, сеть должна была вернуться");
    client.close();
    return kExitOk;
}

// Диагностический режим: поднять pipe-сервер в этом процессе, без SCM и без
// установки. Нужен, чтобы проверять протокол/клиент без прав администратора:
// TUN-режим в этом режиме честно откажет (нет прав), но PING/STOP и откат
// ошибок проверяются по-настоящему. Аргумент — сколько секунд работать.
int CmdPipeConsole(int seconds) {
    LogInitConsoleOnly();
    g_rt.stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    InitializeCriticalSection(&g_rt.cs);
    g_rt.cs_ready = true;
    g_rt.pipe_thread =
        CreateThread(nullptr, 0, PipeServerThread, nullptr, 0, nullptr);
    if (!g_rt.pipe_thread) {
        PrintErrorLine(L"pipe-console: не удалось создать поток: " +
                       WinErrText(GetLastError()));
        return kExitError;
    }
    PrintLine(WFormat(L"pipe-console: сервер запущен (\"%ls\"), работаю %d сек",
                      kPipeName, seconds));
    DWORD waitMs = seconds > 0 ? (DWORD)seconds * 1000u : 30000u;
    WaitForSingleObject(g_rt.stop_event, waitMs);
    SetEvent(g_rt.stop_event);
    CancelSynchronousIo(g_rt.pipe_thread);
    DWORD w = WaitForSingleObject(g_rt.pipe_thread, 30000);
    if (w != WAIT_OBJECT_0)
        PrintErrorLine(L"pipe-console: сервер не завершился за 30 секунд");
    CloseHandle(g_rt.pipe_thread);
    g_rt.pipe_thread = nullptr;
    DeleteCriticalSection(&g_rt.cs);
    g_rt.cs_ready = false;
    CloseHandle(g_rt.stop_event);
    g_rt.stop_event = nullptr;
    LogShutdown();
    PrintLine(L"pipe-console: остановлен");
    return kExitOk;
}

// ===========================================================================
//  CLI
// ===========================================================================

void PrintHelp() {
    PrintLine(L"«Лазейка» — служба TUN-режима Windows (фундамент). Версия " +
              std::wstring(kHelperVersion));
    PrintLine(L"");
    PrintLine(L"Режимы:");
    PrintLine(L"  --install [--quiet]     установить службу (UAC): файлы в " +
              InstallDir());
    PrintLine(L"  --uninstall [--quiet]   остановить службу, вернуть сеть, удалить файлы");
    PrintLine(L"  --status [--json]       состояние службы/адаптера без прав (JSON для GUI)");
    PrintLine(L"  --start                 запустить службу (UAC)");
    PrintLine(L"  --stop-service          остановить службу, сеть вернётся (UAC)");
    PrintLine(L"  --restore               аварийно вернуть сеть из снимка (UAC)");
    PrintLine(L"  --service               точка входа службы (вызывает SCM)");
    PrintLine(L"  --selftest [IP...]      проверить pipe и включение/выключение режима");
    PrintLine(L"  --selftest-internal     проверить логику без прав и без службы");
    PrintLine(L"  --pipe-console [сек]    диагностика: pipe-сервер без службы (без прав)");
    PrintLine(L"  --version               версия");
    PrintLine(L"");
    PrintLine(L"Коды возврата --status: 0 — всё хорошо, 2 — не установлена,");
    PrintLine(L"3 — остановлена, 4 — нужен откат сети (грязный флаг), 5 — отменено UAC.");
}

int Dispatch(const std::vector<std::wstring>& args) {
    std::wstring mode;
    bool json = false;
    bool quiet = false;
    std::vector<std::wstring> extra;
    for (size_t i = 1; i < args.size(); i++) {
        const std::wstring& a = args[i];
        if (a == L"--json") {
            json = true;
        } else if (a == L"--quiet") {
            quiet = true;
        } else if (a == L"--elevated") {
            // служебный флаг дочернего процесса, игнорируем
        } else if (mode.empty()) {
            mode = a;
        } else {
            extra.push_back(a);
        }
    }
    if (mode.empty() || mode == L"--help" || mode == L"-h" || mode == L"/?") {
        PrintHelp();
        return kExitOk;
    }
    if (mode == L"--version") {
        PrintLine(L"myproxy-tun " + std::wstring(kHelperVersion) + L" (Wintun)");
        return kExitOk;
    }
    if (mode == L"--service") return RunService();
    if (mode == L"--install") return CmdInstall(quiet);
    if (mode == L"--uninstall") return CmdUninstall(quiet);
    if (mode == L"--status") return CmdStatus(json);
    if (mode == L"--start") return CmdStartService();
    if (mode == L"--stop-service") return CmdStopService();
    if (mode == L"--restore") return CmdRestore();
    if (mode == L"--selftest-internal") return CmdSelftestInternal();
    if (mode == L"--selftest") return CmdSelftest(extra);
    if (mode == L"--pipe-console") {
        int seconds = 30;
        if (!extra.empty()) {
            wchar_t* end = nullptr;
            unsigned long v = wcstoul(extra[0].c_str(), &end, 10);
            if (end && *end == 0 && v > 0 && v <= 3600) seconds = (int)v;
        }
        return CmdPipeConsole(seconds);
    }
    PrintErrorLine(L"Неизвестный режим: " + mode);
    PrintHelp();
    return kExitError;
}

}  // namespace

// ===========================================================================
//  Публичный клиентский API (namespace lazeyka_tun)
// ===========================================================================

struct Client::Impl {
    // Управляющий pipe: START/STOP/PING/STATUS.
    HANDLE pipe = INVALID_HANDLE_VALUE;
    // TCP-канал пакетов, полученный после START: PACKET/PING/PONG.
    SOCKET sock = INVALID_SOCKET;
    uint16_t packet_port = 0;
    CRITICAL_SECTION cs{};
    std::wstring last_error;
    Impl() { InitializeCriticalSection(&cs); }
    ~Impl() { DeleteCriticalSection(&cs); }
};

Client::Client() : impl_(new Impl()) {}

Client::~Client() {
    close();
    delete impl_;
}

void Client::close() {
    if (!impl_) return;
    EnterCriticalSection(&impl_->cs);
    if (impl_->sock != INVALID_SOCKET) {
        shutdown(impl_->sock, SD_BOTH);
        closesocket(impl_->sock);
        impl_->sock = INVALID_SOCKET;
    }
    if (impl_->pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(impl_->pipe);
        impl_->pipe = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&impl_->cs);
}

bool Client::is_connected() const {
    return impl_ && impl_->pipe != INVALID_HANDLE_VALUE;
}

void Client::set_error(const std::wstring& text) { impl_->last_error = text; }

bool Client::connect(int timeout_ms) {
    close();
    ULONGLONG deadline = GetTickCount64() + (timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        HANDLE h = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_BYTE;
            SetNamedPipeHandleState(h, &mode, nullptr, nullptr);
            impl_->pipe = h;
            impl_->last_error.clear();
            return true;
        }
        DWORD e = GetLastError();
        if (e != ERROR_PIPE_BUSY) {
            set_error(e == ERROR_FILE_NOT_FOUND
                          ? L"служба LazeykaTun не запущена (pipe не найден)"
                          : L"не удалось открыть pipe: " + WinErrText(e));
            return false;
        }
        ULONGLONG now = GetTickCount64();
        DWORD remain = now < deadline ? (DWORD)(deadline - now) : 0;
        if (!WaitNamedPipeW(kPipeName, remain)) {
            set_error(L"служба занята другим клиентом или не отвечает");
            return false;
        }
        if (GetTickCount64() > deadline) {
            set_error(L"таймаут подключения к службе");
            return false;
        }
    }
}

bool Client::ping(std::wstring* error, int timeout_ms) {
    if (!is_connected()) {
        if (error) *error = L"нет подключения к службе";
        return false;
    }
    uint8_t nonce[8];
    uint64_t t = GetTickCount64();
    std::memcpy(nonce, &t, sizeof(t));
    EnterCriticalSection(&impl_->cs);
    bool sent = SendFrame(impl_->pipe, nullptr, kFramePing, nonce, sizeof(nonce));
    LeaveCriticalSection(&impl_->cs);
    if (!sent) {
        if (error) *error = L"не удалось отправить PING";
        return false;
    }
    ULONGLONG deadline = GetTickCount64() + (timeout_ms > 0 ? timeout_ms : 5000);
    for (;;) {
        ULONGLONG now = GetTickCount64();
        DWORD remain = now < deadline ? (DWORD)(deadline - now) : 0;
        if (!remain && now >= deadline) {
            if (error) *error = L"служба не ответила на PING";
            return false;
        }
        uint8_t type = 0;
        std::vector<uint8_t> payload;
        if (!ReadFrameTimeout(impl_->pipe, remain, &type, &payload)) {
            if (error) *error = L"служба закрыла соединение (PING)";
            return false;
        }
        if (type == kFramePong) return true;
        if (type == kFramePing) {
            EnterCriticalSection(&impl_->cs);
            SendFrame(impl_->pipe, nullptr, kFramePong, payload.data(),
                      payload.size());
            LeaveCriticalSection(&impl_->cs);
        }
    }
}

bool Client::bypass_ipv4(uint32_t ip_be, bool on, std::wstring* error,
                        int timeout_ms) {
    if (!is_connected()) {
        if (error) *error = L"нет подключения к службе";
        return false;
    }
    uint8_t req[5] = {(uint8_t)(on ? 1 : 0), 0, 0, 0, 0};
    std::memcpy(req + 1, &ip_be, 4);
    // Отправка — под тем же мьютексом, что и остальные команды. Ждём ответ
    // уже без него, как в ping: иначе блокирующее чтение до 2 с держало бы
    // мьютекс, и поток пакетов встал бы вместе с ним.
    EnterCriticalSection(&impl_->cs);
    bool sent = SendFrame(impl_->pipe, nullptr, kFrameBypass, req, sizeof(req));
    LeaveCriticalSection(&impl_->cs);
    if (!sent) {
        if (error) *error = L"не удалось отправить запрос обхода";
        return false;
    }
    ULONGLONG deadline = GetTickCount64() + (timeout_ms > 0 ? timeout_ms : 2000);
    bool ok = false;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        DWORD remain = now < deadline ? (DWORD)(deadline - now) : 0;
        if (!remain) {
            if (error) *error = L"служба не ответила на запрос обхода";
            break;
        }
        uint8_t type = 0;
        std::vector<uint8_t> resp;
        if (!ReadFrameTimeout(impl_->pipe, remain, &type, &resp)) {
            if (error) *error = L"служба закрыла соединение (обход)";
            break;
        }
        if (type == kFrameBypassAck && resp.size() >= 4) {
            // Порт/статус/пинг в этот момент по pipe не приходят: ответ на
            // обход — единственный, чего мы ждём. Чужой кадр пропускаем.
            ok = resp[0] == 0;
            if (!ok && error) *error = L"служба не смогла изменить маршрут";
            break;
        }
    }
    return ok;
}

bool Client::start(const std::vector<std::wstring>& server_ipv4,
                   std::wstring* error, int timeout_ms) {
    if (!is_connected()) {
        if (error) *error = L"нет подключения к службе";
        return false;
    }
    std::vector<uint32_t> ips;
    for (const auto& s : server_ipv4) {
        uint32_t ip = 0;
        if (!ParseIpv4(s, &ip)) {
            if (error) *error = L"некорректный IPv4-адрес сервера: " + s;
            return false;
        }
        ips.push_back(ip);
    }
    if (ips.empty() || ips.size() > kMaxServerIps) {
        if (error) *error = L"нужен список из 1..32 IPv4 адресов серверов";
        return false;
    }
    std::vector<uint8_t> payload = BuildStartPayload(ips);
    EnterCriticalSection(&impl_->cs);
    bool sent = SendFrame(impl_->pipe, nullptr, kFrameStart, payload.data(),
                          (unsigned long)payload.size());
    LeaveCriticalSection(&impl_->cs);
    if (!sent) {
        if (error) *error = L"не удалось отправить START";
        return false;
    }
    ULONGLONG deadline = GetTickCount64() + (timeout_ms > 0 ? timeout_ms : 120000);
    uint16_t packetPort = 0;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        DWORD remain = now < deadline ? (DWORD)(deadline - now) : 0;
        if (!remain && now >= deadline) {
            if (error) *error = L"таймаут ожидания ответа службы на START";
            return false;
        }
        uint8_t type = 0;
        std::vector<uint8_t> resp;
        if (!ReadFrameTimeout(impl_->pipe, remain, &type, &resp)) {
            if (error) *error = L"служба закрыла соединение при START";
            return false;
        }
        if (type == kFrameStatus) {
            uint8_t code = 1;
            std::wstring text;
            ParseStatusFrame(resp, &code, &text);
            if (code != 0) {
                if (error) *error = text.empty() ? L"служба отказала в START" : text;
                return false;
            }
            break;
        }
        if (type == kFramePort) {
            // Служба сообщает порт TCP-канала пакетов до STATUS.
            uint16_t p = 0;
            if (ParsePortPayload(resp, &p)) packetPort = p;
            continue;
        }
        if (type == kFramePing) {
            EnterCriticalSection(&impl_->cs);
            SendFrame(impl_->pipe, nullptr, kFramePong, resp.data(), resp.size());
            LeaveCriticalSection(&impl_->cs);
        }
        if (type == kFramePacket) continue;
    }
    if (packetPort == 0) {
        if (error) *error = L"служба не сообщила порт канала пакетов";
        return false;
    }
    if (!EnsureWinsock()) {
        if (error) *error = L"не удалось инициализировать Winsock";
        return false;
    }
    std::wstring cerr;
    SOCKET s = ConnectPacketChannel(packetPort, 5000, &cerr);
    if (s == INVALID_SOCKET) {
        if (error) *error = L"канал пакетов: " + cerr;
        return false;
    }
    impl_->packet_port = packetPort;
    impl_->sock = s;
    impl_->last_error.clear();
    return true;
}

bool Client::stop(std::wstring* error, int timeout_ms) {
    if (!is_connected()) {
        if (error) *error = L"нет подключения к службе";
        return false;
    }
    EnterCriticalSection(&impl_->cs);
    bool sent = SendFrame(impl_->pipe, nullptr, kFrameStop, nullptr, 0);
    LeaveCriticalSection(&impl_->cs);
    if (!sent) {
        if (error) *error = L"не удалось отправить STOP";
        return false;
    }
    ULONGLONG deadline = GetTickCount64() + (timeout_ms > 0 ? timeout_ms : 15000);
    for (;;) {
        ULONGLONG now = GetTickCount64();
        DWORD remain = now < deadline ? (DWORD)(deadline - now) : 0;
        if (!remain && now >= deadline) {
            // Служба могла уже закрыть pipe — считаем, что остановлено.
            return true;
        }
        uint8_t type = 0;
        std::vector<uint8_t> resp;
        if (!ReadFrameTimeout(impl_->pipe, remain, &type, &resp)) return true;
        if (type == kFrameStatus) {
            uint8_t code = 1;
            std::wstring text;
            ParseStatusFrame(resp, &code, &text);
            if (code != 0) {
                if (error) *error = text.empty() ? L"служба отказала в STOP" : text;
                return false;
            }
            return true;
        }
        if (type == kFramePing) {
            EnterCriticalSection(&impl_->cs);
            SendFrame(impl_->pipe, nullptr, kFramePong, resp.data(), resp.size());
            LeaveCriticalSection(&impl_->cs);
        }
    }
}

bool Client::send_packet(const void* data, size_t len) {
    if (!impl_ || !data || len < 20 || len > kMaxFramePayload) return false;
    EnterCriticalSection(&impl_->cs);
    SOCKET s = impl_->sock;
    bool ok = s != INVALID_SOCKET &&
              SendFrameSocket(s, nullptr, kFramePacket, data, len);
    if (!ok) impl_->last_error = L"соединение со службой разорвано";
    LeaveCriticalSection(&impl_->cs);
    return ok;
}

bool Client::receive_packet(std::vector<uint8_t>* out, int timeout_ms) {
    if (!impl_ || !out) return false;
    SOCKET s = impl_->sock;
    if (s == INVALID_SOCKET) {
        impl_->last_error = L"соединение со службой разорвано";
        return false;
    }
    const uint32_t budget =
        timeout_ms > 0 ? (uint32_t)timeout_ms : 1;
    for (;;) {
        uint8_t type = 0;
        std::vector<uint8_t> payload;
        FrameReadStatus r = ReadFrameTimeoutSocket(s, budget, &type, &payload);
        if (r == kReadTimeout) {
            impl_->last_error = L"таймаут ожидания пакета";
            return false;
        }
        if (r == kReadClosed) {
            // Канал разорван: сообщаем вызывающему ровно тот же текст, что и
            // раньше при разрыве pipe, — клиент по нему гасит TUN.
            impl_->last_error = L"соединение со службой разорвано";
            EnterCriticalSection(&impl_->cs);
            if (impl_->sock == s) {
                shutdown(s, SD_BOTH);
                closesocket(s);
                impl_->sock = INVALID_SOCKET;
            }
            LeaveCriticalSection(&impl_->cs);
            return false;
        }
        if (type == kFramePacket) {
            *out = std::move(payload);
            return true;
        }
        if (type == kFramePing) {
            EnterCriticalSection(&impl_->cs);
            if (impl_->sock == s)
                SendFrameSocket(s, nullptr, kFramePong, payload.data(),
                                payload.size());
            LeaveCriticalSection(&impl_->cs);
        }
        // Прочие кадры в канале пакетов не идут — просто пропускаем.
    }
}

const std::wstring& Client::last_error() const { return impl_->last_error; }

// ===========================================================================
//  Публичные функции установки/службы (вызываются из myproxy.exe)
// ===========================================================================

bool QueryStatus(Status* out) { return QueryStatusInternal(out); }

bool InstallHelper(std::wstring* error) {
    int rc = RelaunchElevated(L"--install", true);
    if (rc == kExitOk) return true;
    if (error) *error = (rc == kExitCancelled) ? L"установка отменена пользователем"
                                               : L"установка завершилась с ошибкой";
    return false;
}

bool UninstallHelper(std::wstring* error) {
    int rc = RelaunchElevated(L"--uninstall", true);
    if (rc == kExitOk) return true;
    if (error) *error = (rc == kExitCancelled) ? L"удаление отменено пользователем"
                                               : L"удаление завершилось с ошибкой";
    return false;
}

bool StartHelperService(std::wstring* error) {
    if (StartServiceAndWait(30000, nullptr)) return true;
    int rc = RelaunchElevated(L"--start", true);
    if (rc == kExitOk) return true;
    if (error)
        *error = (rc == kExitCancelled) ? L"запуск службы отменён пользователем"
                                        : L"не удалось запустить службу";
    return false;
}

bool StopHelperService(std::wstring* error) {
    if (StopServiceAndWait(90000, nullptr)) return true;
    int rc = RelaunchElevated(L"--stop-service", true);
    if (rc == kExitOk) return true;
    if (error)
        *error = (rc == kExitCancelled) ? L"остановка отменена пользователем"
                                        : L"не удалось остановить службу";
    return false;
}

bool RestoreNetworkElevated(std::wstring* error) {
    int rc = RelaunchElevated(L"--restore", true);
    if (rc == kExitOk) return true;
    if (error)
        *error = (rc == kExitCancelled) ? L"восстановление отменено пользователем"
                                        : L"восстановление сети не удалось";
    return false;
}

// Внутренняя точка входа CLI (реализация в анонимном namespace выше).
int RunCli(const std::vector<std::wstring>& args) { return Dispatch(args); }

}  // namespace lazeyka_tun

// ===========================================================================
//  Точка входа
// ===========================================================================

int main() {
    try {
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (!argv) return 1;
        std::vector<std::wstring> args;
        for (int i = 0; i < argc; i++) args.emplace_back(argv[i]);
        LocalFree(argv);
        return lazeyka_tun::RunCli(args);
    } catch (...) {
        // Сюда попадать не должны: логика на кодах возврата. Но падать в
        // службе нельзя — SCM перезапустит, а сеть восстановит следующий старт.
        return 1;
    }
}
