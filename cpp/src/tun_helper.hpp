#pragma once
// Фундамент TUN-режима Windows-клиента «Лазейки».
//
// Здесь: константы протокола named pipe, клиентский API для пользовательской
// части (myproxy.exe) и запрос состояния. Реализация — cpp/src/tun_helper.cpp,
// отдельный exe myproxy-tun.exe (собственная точка входа, без Qt).
//
// Устройство (подробно — в шапке tun_helper.cpp):
//   * myproxy-tun.exe --install   — установка службы (UAC), копирование
//     exe+dll в %ProgramFiles%\Lazeyka, регистрация деинсталляции;
//   * myproxy-tun.exe --service   — точка входа Windows-службы LazeykaTun;
//   * myproxy-tun.exe --status    — состояние без прав администратора;
//   * myproxy-tun.exe --uninstall — откат сети, удаление службы и файлов.
//
// Протокол обмена. Кадр одинаковый на обоих транспортах:
//   кадр = [type: u8] [len: u32 little-endian] [payload: len байт]
//
// 1. Named pipe \\.\pipe\lazeyka-tun (команды и состояние, байтовый режим):
//   type=2 START   — клиент -> служба: u16 count (LE) + count * u32 IPv4 (BE);
//   type=3 STOP    — клиент -> служба: остановить режим, служба откатывает сеть;
//   type=4 PING    — клиент -> служба, служба отвечает PONG с тем же payload;
//   type=5 STATUS  — служба -> клиент: u8 код (0 = успех, иначе ошибка) +
//                    UTF-8 текст (может быть пустым);
//   type=6 PONG    — служба -> клиент: эхо payload из PING;
//   type=10 PORT   — служба -> клиент на START, до STATUS: u16 LE — порт
//                    канала пакетов на 127.0.0.1 (0 не бывает).
//
// 2. Канал пакетов — отдельный TCP на 127.0.0.1:port (служба слушает
//    ephemeral-порт, принимает одно соединение; сервер не сообщает его
//    никуда, кроме кадра PORT):
//   type=1 PACKET  — IP-пакет (IPv4/IPv6 как есть, 20..65535 байт), в обе стороны;
//   type=4 PING    — в обе стороны, отвечается PONG с тем же payload;
//   type=6 PONG    — эхо payload из PING.
// Пакеты в общий pipe больше не пишутся: pipe остаётся только для команд и
// статуса. Служба держит одновременно одного клиента. Пакеты внутри службы —
// только транспорт: TCP/IP-стек живёт в клиенте, не здесь.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lazeyka_tun {

// Версия протокола pipe (поля version на проводе пока нет: на этапе фундамента
// протокол минимален). Ломающие изменения кадров должны поднимать это число,
// а служба и клиент — проверять совместимость при подключении (TODO вместе с
// первым полем версии в START/STATUS).
constexpr uint32_t kProtocolVersion = 2;  // 2: канал пакетов — TCP + кадр PORT

// ---- имена и пути -------------------------------------------------------
constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\lazeyka-tun";
constexpr wchar_t kServiceName[] = L"LazeykaTun";
constexpr wchar_t kServiceDisplayName[] = L"Lazeyka TUN helper";
constexpr wchar_t kHelperExeName[] = L"myproxy-tun.exe";
constexpr wchar_t kAppDataDirName[] = L"Lazeyka";
constexpr wchar_t kInstallDirName[] = L"Lazeyka";
constexpr wchar_t kHelperVersion[] = L"0.1.0";

// Параметры адаптера и сети (этап «фундамент»).
constexpr wchar_t kTunnelType[] = L"Lazeyka";
constexpr wchar_t kTunIp[] = L"10.77.0.2";       // /24, шлюз 10.77.0.1
constexpr int kTunPrefixLength = 24;
constexpr wchar_t kDnsIp[] = L"10.77.0.1";       // виртуальный DNS цепочки
constexpr wchar_t kTunGateway[] = L"10.77.0.1";  // шлюз для маршрутов 0/1+128/1
// MAC шлюза. Wintun — Ethernet-подобный адаптер, но на ARP не отвечает
// (userspace-стек получает уже чистые IP-пакеты). Поэтому для шлюза служба
// прописывает статическую запись соседа, и Windows не шлёт ARP в пустоту.
constexpr wchar_t kTunGatewayMac[] = L"02-00-00-00-00-01";
constexpr uint32_t kTunMtu = 1280;
constexpr uint32_t kTunRouteMetric = 1;  // метрика 0/1 и 128/1
// Имя TUN-адаптера: первый свободный "Ethernet N" (N = 2..99). Windows по
// умолчанию занимает "Ethernet", поэтому начинаем с "Ethernet 2".
constexpr wchar_t kTunAliasPrefix[] = L"Ethernet ";
constexpr int kTunAliasFirst = 2;
constexpr int kTunAliasLast = 99;

// ---- кадры pipe ---------------------------------------------------------
enum FrameType : uint8_t {
    kFramePacket = 1,
    kFrameStart = 2,
    kFrameStop = 3,
    kFramePing = 4,
    kFrameStatus = 5,
    kFramePong = 6,
    // Порт TCP-канала пакетов (служба -> клиент перед STATUS на START),
    // payload — u16 little-endian.
    kFramePort = 10,
    // Выборочная маршрутизация: клиент просит пустить адрес мимо туннеля.
    // payload — 1 байт действия (1 — добавить /32 через физический шлюз,
    // 0 — снять) и 4 байта IPv4 в сетевом порядке. Служба отвечает
    // kFrameBypassAck тем же адресом.
    kFrameBypass = 11,
    // Ответ на kFrameBypass: 1 байт кода (0 — сделано, 1 — не вышло) и 4 байта
    // IPv4. Клиент ждёт его синхронно: пока /32 нет, обычный сокет попал бы
    // обратно в TUN.
    kFrameBypassAck = 12,
};

constexpr size_t kFrameHeaderSize = 5;
constexpr size_t kMaxFramePayload = 65535;     // предел IP-пакета (64 КБ)
constexpr size_t kMaxServerIps = 32;

// ---- коды возврата CLI --------------------------------------------------
enum ExitCode : int {
    kExitOk = 0,
    kExitError = 1,
    kExitNotInstalled = 2,
    kExitServiceStopped = 3,
    kExitNeedsRecovery = 4,
    kExitCancelled = 5,
};

// ---- состояние службы (для --status и пользовательского клиента) --------
struct Status {
    bool installed = false;       // служба зарегистрирована в SCM
    bool access_denied = false;   // служба есть, но нет прав прочитать статус
    bool running = false;         // SERVICE_RUNNING
    bool stop_pending = false;
    bool dirty = false;           // есть «грязный флаг», сеть могла остаться
    bool backup_present = false;  // есть снимок сети
    bool tun_adapter_present = false;
    bool tunnel_active = false;   // служба сообщает, что TUN-режим включён
    bool admin = false;           // процесс запущен с правами администратора

    uint32_t service_state = 0;         // SERVICE_*_STATE
    std::wstring service_state_text;    // по-русски
    std::wstring tun_adapter_name;      // "Ethernet 2" и т. п.
    std::wstring server_ips;            // список IP серверов через запятую
    std::wstring since;                 // когда включён режим (ISO 8601)
    std::wstring message;               // подробности/предупреждения
};

// Запросить состояние без прав администратора. Файлы и SCM читаются
// read-only; ничего не меняет.
bool QueryStatus(Status* out);

// ---- клиентский API (для myproxy.exe) ------------------------------------
//
// connect() открывает pipe команд; start() включает TUN, получает по pipe
// кадр PORT и сам подключается к TCP-каналу пакетов на 127.0.0.1:port
// (таймаут 5 с). После start() receive_packet()/send_packet() работают уже с
// TCP-каналом, а stop()/ping() — по-прежнему по pipe.
//
// Пример:
//     lazeyka_tun::Client c;
//     if (!c.connect()) fail();
//     if (!c.start({L"185.164.163.90", L"45.83.26.150"}, &err)) fail();
//     // ... receive_packet()/send_packet() в рабочих потоках ...
//     c.stop();
class Client {
public:
    Client();
    ~Client();
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    // Подключение к службе. Служба должна быть запущена (auto-start).
    bool connect(int timeout_ms = 5000);
    bool is_connected() const;
    void close();

    // Включить TUN-режим: служба создаёт адаптер, маршруты 0/1+128/1 и DNS,
    // прописывает /32 до серверов. Возвращает false и текст ошибки, если
    // служба не смогла (сеть при этом уже откатывается службой).
    bool start(const std::vector<std::wstring>& server_ipv4,
               std::wstring* error = nullptr, int timeout_ms = 120000);
    bool stop(std::wstring* error = nullptr, int timeout_ms = 15000);
    bool ping(std::wstring* error = nullptr, int timeout_ms = 5000);

    // Транспорт IP-пакетов (уже по TCP-каналу, кадры те же). send_packet
    // можно звать из одного потока, receive_packet — из одного другого. При
    // разрыве канала receive_packet возвращает false и last_error ==
    // "соединение со службой разорвано".
    bool send_packet(const void* data, size_t len);
    bool receive_packet(std::vector<uint8_t>* out, int timeout_ms);

    // Пустить адрес мимо туннеля: добавить (on=true) или снять /32 через
    // физический шлюз. Нужно выборочной маршрутизации: поток, не прошедший
    // правила, клиент ведёт обычным сокетом, и его пакеты должны уходить мимо
    // TUN. Вызов синхронный (ждёт BypassAck) и только во время сеанса: без
    // маршрута сокет попал бы в TUN и зациклился. Длительность — единицы
    // миллисекунд, бюджет по умолчанию 2 с.
    bool bypass_ipv4(uint32_t ip_be, bool on, std::wstring* error = nullptr,
                     int timeout_ms = 2000);

    const std::wstring& last_error() const;

private:
    void set_error(const std::wstring& text);

    struct Impl;
    Impl* impl_;
};

// ---- установка/служба через UAC (для пользовательской части) ------------
// Каждая функция при необходимости запускает myproxy-tun.exe с runas и ждёт
// завершения. Возвращают true, если команда завершилась успешно.
bool InstallHelper(std::wstring* error);
bool UninstallHelper(std::wstring* error);
bool StartHelperService(std::wstring* error);   // запуск службы (UAC)
bool StopHelperService(std::wstring* error);
bool RestoreNetworkElevated(std::wstring* error);  // аварийный откат сети

}  // namespace lazeyka_tun
