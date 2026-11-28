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
// Протокол обмена (named pipe \\.\pipe\lazeyka-tun, байтовый режим):
//   кадр = [type: u8] [len: u32 little-endian] [payload: len байт]
//   type=1 PACKET  — IP-пакет (IPv4/IPv6 как есть, 20..65535 байт), в обе стороны;
//   type=2 START   — клиент -> служба: u16 count (LE) + count * u32 IPv4 (BE);
//   type=3 STOP    — клиент -> служба: остановить режим, служба откатывает сеть;
//   type=4 PING    — клиент -> служба, служба отвечает PONG с тем же payload;
//   type=5 STATUS  — служба -> клиент: u8 код (0 = успех, иначе ошибка) +
//                    UTF-8 текст (может быть пустым);
//   type=6 PONG    — служба -> клиент: эхо payload из PING.
// Служба держит одновременно одного клиента. Пакеты внутри службы — только
// транспорт: TCP/IP-стек живёт в клиенте, не здесь.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace lazeyka_tun {

// Версия протокола pipe (поля version на проводе пока нет: на этапе фундамента
// протокол минимален). Ломающие изменения кадров должны поднимать это число,
// а служба и клиент — проверять совместимость при подключении (TODO вместе с
// первым полем версии в START/STATUS).
constexpr uint32_t kProtocolVersion = 1;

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
constexpr wchar_t kTunIp[] = L"10.77.0.2";       // /32, без шлюза
constexpr int kTunPrefixLength = 32;
constexpr wchar_t kDnsIp[] = L"10.77.0.1";       // виртуальный DNS цепочки
constexpr uint32_t kTunMtu = 1280;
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

// ---- клиентский API (для myproxy.exe, будущая интеграция) ---------------
//
// Пример (поток данных будет добавлен на этапе TCP/IP-стека):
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

    // Транспорт IP-пакетов. send_packet можно звать из одного потока,
    // receive_packet — из одного другого.
    bool send_packet(const void* data, size_t len);
    bool receive_packet(std::vector<uint8_t>* out, int timeout_ms);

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
