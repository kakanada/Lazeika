#pragma once
// TAP-Windows6: устройство канального уровня (L2) для TUN-режима «Лазейки».
//
// Зачем. Прежний драйвер Wintun — это NdisMediumIP: у адаптера нет MAC, тип
// среды «IP», и оболочка Windows не строит для него окно «Состояние». У
// TAP-Windows6 тип среды 802.3, поэтому система видит обычный Ethernet: есть
// MAC, работает окно «Состояние» и его «Сведения». Разбор — docs/журнал/
// tap-driver.md.
//
// Что здесь:
//   Device — открытие уже установленного TAP-устройства, MAC, статус среды,
//            чтение и запись Ethernet-кадров через overlapped I/O;
//   l2*    — разбор и сборка Ethernet-кадров, ответ на ARP.
//
// В отличие от Wintun, TAP не даёт «чистых» IP-пакетов: в каждую сторону идёт
// кадр с 14-байтным заголовком (dst MAC, src MAC, EtherType). Стек TUN-режима
// (tun_stack.cpp, lwIP) живёт в клиенте и работает с IPv4, поэтому канальный
// уровень снимается и надевается здесь, на границе с устройством: клиент
// по-прежнему получает IP-пакеты, а контракт кадров PACKET в
// tun_helper.hpp не меняется.
//
// ARP обязателен: в L2 Windows сначала спрашивает «кто такой 10.77.0.1» и без
// ответа не отправит ни одного пакета. Отвечает служба, а не клиент: клиент
// может перезапускаться (известные падения), а ARP нужен постоянно.

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace lazeyka_tun {
namespace tap {

// IOCTL TAP-Windows (см. tap-windows.h: CTL_CODE(FILE_DEVICE_UNKNOWN=0x22,
// функция, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)).
constexpr uint32_t kIoctlGetMac = 0x00220004;           // функция 1
constexpr uint32_t kIoctlGetVersion = 0x0022000C;       // функция 3
constexpr uint32_t kIoctlSetMediaStatus = 0x00220018;   // функция 6

constexpr uint16_t kEtherTypeIpv4 = 0x0800;
constexpr uint16_t kEtherTypeArp = 0x0806;
constexpr uint16_t kEtherTypeIpv6 = 0x86DD;

constexpr size_t kEtherHeaderLen = 14;
// Кадр TAP: заголовок + полезная нагрузка. MTU адаптера 1500, поэтому 1514;
// запас на случай VLAN-тега (18 байт заголовка).
constexpr size_t kMaxFrameLen = 1600;

// ---------------------------------------------------------------------------
//  Разбор и сборка Ethernet-кадров
// ---------------------------------------------------------------------------

inline bool IsBroadcast(const uint8_t mac[6]) {
    for (int i = 0; i < 6; i++)
        if (mac[i] != 0xFF) return false;
    return true;
}

// Разобрать кадр. Возвращает false, если кадр короче заголовка.
inline bool ParseEther(const uint8_t* frame, size_t len, uint16_t* ethertype,
                       const uint8_t** payload, size_t* payloadLen,
                       const uint8_t** dstMac, const uint8_t** srcMac) {
    if (!frame || len < kEtherHeaderLen) return false;
    if (dstMac) *dstMac = frame;
    if (srcMac) *srcMac = frame + 6;
    if (ethertype)
        *ethertype = (uint16_t)((frame[12] << 8) | frame[13]);
    if (payload) *payload = frame + kEtherHeaderLen;
    if (payloadLen) *payloadLen = len - kEtherHeaderLen;
    return true;
}

// Собрать кадр в out (заголовок + нагрузка).
inline bool BuildEther(const uint8_t dstMac[6], const uint8_t srcMac[6],
                       uint16_t ethertype, const uint8_t* payload,
                       size_t payloadLen, std::vector<uint8_t>* out) {
    if (!out) return false;
    if (payloadLen > kMaxFrameLen - kEtherHeaderLen) return false;
    out->resize(kEtherHeaderLen + payloadLen);
    std::memcpy(out->data(), dstMac, 6);
    std::memcpy(out->data() + 6, srcMac, 6);
    (*out)[12] = (uint8_t)(ethertype >> 8);
    (*out)[13] = (uint8_t)(ethertype & 0xFF);
    if (payloadLen) std::memcpy(out->data() + kEtherHeaderLen, payload, payloadLen);
    return true;
}

// Разобрать ARP. Отдельная структура вместо сырых смещений: в ответе нужны
// все поля запроса.
struct ArpPacket {
    uint16_t htype = 0;
    uint16_t ptype = 0;
    uint8_t hlen = 0;
    uint8_t plen = 0;
    uint16_t oper = 0;  // 1 — запрос, 2 — ответ
    uint8_t sha[6] = {0};
    uint32_t spa = 0;   // в сетевом порядке
    uint8_t tha[6] = {0};
    uint32_t tpa = 0;   // в сетевом порядке
};

constexpr size_t kArpPacketLen = 28;

inline uint16_t ReadBe16(const uint8_t* p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

inline void WriteBe16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

inline bool ParseArp(const uint8_t* p, size_t len, ArpPacket* out) {
    if (!p || !out || len < kArpPacketLen) return false;
    out->htype = ReadBe16(p + 0);
    out->ptype = ReadBe16(p + 2);
    out->hlen = p[4];
    out->plen = p[5];
    out->oper = ReadBe16(p + 6);
    if (out->hlen != 6 || out->plen != 4) return false;
    std::memcpy(out->sha, p + 8, 6);
    std::memcpy(&out->spa, p + 14, 4);
    std::memcpy(out->tha, p + 18, 6);
    std::memcpy(&out->tpa, p + 24, 4);
    return true;
}

// Ответ на ARP-запрос. claimIp — адрес, который мы объявляем своим (в сетевом
// порядке), replyMac — MAC, которым его объявляем.
//
// Зачем это нужно: в L2 система не отправит ни одного IP-пакета, пока не
// получит ответ на «кто имеет адрес шлюза». Ответ шлём только на запросы о
// чужих адресах: на запрос о собственном адресе адаптера отвечать нельзя —
// Windows увидит «конфликт IP-адресов» и выключит интерфейс.
inline bool BuildArpReply(const uint8_t* requestFrame, size_t len,
                          const uint8_t replyMac[6], uint32_t claimIp,
                          std::vector<uint8_t>* out) {
    uint16_t ethertype = 0;
    const uint8_t* payload = nullptr;
    size_t payloadLen = 0;
    if (!ParseEther(requestFrame, len, &ethertype, &payload, &payloadLen,
                    nullptr, nullptr))
        return false;
    if (ethertype != kEtherTypeArp) return false;
    ArpPacket req;
    if (!ParseArp(payload, payloadLen, &req)) return false;
    if (req.oper != 1) return false;  // отвечаем только на запросы

    uint8_t arp[kArpPacketLen] = {0};
    WriteBe16(arp + 0, 1);            // htype: Ethernet
    WriteBe16(arp + 2, kEtherTypeIpv4);  // ptype: IPv4
    arp[4] = 6;                       // hlen
    arp[5] = 4;                       // plen
    WriteBe16(arp + 6, 2);            // oper: reply
    std::memcpy(arp + 8, replyMac, 6);
    std::memcpy(arp + 14, &claimIp, 4);
    std::memcpy(arp + 18, req.sha, 6);
    std::memcpy(arp + 24, &req.spa, 4);

    // Ответ адресуем тому, кто спрашивал.
    return BuildEther(req.sha, replyMac, kEtherTypeArp, arp, sizeof(arp), out);
}

// ---------------------------------------------------------------------------
//  Устройство TAP
// ---------------------------------------------------------------------------

// Одно устройство TAP. Открывается по GUID интерфейса
// (\\.\Global\{GUID}.tap) — тот же GUID, что виден системе как
// NetCfgInstanceId адаптера.
class Device {
public:
    Device() = default;
    ~Device() { Close(); }
    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;

    // Открыть устройство. Нужны права администратора (служба работает от
    // SYSTEM): обычному пользователю драйвер отказывает.
    bool Open(const std::wstring& guid, std::wstring* err) {
        Close();
        path_ = L"\\\\.\\Global\\" + guid + L".tap";
        handle_ = CreateFileW(path_.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                              nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED,
                              nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            handle_ = nullptr;
            if (err)
                *err = L"не удалось открыть TAP-устройство " + path_ +
                       L" (код " + std::to_wstring(e) + L")";
            return false;
        }
        read_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        write_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!read_event_ || !write_event_) {
            if (err) *err = L"не удалось создать события для TAP-устройства";
            Close();
            return false;
        }
        return true;
    }

    void Close() {
        if (handle_) {
            CancelIoEx(handle_, nullptr);
            CloseHandle(handle_);
            handle_ = nullptr;
        }
        if (read_event_) {
            CloseHandle(read_event_);
            read_event_ = nullptr;
        }
        if (write_event_) {
            CloseHandle(write_event_);
            write_event_ = nullptr;
        }
        read_pending_ = false;
    }

    bool IsOpen() const { return handle_ != nullptr; }
    const std::wstring& path() const { return path_; }

    // MAC адаптера. Для TAP это настоящий аппаратный адрес: драйвер сам его
    // придумывает при установке, и его же видит система.
    bool GetMac(uint8_t out[6]) const {
        if (!handle_) return false;
        uint8_t buf[6] = {0};
        DWORD ret = 0;
        if (!DeviceIoControl(handle_, kIoctlGetMac, nullptr, 0, buf, 6, &ret,
                             nullptr))
            return false;
        std::memcpy(out, buf, 6);
        return true;
    }

    // Версия драйвера, например "9.27.0" — только для журнала.
    std::wstring Version() const {
        if (!handle_) return std::wstring();
        uint32_t v[3] = {0, 0, 0};
        DWORD ret = 0;
        if (!DeviceIoControl(handle_, kIoctlGetVersion, nullptr, 0, v, sizeof(v),
                             &ret, nullptr))
            return std::wstring();
        return std::to_wstring(v[0]) + L"." + std::to_wstring(v[1]);
    }

    // Статус среды. Пока он выключен, устройство для системы «отключено»:
    // окно «Состояние» не строится, пакеты не ходят. Включаем сразу после
    // открытия — как это делает клиент OpenVPN.
    bool SetMedia(bool connected) {
        if (!handle_) return false;
        uint32_t state = connected ? 1 : 0;
        uint32_t out = 0;
        DWORD ret = 0;
        return DeviceIoControl(handle_, kIoctlSetMediaStatus, &state,
                               sizeof(state), &out, sizeof(out), &ret,
                               nullptr) != FALSE;
    }

    // Прочитать один кадр. Возвращает: >0 — длина кадра, 0 — истёк таймаут,
    // -1 — устройство закрыто/ошибка или запрошена остановка.
    // buffer должен жить между вызовами: при таймауте чтение остаётся
    // отложенным и продолжается на следующем вызове.
    int ReadFrame(uint8_t* buffer, DWORD capacity, HANDLE stop_event,
                  DWORD timeout_ms) {
        if (!handle_ || !buffer || capacity == 0) return -1;
        if (!read_pending_) {
            ResetEvent(read_event_);
            std::memset(&read_ov_, 0, sizeof(read_ov_));
            read_ov_.hEvent = read_event_;
            if (!ReadFile(handle_, buffer, capacity, nullptr, &read_ov_)) {
                DWORD e = GetLastError();
                if (e != ERROR_IO_PENDING) return -1;
            }
            read_pending_ = true;
        }
        HANDLE waits[2] = {read_event_, stop_event};
        const DWORD count = stop_event ? 2 : 1;
        DWORD w = WaitForMultipleObjects(count, waits, FALSE, timeout_ms);
        if (w == WAIT_OBJECT_0) {
            DWORD got = 0;
            if (!GetOverlappedResult(handle_, &read_ov_, &got, FALSE)) {
                read_pending_ = false;
                return -1;
            }
            read_pending_ = false;
            return (int)got;
        }
        if (stop_event && w == WAIT_OBJECT_0 + 1) {
            // Остановка: отменяем отложенное чтение, иначе CloseHandle
            // зависнет на незавершённой операции.
            CancelIoEx(handle_, &read_ov_);
            DWORD got = 0;
            GetOverlappedResult(handle_, &read_ov_, &got, TRUE);
            read_pending_ = false;
            return -1;
        }
        return 0;  // таймаут — чтение осталось отложенным
    }

    // Записать кадр целиком. Запись синхронная по смыслу: ждём её завершения,
    // но через overlapped-событие, чтобы не блокировать отмену.
    bool WriteFrame(const uint8_t* data, size_t len, DWORD timeout_ms = 2000) {
        if (!handle_ || !data || len == 0) return false;
        ResetEvent(write_event_);
        OVERLAPPED ov{};
        ov.hEvent = write_event_;
        if (!WriteFile(handle_, data, (DWORD)len, nullptr, &ov)) {
            DWORD e = GetLastError();
            if (e != ERROR_IO_PENDING) return false;
        }
        DWORD w = WaitForSingleObject(write_event_, timeout_ms);
        DWORD done = 0;
        if (w != WAIT_OBJECT_0) {
            CancelIoEx(handle_, &ov);
            return false;
        }
        if (!GetOverlappedResult(handle_, &ov, &done, FALSE)) return false;
        return done == (DWORD)len;
    }

private:
    HANDLE handle_ = nullptr;
    HANDLE read_event_ = nullptr;
    HANDLE write_event_ = nullptr;
    OVERLAPPED read_ov_{};
    bool read_pending_ = false;
    std::wstring path_;
};

}  // namespace tap
}  // namespace lazeyka_tun
