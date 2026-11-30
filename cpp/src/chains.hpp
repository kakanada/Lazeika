#pragma once
// Цепочки: билеты auth, сессионный ключ, учёт трафика, представление для API.
#include "app.hpp"
#include "store.hpp"
#include "util.hpp"

#include <QHash>
#include <QString>

#include <array>
#include <cstdint>
#include <map>
#include <string>

namespace mpx {

// Билет auth: узел проверяет его ключом слота из объявления.
std::string make_auth(const uint8_t sec[32], const std::string& slot,
                      const std::array<uint8_t, 16>& chain, int hop);
bool open_auth(const uint8_t sec[32], const std::array<uint8_t, 16>& chain,
               const std::string& b64, std::string& slot_out);

// Сессионный ключ общий на цепочку; соседу уходит только шифртекст.
std::string wrap_session(const uint8_t sec[32], const std::array<uint8_t, 16>& chain,
                         const Bytes& sess);

void remember_chain(App::Chain& ch);
void note_traffic(const std::string& id, uint64_t up, uint64_t down);
void sample_rates();

// Эффективное имя: принудительное переименование админом сильнее имени от
// пользователя, а если не задано ничего — «Слот N» по порядку у клиента.
std::string slot_name(const SlotRow& s, int index);

// Слоты с владельцем: для цепочек в админке нужны имена и клиент.
struct SlotIndexEntry {
    SlotRow slot;
    std::string username;
    int index = 0;
};
QHash<QString, SlotIndexEntry> slot_index();

// Один элемент цепочки для админки. Кроме прежних полей отдаём имя
// подключения, клиента, публичный IP клиента и гео — из этого мобильная
// админка рисует общую карту и точку выбранного подключения.
// Вызывается под G->mu (читает живое состояние слотов и кэш гео).
void chain_json_fields(JsonBuf& o, const App::Chain& ch, const std::string& id,
                       const QHash<QString, SlotIndexEntry>& idx,
                       const std::map<std::string, App::GeoFix>& geo,
                       const std::map<std::string, App::SlotLive>& live);

}  // namespace mpx
