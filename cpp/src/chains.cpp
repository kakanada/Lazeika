#include "chains.hpp"

#include "crypto.hpp"
#include "json.hpp"

#include <QMutexLocker>
#include <QString>

#include <array>
#include <cstring>
#include <ctime>
#include <string>
#include <utility>

namespace mpx {

std::string make_auth(const uint8_t sec[32], const std::string& slot,
                      const std::array<uint8_t, 16>& chain, int hop) {
    const J blob = jobj({{"chain_id", jstr(b64_encode(chain.data(), 16, true))},
                         {"hop_index", jnum(hop)},
                         {"ts", jnum((int64_t)std::time(nullptr))},
                         {"nonce", jstr(b64_encode(random_bytes(12).data(), 12, true))},
                         {"slot", jstr(slot)}});
    const std::string plain = blob.dump();
    const Bytes key = hkdf_sha3(sec, 32, "auth");
    uint8_t k[32];
    std::memcpy(k, key.data(), 32);
    const Bytes ct = seal(k, chain.data(), 16, (const uint8_t*)plain.data(), plain.size());
    return slot + "." + b64_encode(ct.data(), ct.size(), false);
}

bool open_auth(const uint8_t sec[32], const std::array<uint8_t, 16>& chain,
               const std::string& b64, std::string& slot_out) {
    const Bytes raw = b64_decode(b64);
    const Bytes key = hkdf_sha3(sec, 32, "auth");
    uint8_t k[32];
    std::memcpy(k, key.data(), 32);
    const Bytes plain = open_aead(k, chain.data(), 16, raw.data(), raw.size());
    if (plain.empty()) return false;
    bool ok = false;
    const J j = J::parse(std::string(plain.begin(), plain.end()), &ok);
    if (!ok) return false;
    const int64_t ts = j.num("ts");
    const int64_t now = (int64_t)std::time(nullptr);
    if (std::llabs(now - ts) > 120) return false;
    slot_out = j.str("slot");
    return true;
}

std::string wrap_session(const uint8_t sec[32], const std::array<uint8_t, 16>& chain,
                         const Bytes& sess) {
    const Bytes key = hkdf_sha3(sec, 32, "sess:" + hex_encode(chain.data(), 16));
    uint8_t k[32];
    std::memcpy(k, key.data(), 32);
    const Bytes ct = seal(k, chain.data(), 16, sess.data(), sess.size());
    return b64_encode(ct.data(), ct.size(), false);
}

// Эффективное имя: принудительное переименование админом сильнее имени от
// пользователя, а если не задано ничего — «Слот N» по порядку у клиента.
std::string slot_name(const SlotRow& s, int index) {
    const std::string admin = one_line(trim(s.name_admin_override));
    if (!admin.empty()) return admin;
    const std::string user = one_line(trim(s.name_user));
    if (!user.empty()) return user;
    return "Слот " + std::to_string(index + 1);
}

QHash<QString, SlotIndexEntry> slot_index() {
    QHash<QString, SlotIndexEntry> out;
    for (const auto& c : G->store.clients()) {
        const auto slot_rows = G->store.slots_for(c.id);
        for (size_t i = 0; i < slot_rows.size(); i++) {
            SlotIndexEntry e;
            e.slot = slot_rows[i];
            e.username = c.username;
            e.index = (int)i;
            out.insert(QString::fromStdString(slot_rows[i].public_id), std::move(e));
        }
    }
    return out;
}

// Один элемент цепочки для админки. Кроме прежних полей отдаём имя
// подключения, клиента, публичный IP клиента и гео — из этого мобильная
// админка рисует общую карту и точку выбранного подключения.
// Вызывается под G->mu (читает живое состояние слотов и кэш гео).
void chain_json_fields(JsonBuf& o, const App::Chain& ch, const std::string& id,
                       const QHash<QString, SlotIndexEntry>& idx,
                       const std::map<std::string, App::GeoFix>& geo,
                       const std::map<std::string, App::SlotLive>& live) {
    o << "{\"id\":" << jstr(id) << ",\"exit\":" << ch.exit << ",\"degraded\":" << ch.degraded
      << ",\"profile\":" << jstr(ch.profile) << ",\"next\":" << jstr(ch.next)
      << ",\"slot\":" << jstr(ch.slot) << ",\"up_bytes\":" << ch.up_bytes
      << ",\"down_bytes\":" << ch.down_bytes << ",\"up_bps\":" << ch.up_bps
      << ",\"down_bps\":" << ch.down_bps;
    std::string label, admin_label, name = ch.slot, client;
    const auto si = idx.find(QString::fromStdString(ch.slot));
    if (si != idx.end()) {
        label = si->slot.name_user;
        admin_label = si->slot.name_admin_override;
        name = slot_name(si->slot, si->index);
        client = si->username;
    }
    o << ",\"label\":" << jstr(label) << ",\"admin_label\":" << jstr(admin_label)
      << ",\"name\":" << jstr(name) << ",\"client\":" << jstr(client);
    std::string ip;
    const auto li = live.find(ch.slot);
    if (li != live.end()) ip = li->second.ip;
    o << ",\"ip\":" << jstr(ip);
    if (!ip.empty()) {
        const auto gi = geo.find(ip);
        if (gi != geo.end() && gi->second.ready) {
            o << ",\"lat\":" << gi->second.lat << ",\"lon\":" << gi->second.lon
              << ",\"place\":" << jstr(gi->second.place) << ",\"city\":" << jstr(gi->second.city)
              << ",\"country\":" << jstr(gi->second.country);
        }
    }
    o << '}';
}

void remember_chain(App::Chain& ch) {
    ch.seen = std::chrono::steady_clock::now();
    const std::string id = hex_encode(ch.id.data(), 16);
    QMutexLocker lock(&G->mu);
    auto it = G->chains.find(id);
    if (it != G->chains.end()) {
        ch.up_bytes = it->second.up_bytes;
        ch.down_bytes = it->second.down_bytes;
        ch.snap_up = it->second.snap_up;
        ch.snap_down = it->second.snap_down;
        ch.up_bps = it->second.up_bps;
        ch.down_bps = it->second.down_bps;
    }
    G->chains[id] = ch;
}

void note_traffic(const std::string& id, uint64_t up, uint64_t down) {
    if (!up && !down) return;
    QMutexLocker lock(&G->mu);
    auto it = G->chains.find(id);
    std::string slot;
    if (it != G->chains.end()) {
        it->second.up_bytes += up;
        it->second.down_bytes += down;
        slot = it->second.slot;
    }
    G->total_up += up;
    G->total_down += down;
    if (!slot.empty()) {
        auto& live = G->slots_live[slot];
        live.up += up;
        live.down += down;
        live.ever = true;
        live.last_unix = (int64_t)std::time(nullptr);
    }
}

void sample_rates() {
    const auto now = std::chrono::steady_clock::now();
    QMutexLocker lock(&G->mu);
    double dt = 1;
    if (G->rate_at.time_since_epoch().count() != 0)
        dt = std::chrono::duration<double>(now - G->rate_at).count();
    if (dt < 0.2) dt = 0.2;
    auto spd = [&](uint64_t cur, uint64_t prev) {
        double v = double(cur - prev) / dt;
        if (v < 0) v = 0;
        return (uint64_t)(v + 0.5);
    };
    G->up_bps = spd(G->total_up, G->snap_up);
    G->down_bps = spd(G->total_down, G->snap_down);
    G->snap_up = G->total_up;
    G->snap_down = G->total_down;
    G->rate_at = now;
    for (auto& kv : G->chains) {
        auto& c = kv.second;
        c.up_bps = spd(c.up_bytes, c.snap_up);
        c.down_bps = spd(c.down_bytes, c.snap_down);
        c.snap_up = c.up_bytes;
        c.snap_down = c.down_bytes;
    }
    G->series.push_back({G->up_bps, G->down_bps});
    while (G->series.size() > 300) G->series.pop_front();
}

}  // namespace mpx
