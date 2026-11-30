#include "portal.hpp"

#include "chains.hpp"
#include "cover.hpp"
#include "sessions.hpp"
#include "store.hpp"
#include "util.hpp"

#include <QByteArray>
#include <QMutexLocker>
#include <QString>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include <qrcodegen.hpp>

namespace mpx {

// QR-код ключа слота в SVG (страницы кабинета и админки).
std::string qr_svg(const std::string& text) {
    const auto qr = qrcodegen::QrCode::encodeText(text.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
    const int n = qr.getSize(), scale = 4, border = 2;
    const int dim = (n + border * 2) * scale;
    QByteArray svg = "<svg xmlns='http://www.w3.org/2000/svg' width='" +
                     QByteArray::number(dim) + "' height='" + QByteArray::number(dim) + "'>";
    svg += "<rect width='100%' height='100%' fill='white'/>";
    for (int y = 0; y < n; y++)
        for (int x = 0; x < n; x++)
            if (qr.getModule(x, y))
                svg += "<rect x='" + QByteArray::number((x + border) * scale) + "' y='" +
                       QByteArray::number((y + border) * scale) + "' width='" +
                       QByteArray::number(scale) + "' height='" + QByteArray::number(scale) +
                       "' fill='black'/>";
    svg += "</svg>";
    return svg.toStdString();
}

namespace {

// Слоты клиента для его кабинета: имя, состояние и трафик по каждому слоту.
// admin_label/admin_note пользователю не отдаются — только эффективное name.
std::string portal_slots_json(const std::vector<SlotRow>& slot_rows) {
    const int64_t now = (int64_t)std::time(nullptr);
    JsonBuf o;
    o << '[';
    for (size_t i = 0; i < slot_rows.size(); i++) {
        if (i) o << ',';
        bool live = false;
        int64_t last = 0;
        uint64_t up = 0, down = 0;
        int chains = 0;
        {
            QMutexLocker lock(&G->mu);
            auto it = G->slots_live.find(slot_rows[i].public_id);
            if (it != G->slots_live.end()) {
                last = it->second.last_unix;
                up = it->second.up;
                down = it->second.down;
                if (it->second.conns > 0) live = true;
            }
            const auto steady = std::chrono::steady_clock::now();
            for (const auto& kv : G->chains) {
                if (kv.second.slot != slot_rows[i].public_id) continue;
                chains++;
                if (steady - kv.second.seen < std::chrono::seconds(120)) live = true;
            }
        }
        std::string state = "ожидает";
        if (live) state = "подключено";
        else if (last > 0 && now - last <= 45) state = "переподключается";
        else if (last > 0) state = "не подключено";
        uint8_t sec[32];
        std::memcpy(sec, slot_rows[i].secret.data(), 32);
        o << "{\"public_id\":" << jstr(slot_rows[i].public_id)
          << ",\"key\":" << jstr(format_key(slot_rows[i].public_id, sec))
          << ",\"label\":" << jstr(slot_rows[i].name_user)
          << ",\"name\":" << jstr(slot_name(slot_rows[i], (int)i)) << ",\"online\":" << live
          << ",\"state\":" << jstr(state) << ",\"up_bytes\":" << up << ",\"down_bytes\":" << down
          << ",\"last_seen\":" << last << ",\"chains\":" << chains << '}';
    }
    o << ']';
    return o.take().toStdString();
}

// Ответ кабинета: всё, что нужно странице и приложению. Заметка админа и
// его переименование сюда не попадают (переименование видно только как name).
std::string portal_session_json(const ClientRow& c) {
    const auto slot_rows = G->store.slots_for(c.id);
    JsonBuf o;
    o << "{\"username\":" << jstr(c.username)
      << ",\"display_name\":" << jstr(G->store.get("display_name", "node"))
      << ",\"server_id\":" << jstr(G->store.get("server_id"))
      << ",\"domains\":" << json_str_list({first_domain()})
      << ",\"public_port\":" << jstr(G->store.get("public_port", G->peer_port))
      << ",\"slots\":" << portal_slots_json(slot_rows) << '}';
    return o.take().toStdString();
}

// Текущий клиент кабинета по cookie. 0 — не авторизован.
ClientRow portal_client(HttpCtx& q) {
    const std::string who = role_of(cookie_token(q.headers));
    if (who.rfind("client:", 0) != 0) return {};
    return G->store.client_by_name(who.substr(7));
}

bool portal_login(HttpCtx& q) {
    const J in = q.json();
    ClientRow c;
    const bool pass_ok = G->store.check_client(in.str("username"), in.str("password"), c);
    const Gate gate = login_gate(pass_ok);
    if (gate == Gate::Banned) {
        G->add_log("warning",
                   "Вход в кабинет заблокирован на 10 минут: слишком много попыток с " +
                       q.client_ip());
        return reply_text(q.out, 429, kBanned, "text/plain; charset=utf-8");
    }
    if (gate != Gate::Ok) {
        G->add_log("warning", "Неудачный вход в кабинет: логин " + in.str("username") + ", " +
                                  q.client_ip());
        return reply_text(q.out, 401, "Неверный логин или пароль", "text/plain; charset=utf-8");
    }
    const std::string tok = hex_encode(random_bytes(16).data(), 16);
    set_session(tok, "client:" + c.username);
    remember_cookie(tok, "client:" + c.username);
    G->add_log("info", "Вход в кабинет: " + c.username + ", " + q.client_ip());
    q.out.extra = cookie_header(tok);
    q.out.body = portal_session_json(c);
    return true;
}

bool portal_session(HttpCtx& q) {
    const ClientRow c = portal_client(q);
    if (c.id == 0) return reply_unauthorized(q.out);
    q.out.body = portal_session_json(c);
    q.out.extra = "Cache-Control: no-cache\r\n";
    return true;
}

// Пользователь задаёт имя своему подключению. Только свои слоты; пустая
// строка возвращает имя по умолчанию («Слот N»).
bool portal_slot_label(HttpCtx& q) {
    const ClientRow c = portal_client(q);
    if (c.id == 0) return reply_unauthorized(q.out);
    const J in = q.json();
    const J* label = in.get("label");
    if (!label || label->type != J::STR) {
        q.out.status = 400;
        q.out.type = "application/json";
        q.out.body = "{\"error\":\"bad label\"}";
        return true;
    }
    const std::string pub = in.str("public_id");
    const std::string name = clean_label(label->s, 32);
    bool own = false;
    for (const auto& sl : G->store.slots_for(c.id)) {
        if (sl.public_id == pub) {
            own = true;
            break;
        }
    }
    if (!own) {
        q.out.status = 404;
        q.out.type = "application/json";
        q.out.body = "{\"error\":\"no such slot\"}";
        return true;
    }
    if (!G->store.set_slot_user_name(pub, name)) {
        q.out.status = 404;
        q.out.type = "application/json";
        q.out.body = "{\"error\":\"no such slot\"}";
        return true;
    }
    JsonBuf o;
    o << "{\"ok\":\"1\",\"label\":" << jstr(name) << '}';
    return reply_json(q.out, o.take().toStdString());
}

bool portal_qr(HttpCtx& q) {
    const ClientRow c = portal_client(q);
    if (c.id == 0) return reply_unauthorized(q.out);
    const auto slot_rows = G->store.slots_for(c.id);
    std::string text;
    std::string want;
    const auto pos = q.path.find("slot=");
    if (pos != std::string::npos) want = q.path.substr(pos + 5);
    for (const auto& sl : slot_rows) {
        if (want.empty() || sl.public_id == want) {
            uint8_t sec[32];
            std::memcpy(sec, sl.secret.data(), 32);
            text = format_key(sl.public_id, sec);
            break;
        }
    }
    if (text.empty()) {
        q.out.status = 404;
        return true;
    }
    q.out.type = "image/svg+xml";
    q.out.body = qr_svg(text);
    q.out.extra = "Cache-Control: no-cache\r\n";
    return true;
}

bool portal_config(HttpCtx& q) {
    const ClientRow c = portal_client(q);
    if (c.id == 0) return reply_unauthorized(q.out);
    const std::string domains = G->store.get("domains");
    JsonBuf dom_json;
    dom_json << '[';
    bool any_dom = false;
    for (const auto& one : split_csv(domains)) {
        if (any_dom) dom_json << ',';
        dom_json << jstr(one);
        any_dom = true;
    }
    if (!any_dom) dom_json << jstr(first_domain());
    dom_json << ']';
    const auto slot_rows = G->store.slots_for(c.id);
    JsonBuf o;
    o << "{\"name\":" << jstr(G->store.get("display_name", "node")) << ",\"servers\":[";
    for (size_t i = 0; i < slot_rows.size(); i++) {
        if (i) o << ',';
        uint8_t sec[32];
        std::memcpy(sec, slot_rows[i].secret.data(), 32);
        o << "{\"server_id\":" << jstr(G->store.get("server_id"))
          << ",\"name\":" << jstr(G->store.get("display_name", "node"))
          << ",\"domains\":" << dom_json.bytes()
          << ",\"port\":" << jstr(G->store.get("public_port", G->peer_port))
          << ",\"ip\":" << jstr(trim(G->store.get("connect_ip")))
          << ",\"slot_public\":" << jstr(slot_rows[i].public_id)
          << ",\"slot_key\":" << jstr(encode_key(sec))
          << ",\"label\":" << jstr(slot_rows[i].name_user)
          << ",\"slot_name\":" << jstr(slot_name(slot_rows[i], (int)i)) << '}';
    }
    o << "]}";
    q.out.extra = "Cache-Control: no-cache\r\n";
    return reply_json(q.out, o.take().toStdString());
}

// Статические страницы: /panel/*, /admin, /portal. Файлы только из web_root,
// без выхода за каталог.
bool portal_static(HttpCtx& q) {
    if (q.path.rfind("/panel/", 0) == 0) {
        const std::string rel = q.path.substr(7);
        if (rel.empty() || rel.find("..") != std::string::npos ||
            rel.find('\\') != std::string::npos) {
            q.out.status = 404;
            return true;
        }
        q.out.type = ctype_for(rel);
        q.out.extra = "Cache-Control: public, max-age=86400\r\n";
        q.out.body = read_file(G->web_root + "/panel/" + rel);
        if (q.out.body.empty()) q.out.status = 404;
        return true;
    }
    if (q.path == "/admin" || q.path == "/admin/") {
        q.out.type = "text/html; charset=utf-8";
        q.out.extra = "Cache-Control: no-cache\r\n";
        q.out.body = read_file(G->web_root + "/panel/admin.html");
        return true;
    }
    if (q.path == "/portal" || q.path == "/portal/") {
        q.out.type = "text/html; charset=utf-8";
        q.out.extra = "Cache-Control: no-cache\r\n";
        q.out.body = read_file(G->web_root + "/panel/portal.html");
        return true;
    }
    return false;
}

}  // namespace

// Обрабатывает /portal/api/*, /admin, /admin/, /portal, /portal/ и /panel/*.
// Возвращает false, если путь не наш.
bool portal_handle(HttpCtx& q) {
    if (portal_static(q)) return true;
    if (q.path == "/portal/api/login" && q.method == "POST") return portal_login(q);
    if (q.path == "/portal/api/session") return portal_session(q);
    if (q.path == "/portal/api/slots/label" && q.method == "POST") return portal_slot_label(q);
    if (q.path.rfind("/portal/api/qr", 0) == 0) return portal_qr(q);
    if (q.path == "/portal/api/config") return portal_config(q);
    return false;
}

}  // namespace mpx
