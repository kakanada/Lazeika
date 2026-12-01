#include "store.hpp"
#include "crypto.hpp"
#include <openssl/evp.h>
#include <sqlite3.h>
#include <ctime>

namespace mpx {

std::string sha256_hex(const std::string& s) {
    Bytes d = sha256((const uint8_t*)s.data(), s.size());
    return hex_encode(d.data(), d.size());
}

bool Store::open(const std::string& path) {
    if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) return false;
    const char* sql =
        "CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);"
        "CREATE TABLE IF NOT EXISTS clients (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,"
        " pass_hash TEXT NOT NULL, pass_salt TEXT NOT NULL, note TEXT, created INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS slots (id INTEGER PRIMARY KEY AUTOINCREMENT, client_id INTEGER NOT NULL,"
        " public_id TEXT UNIQUE NOT NULL, secret BLOB NOT NULL, created INTEGER NOT NULL);";
    if (sqlite3_exec(db_, sql, nullptr, nullptr, nullptr) != SQLITE_OK) return false;
    // Старые базы создавались без имён подключений. Добавляем колонки на
    // месте: данные не теряются, слоты продолжают работать. Если колонка уже
    // есть, ALTER вернёт ошибку — её намеренно не проверяем.
    const char* alters[] = {
        "ALTER TABLE slots ADD COLUMN name_user TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE slots ADD COLUMN name_admin_override TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE slots ADD COLUMN admin_note TEXT NOT NULL DEFAULT ''",
    };
    for (const char* alter : alters) sqlite3_exec(db_, alter, nullptr, nullptr, nullptr);
    return true;
}

std::string Store::get(const std::string& k, const std::string& def) const {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT v FROM settings WHERE k=?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, k.c_str(), -1, SQLITE_TRANSIENT);
    std::string out = def;
    if (sqlite3_step(st) == SQLITE_ROW) out = (const char*)sqlite3_column_text(st, 0);
    sqlite3_finalize(st);
    return out;
}

void Store::set(const std::string& k, const std::string& v) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, k.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, v.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

static std::string pbkdf2_hex(const std::string& password, const std::string& salt_hex) {
    mpx::Bytes salt = mpx::hex_decode(salt_hex);
    uint8_t out[32];
    PKCS5_PBKDF2_HMAC(password.data(), (int)password.size(), salt.data(), (int)salt.size(), 200000, EVP_sha256(), 32, out);
    return mpx::hex_encode(out, 32);
}

bool Store::check_admin(const std::string& password) const {
    std::string hash = get("admin_hash");
    std::string salt = get("admin_salt");
    if (hash.empty() || salt.empty()) return false;
    if (get("admin_kdf") == "pbkdf2-sha256") return pbkdf2_hex(password, salt) == hash;
    return sha256_hex(salt + password) == hash;
}

void Store::set_admin_password(const std::string& password) {
    mpx::Bytes salt = mpx::random_bytes(16);
    std::string salt_hex = mpx::hex_encode(salt.data(), salt.size());
    set("admin_salt", salt_hex);
    set("admin_kdf", "pbkdf2-sha256");
    set("admin_hash", pbkdf2_hex(password, salt_hex));
    // Пароль также храним в восстановимом виде: администратор должен иметь
    // возможность посмотреть его из мобильной админки (осознанный компромисс
    // по требованию владельца; доступ к полю закрыт админ-API-ключом).
    set("admin_password_plain", password);
}

ClientRow Store::client_by_name(const std::string& user) const {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT id,username,note FROM clients WHERE username=?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, user.c_str(), -1, SQLITE_TRANSIENT);
    ClientRow c;
    if (sqlite3_step(st) == SQLITE_ROW) {
        c.id = sqlite3_column_int64(st, 0);
        c.username = (const char*)sqlite3_column_text(st, 1);
        if (sqlite3_column_text(st, 2)) c.note = (const char*)sqlite3_column_text(st, 2);
    }
    sqlite3_finalize(st);
    return c;
}

bool Store::check_client(const std::string& user, const std::string& password, ClientRow& out) const {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT id,username,note,pass_hash,pass_salt FROM clients WHERE username=?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, user.c_str(), -1, SQLITE_TRANSIENT);
    bool ok = false;
    if (sqlite3_step(st) == SQLITE_ROW) {
        std::string hash = (const char*)sqlite3_column_text(st, 3);
        std::string salt = (const char*)sqlite3_column_text(st, 4);
        bool match = hash.rfind("pbkdf2:", 0) == 0 ? pbkdf2_hex(password, salt) == hash.substr(7)
                                                    : sha256_hex(salt + password) == hash;
        if (match) {
            out.id = sqlite3_column_int64(st, 0);
            out.username = (const char*)sqlite3_column_text(st, 1);
            if (sqlite3_column_text(st, 2)) out.note = (const char*)sqlite3_column_text(st, 2);
            ok = true;
        }
    }
    sqlite3_finalize(st);
    return ok;
}

std::vector<ClientRow> Store::clients() const {
    std::vector<ClientRow> out;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT id,username,note FROM clients ORDER BY id", -1, &st, nullptr);
    while (sqlite3_step(st) == SQLITE_ROW) {
        ClientRow c;
        c.id = sqlite3_column_int64(st, 0);
        c.username = (const char*)sqlite3_column_text(st, 1);
        if (sqlite3_column_text(st, 2)) c.note = (const char*)sqlite3_column_text(st, 2);
        out.push_back(c);
    }
    sqlite3_finalize(st);
    return out;
}

std::vector<SlotRow> Store::slots_for(int64_t client_id) const {
    std::vector<SlotRow> out;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT id,client_id,public_id,secret,name_user,name_admin_override,admin_note FROM slots WHERE client_id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, client_id);
    while (sqlite3_step(st) == SQLITE_ROW) {
        SlotRow s;
        s.id = sqlite3_column_int64(st, 0);
        s.client_id = sqlite3_column_int64(st, 1);
        s.public_id = (const char*)sqlite3_column_text(st, 2);
        const void* blob = sqlite3_column_blob(st, 3);
        int n = sqlite3_column_bytes(st, 3);
        if (blob && n > 0) s.secret.assign((const uint8_t*)blob, (const uint8_t*)blob + n);
        if (sqlite3_column_text(st, 4)) s.name_user = (const char*)sqlite3_column_text(st, 4);
        if (sqlite3_column_text(st, 5)) s.name_admin_override = (const char*)sqlite3_column_text(st, 5);
        if (sqlite3_column_text(st, 6)) s.admin_note = (const char*)sqlite3_column_text(st, 6);
        out.push_back(std::move(s));
    }
    sqlite3_finalize(st);
    return out;
}

SlotRow Store::slot_by_public(const std::string& pub) const {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT id,client_id,public_id,secret,name_user,name_admin_override,admin_note FROM slots WHERE public_id=?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, pub.c_str(), -1, SQLITE_TRANSIENT);
    SlotRow s;
    if (sqlite3_step(st) == SQLITE_ROW) {
        s.id = sqlite3_column_int64(st, 0);
        s.client_id = sqlite3_column_int64(st, 1);
        s.public_id = (const char*)sqlite3_column_text(st, 2);
        const void* blob = sqlite3_column_blob(st, 3);
        int n = sqlite3_column_bytes(st, 3);
        if (blob && n > 0) s.secret.assign((const uint8_t*)blob, (const uint8_t*)blob + n);
        if (sqlite3_column_text(st, 4)) s.name_user = (const char*)sqlite3_column_text(st, 4);
        if (sqlite3_column_text(st, 5)) s.name_admin_override = (const char*)sqlite3_column_text(st, 5);
        if (sqlite3_column_text(st, 6)) s.admin_note = (const char*)sqlite3_column_text(st, 6);
    }
    sqlite3_finalize(st);
    return s;
}

ClientRow Store::create_client(const std::string& user, const std::string& password, const std::string& note) {
    Bytes saltb = random_bytes(8);
    std::string salt = hex_encode(saltb.data(), saltb.size());
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "INSERT INTO clients(username,pass_hash,pass_salt,note,created) VALUES(?,?,?,?,?)", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, user.c_str(), -1, SQLITE_TRANSIENT);
    std::string hash = "pbkdf2:" + pbkdf2_hex(password, salt);
    sqlite3_bind_text(st, 2, hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 3, salt.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, note.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 5, (sqlite3_int64)std::time(nullptr));
    sqlite3_step(st);
    sqlite3_finalize(st);
    return client_by_name(user);
}

bool Store::delete_slot(const std::string& public_id) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "DELETE FROM slots WHERE public_id=?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, public_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    int n = sqlite3_changes(db_);
    sqlite3_finalize(st);
    return n > 0;
}

bool Store::delete_client(int64_t client_id) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "DELETE FROM slots WHERE client_id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, client_id);
    sqlite3_step(st);
    sqlite3_finalize(st);
    sqlite3_prepare_v2(db_, "DELETE FROM clients WHERE id=?", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, client_id);
    sqlite3_step(st);
    int n = sqlite3_changes(db_);
    sqlite3_finalize(st);
    return n > 0;
}

std::vector<SlotRow> Store::add_slots(int64_t client_id, int n) {
    std::vector<SlotRow> out;
    for (int i = 0; i < n; i++) {
        Bytes sec = random_bytes(32);
        Bytes idb = random_bytes(6);
        std::string pub = "slt_" + hex_encode(idb.data(), idb.size());
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db_, "INSERT INTO slots(client_id,public_id,secret,created) VALUES(?,?,?,?)", -1, &st, nullptr);
        sqlite3_bind_int64(st, 1, client_id);
        sqlite3_bind_text(st, 2, pub.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 3, sec.data(), (int)sec.size(), SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 4, (sqlite3_int64)std::time(nullptr));
        sqlite3_step(st);
        sqlite3_finalize(st);
        SlotRow s;
        s.client_id = client_id;
        s.public_id = pub;
        s.secret = sec;
        out.push_back(std::move(s));
    }
    return out;
}

bool Store::set_slot_user_name(const std::string& public_id, const std::string& name) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE slots SET name_user=? WHERE public_id=?", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, public_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    int n = sqlite3_changes(db_);
    sqlite3_finalize(st);
    return n > 0;
}

bool Store::set_slot_admin(const std::string& public_id, const std::string* admin_name, const std::string* admin_note) {
    if (!admin_name && !admin_note) return false;
    std::string sql = "UPDATE slots SET ";
    if (admin_name) sql += "name_admin_override=?";
    if (admin_name && admin_note) sql += ",";
    if (admin_note) sql += "admin_note=?";
    sql += " WHERE public_id=?";
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr);
    int idx = 1;
    if (admin_name) sqlite3_bind_text(st, idx++, admin_name->c_str(), -1, SQLITE_TRANSIENT);
    if (admin_note) sqlite3_bind_text(st, idx++, admin_note->c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, idx, public_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    int n = sqlite3_changes(db_);
    sqlite3_finalize(st);
    return n > 0;
}

bool Store::set_client_slots_admin(int64_t client_id, const std::string* admin_name, const std::string* admin_note) {
    if (!admin_name && !admin_note) return false;
    std::string sql = "UPDATE slots SET ";
    if (admin_name) sql += "name_admin_override=?";
    if (admin_name && admin_note) sql += ",";
    if (admin_note) sql += "admin_note=?";
    sql += " WHERE client_id=?";
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr);
    int idx = 1;
    if (admin_name) sqlite3_bind_text(st, idx++, admin_name->c_str(), -1, SQLITE_TRANSIENT);
    if (admin_note) sqlite3_bind_text(st, idx++, admin_note->c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, idx, client_id);
    sqlite3_step(st);
    int n = sqlite3_changes(db_);
    sqlite3_finalize(st);
    return n > 0;
}

}  // namespace mpx
