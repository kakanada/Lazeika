#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct sqlite3;

namespace mpx {

struct SlotRow {
    int64_t id = 0;
    int64_t client_id = 0;
    std::string public_id;
    std::vector<uint8_t> secret;
};

struct ClientRow {
    int64_t id = 0;
    std::string username;
    std::string note;
};

class Store {
public:
    bool open(const std::string& path);
    std::string get(const std::string& k, const std::string& def = "") const;
    void set(const std::string& k, const std::string& v);
    bool check_admin(const std::string& password) const;
    void set_admin_password(const std::string& password);
    bool check_client(const std::string& user, const std::string& password, ClientRow& out) const;
    ClientRow client_by_name(const std::string& user) const;
    std::vector<ClientRow> clients() const;
    std::vector<SlotRow> slots_for(int64_t client_id) const;
    SlotRow slot_by_public(const std::string& pub) const;
    ClientRow create_client(const std::string& user, const std::string& password, const std::string& note);
    std::vector<SlotRow> add_slots(int64_t client_id, int n);
    bool delete_client(int64_t client_id);
    bool delete_slot(const std::string& public_id);

private:
    sqlite3* db_ = nullptr;
};

std::string sha256_hex(const std::string& s);

}  // namespace mpx
