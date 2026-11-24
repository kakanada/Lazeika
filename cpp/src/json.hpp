#pragma once
#include <cctype>
#include <cstdint>
#include <functional>
#include <sstream>
#include <string>
#include <vector>

namespace mpx {

struct J {
    enum Type { NIL, BOOL, NUM, STR, ARR, OBJ } type = NIL;
    bool b = false;
    int64_t n = 0;
    std::string s;
    std::vector<J> a;
    std::vector<std::pair<std::string, J>> o;

    const J* get(const std::string& k) const {
        for (auto& kv : o)
            if (kv.first == k) return &kv.second;
        return nullptr;
    }
    std::string str(const std::string& k, const std::string& def = "") const {
        const J* v = get(k);
        if (!v) return def;
        if (v->type == STR) return v->s;
        if (v->type == NUM) return std::to_string(v->n);
        return def;
    }
    int64_t num(const std::string& k, int64_t def = 0) const {
        const J* v = get(k);
        return v && v->type == NUM ? v->n : def;
    }
    bool flag(const std::string& k, bool def = false) const {
        const J* v = get(k);
        if (!v) return def;
        if (v->type == BOOL) return v->b;
        if (v->type == NUM) return v->n != 0;
        return def;
    }

    static J parse(const std::string& in, bool* ok = nullptr) {
        size_t i = 0;
        auto skip = [&] {
            while (i < in.size() && std::isspace((unsigned char)in[i])) i++;
        };
        std::function<J()> val = [&]() -> J {
            skip();
            J out;
            if (i >= in.size()) return out;
            if (in[i] == '{') {
                out.type = OBJ;
                i++;
                skip();
                if (i < in.size() && in[i] == '}') { i++; return out; }
                while (i < in.size()) {
                    skip();
                    J key = val();
                    skip();
                    if (i < in.size() && in[i] == ':') i++;
                    J value = val();
                    out.o.push_back({key.s, value});
                    skip();
                    if (i < in.size() && in[i] == ',') { i++; continue; }
                    if (i < in.size() && in[i] == '}') i++;
                    break;
                }
                return out;
            }
            if (in[i] == '[') {
                out.type = ARR;
                i++;
                skip();
                if (i < in.size() && in[i] == ']') { i++; return out; }
                while (i < in.size()) {
                    out.a.push_back(val());
                    skip();
                    if (i < in.size() && in[i] == ',') { i++; continue; }
                    if (i < in.size() && in[i] == ']') i++;
                    break;
                }
                return out;
            }
            if (in[i] == '"') {
                out.type = STR;
                i++;
                while (i < in.size() && in[i] != '"') {
                    if (in[i] == '\\' && i + 1 < in.size()) {
                        char e = in[++i];
                        if (e == 'n') out.s.push_back('\n');
                        else if (e == 'r') out.s.push_back('\r');
                        else if (e == 't') out.s.push_back('\t');
                        else if (e == 'u' && i + 4 < in.size()) {
                            i += 4;
                            out.s.push_back('?');
                        } else out.s.push_back(e);
                        i++;
                    } else out.s.push_back(in[i++]);
                }
                if (i < in.size() && in[i] == '"') i++;
                return out;
            }
            if (in.compare(i, 4, "true") == 0) { out.type = BOOL; out.b = true; i += 4; return out; }
            if (in.compare(i, 5, "false") == 0) { out.type = BOOL; out.b = false; i += 5; return out; }
            if (in.compare(i, 4, "null") == 0) { i += 4; return out; }
            size_t start = i;
            if (in[i] == '-') i++;
            while (i < in.size() && (std::isdigit((unsigned char)in[i]) || in[i] == '.')) i++;
            out.type = NUM;
            out.n = std::stoll(in.substr(start, i - start));
            return out;
        };
        try {
            J v = val();
            if (ok) *ok = true;
            return v;
        } catch (...) {
            if (ok) *ok = false;
            return {};
        }
    }

    std::string dump() const {
        std::ostringstream os;
        write(os);
        return os.str();
    }

private:
    static void esc(std::ostream& os, const std::string& s) {
        os << '"';
        for (unsigned char c : s) {
            if (c == '"' || c == '\\') os << '\\' << c;
            else if (c == '\n') os << "\\n";
            else if (c < 0x20) os << '?';
            else os << c;
        }
        os << '"';
    }
    void write(std::ostream& os) const {
        switch (type) {
        case NIL: os << "null"; break;
        case BOOL: os << (b ? "true" : "false"); break;
        case NUM: os << n; break;
        case STR: esc(os, s); break;
        case ARR:
            os << '[';
            for (size_t i = 0; i < a.size(); i++) { if (i) os << ','; a[i].write(os); }
            os << ']';
            break;
        case OBJ:
            os << '{';
            for (size_t i = 0; i < o.size(); i++) {
                if (i) os << ',';
                esc(os, o[i].first);
                os << ':';
                o[i].second.write(os);
            }
            os << '}';
            break;
        }
    }
};

inline J jstr(const std::string& s) { J j; j.type = J::STR; j.s = s; return j; }
inline J jnum(int64_t n) { J j; j.type = J::NUM; j.n = n; return j; }
inline J jbool(bool b) { J j; j.type = J::BOOL; j.b = b; return j; }
inline J jobj(std::vector<std::pair<std::string, J>> o) { J j; j.type = J::OBJ; j.o = std::move(o); return j; }
inline J jarr(std::vector<J> a) { J j; j.type = J::ARR; j.a = std::move(a); return j; }

}  // namespace mpx
