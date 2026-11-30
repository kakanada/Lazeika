#include "profiles.hpp"

#include "crypto.hpp"

#include <QAtomicInt>
#include <QString>
#include <QVector>

#include <array>
#include <string>
#include <vector>

namespace mpx {

// Таблица профилей маскировки. Держим её одной структурой: по ней считаются
// диапазон добивки, путь и тип для исходящего POST и проверяется список
// профилей из настроек. kPad получатель выбрасывает, поэтому старые клиенты
// и узлы совместимы с любым размером добивки.
namespace {
const ProfileSpec kProfileTable[] = {
    {"http2_site", 900, 1400, "chunk", "application/javascript"},
    {"background_sync", 300, 900, "sync", "application/json"},
    {"video", 1150, 1400, "segment", "video/mp4"},
    {"api_chat", 200, 700, "chat", "application/json"},
    {"game_launcher", 300, 650, "launcher", "application/json"},
    {"audio_stream", 250, 750, "audio", "audio/mp4"},
};
}  // namespace

const ProfileSpec* profile_spec(const std::string& name) {
    for (const auto& p : kProfileTable)
        if (name == p.name) return &p;
    return nullptr;
}

std::vector<std::string> profile_list() {
    const QString raw =
        QString::fromStdString(G->store.get("profiles", "http2_site,background_sync,video,api_chat"));
    QVector<QString> ok;
    for (const QString& part : raw.split(QLatin1Char(','), Qt::KeepEmptyParts)) {
        const QString t = QString::fromStdString(trim(part.toStdString()));
        if (profile_spec(t.toStdString()) && !ok.contains(t)) ok.push_back(t);
    }
    if (ok.isEmpty()) ok.push_back(QStringLiteral("http2_site"));
    std::vector<std::string> out;
    out.reserve((size_t)ok.size());
    for (const QString& s : ok) out.push_back(s.toStdString());
    return out;
}

bool profile_allowed(const std::string& name) {
    if (!profile_spec(name)) return false;
    const auto ok = profile_list();
    for (const auto& p : ok)
        if (p == name) return true;
    return false;
}

std::string pick_profile() {
    const auto ok = profile_list();
    static QAtomicInt turn{0};
    const int i = turn.fetchAndAddRelaxed(1) % (int)ok.size();
    return ok[(size_t)(i < 0 ? -i : i)];
}

std::string camouflage_path(const std::string& profile) {
    const int n = 1 + (random_bytes(1)[0] % 40);
    const ProfileSpec* spec = profile_spec(profile);
    const QString kind = spec ? QString::fromLatin1(spec->path_kind) : QStringLiteral("chunk");
    if (kind == QLatin1String("sync")) return "/api/v1/sync";
    if (kind == QLatin1String("chat"))
        return QStringLiteral("/api/v1/messages?cursor=%1").arg(n).toStdString();
    if (kind == QLatin1String("segment"))
        return QStringLiteral("/video/segment-%1.m4s").arg(2400 + n).toStdString();
    if (kind == QLatin1String("launcher")) return "/api/v1/launcher/config";
    // Путь аудио держим под /api/v1/: так его примут и старые узлы в цепочке
    // (у них в is_proxy_path нет /audio/), и новые.
    if (kind == QLatin1String("audio"))
        return QStringLiteral("/api/v1/audio/stream-%1.m4s").arg(2400 + n).toStdString();
    return QStringLiteral("/static/js/chunk-%1.js").arg(2400 + n).toStdString();
}

std::string camouflage_type(const std::string& profile) {
    const ProfileSpec* spec = profile_spec(profile);
    return spec ? spec->ctype : "application/octet-stream";
}

// Добивка до случайного размера из диапазона профиля: на проводе перестаёт
// быть узнаваемым точный размер тела. Верхний предел 1400 — чтобы не выйти
// за MTU и не дробить POST на лишние пакеты.
void pad_for_profile(Bytes& out, const std::array<uint8_t, 16>& chain, const std::string& profile) {
    const ProfileSpec* spec = profile_spec(profile);
    int lo = spec ? spec->pad_min : 900;
    int hi = spec ? spec->pad_max : 1400;
    if (hi < lo) {
        const int t = lo;
        lo = hi;
        hi = t;
    }
    if (hi > 1400) hi = 1400;
    const Bytes r = random_bytes(2);
    const uint32_t span = (uint32_t)(hi - lo + 1);
    const int target = lo + (int)((((uint32_t)r[0] << 8) | r[1]) % span);
    if (out.size() + 26 >= (size_t)target) return;
    Frame pad;
    pad.type = kPad;
    pad.chain = chain;
    pad.payload.assign((size_t)target - out.size() - 26, 0);
    append_frame(out, pad);
}

}  // namespace mpx
