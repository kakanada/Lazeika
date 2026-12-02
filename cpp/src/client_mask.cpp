#include "client_common.hpp"
#include "client_mask.hpp"
#include "client_log.hpp"
#include "client_settings.hpp"
#include "client_sysproxy.hpp"

#ifdef _WIN32
void undoFirefoxOverride() {
    QString roaming = qEnvironmentVariable("APPDATA");
    QFile ini(roaming + "/Mozilla/Firefox/profiles.ini");
    if (!ini.open(QIODevice::ReadOnly)) return;
    for (const QString& line : QString::fromUtf8(ini.readAll()).split('\n')) {
        if (!line.startsWith("Path=")) continue;
        QString path = roaming + "/Mozilla/Firefox/" + line.mid(5).trimmed() + "/user.js";
        QFile js(path);
        if (!js.open(QIODevice::ReadOnly)) continue;
        QString text = QString::fromUtf8(js.readAll());
        js.close();
        if (!text.contains("127.0.0.1")) continue;
        if (js.open(QIODevice::WriteOnly | QIODevice::Truncate))
            js.write("user_pref(\"network.proxy.type\", 5);\n");
    }
}
// ---------------------------------------------------------------------------
// Маскировка языка и региона под сервер.
// Локаль пользователя правится в HKCU\Control Panel\International значениями,
// которые берутся у самой Windows через GetLocaleInfoEx — так формат совпадает
// с обычной сменой языка. Браузерам выставляются языки в их профилях. Перед
// первой правкой снимки кладутся в locale-backup.bin и mask-backup.json, а
// restoreSavedTime() возвращает всё назад. Политики (HKLM и HKCU\Software\
// Policies) не используются: без администратора они недоступны.

QString localeBackupPath() { return dataDir() + "/locale-backup.bin"; }
QString maskBackupPath() { return dataDir() + "/mask-backup.json"; }

// Код страны профиля -> язык Windows (BCP-47). По умолчанию en-US.
QString bcp47ForCountry(const QString& ccRaw) {
    static const QHash<QString, QString> rows = {
        {"NL", "nl-NL"}, {"DE", "de-DE"}, {"SE", "sv-SE"}, {"NO", "nb-NO"}, {"DK", "da-DK"},
        {"FI", "fi-FI"}, {"FR", "fr-FR"}, {"GB", "en-GB"}, {"IE", "en-IE"}, {"PT", "pt-PT"},
        {"ES", "es-ES"}, {"IT", "it-IT"}, {"CH", "de-CH"}, {"AT", "de-AT"}, {"BE", "nl-BE"},
        {"PL", "pl-PL"}, {"CZ", "cs-CZ"}, {"SK", "sk-SK"}, {"HU", "hu-HU"}, {"RO", "ro-RO"},
        {"BG", "bg-BG"}, {"GR", "el-GR"}, {"TR", "tr-TR"}, {"UA", "uk-UA"}, {"RU", "ru-RU"},
        {"US", "en-US"}, {"CA", "en-CA"}, {"BR", "pt-BR"}, {"MX", "es-MX"}, {"AR", "es-AR"},
        {"CL", "es-CL"}, {"JP", "ja-JP"}, {"KR", "ko-KR"}, {"CN", "zh-CN"}, {"HK", "zh-HK"},
        {"TW", "zh-TW"}, {"SG", "en-SG"}, {"IN", "en-IN"}, {"AE", "ar-AE"}, {"IL", "he-IL"},
        {"SA", "ar-SA"}, {"AU", "en-AU"}, {"NZ", "en-NZ"}, {"ZA", "en-ZA"}, {"EG", "ar-EG"},
        {"ID", "id-ID"}, {"MY", "ms-MY"}, {"TH", "th-TH"}, {"VN", "vi-VN"}, {"PH", "en-PH"},
        {"KZ", "ru-KZ"}, {"BY", "ru-BY"}, {"GE", "ka-GE"}, {"AM", "hy-AM"}, {"MD", "ro-MD"},
        {"RS", "sr-RS"}, {"HR", "hr-HR"}, {"SI", "sl-SI"}, {"EE", "et-EE"}, {"LV", "lv-LV"},
        {"LT", "lt-LT"}, {"IS", "is-IS"}, {"LU", "fr-LU"}, {"MT", "en-MT"},
    };
    return rows.value(ccRaw.trimmed().toUpper(), QString("en-US"));
}

bool localeIsAvailable(const QString& tag) {
    if (tag.isEmpty()) return false;
    std::wstring w = tag.toStdWString();
    wchar_t buf[128] = {};
    return GetLocaleInfoEx(w.c_str(), LOCALE_SNAME, buf, 128) > 0;
}

// Список языков для Chromium задаётся простыми кодами без q: веса для
// заголовка Accept-Language браузер расставляет сам. Если записать сюда
// готовую строку с q, Chromium добавит веса повторно и заголовок испортится.
QString browserSelectedLanguages(const QString& tag) {
    QString base = tag.section('-', 0, 0);
    return base == "en" ? tag + ",en" : tag + "," + base + ",en";
}

// Готовая строка Accept-Language (для intl.accept_languages).
QString browserAcceptLanguages(const QString& tag) {
    QString base = tag.section('-', 0, 0);
    return base == "en" ? tag + ",en;q=0.9" : tag + "," + base + ";q=0.9,en;q=0.8";
}

// Значения HKCU\Control Panel\International: имя значения и тип данных Windows.
struct LocaleStringField {
    const wchar_t* name;
    LCTYPE kind;
};
struct LocaleDwordField {
    const wchar_t* name;
    LCTYPE kind;
};
// sLanguage в реестре хранит краткое имя языка (RUS, NLD), как его пишет сама
// Windows, поэтому берём LOCALE_SABBREVLANGNAME, а не локализованное название.
static const LocaleStringField kLocaleStringFields[] = {
    {L"LocaleName", LOCALE_SNAME},
    {L"sLanguage", LOCALE_SABBREVLANGNAME},
    {L"sCountry", LOCALE_SCOUNTRY},
    {L"sList", LOCALE_SLIST},
    {L"sDecimal", LOCALE_SDECIMAL},
    {L"sThousand", LOCALE_STHOUSAND},
    {L"sGrouping", LOCALE_SGROUPING},
    {L"sMonDecimalSep", LOCALE_SMONDECIMALSEP},
    {L"sMonThousandSep", LOCALE_SMONTHOUSANDSEP},
    {L"sMonGrouping", LOCALE_SMONGROUPING},
    {L"sShortDate", LOCALE_SSHORTDATE},
    {L"sLongDate", LOCALE_SLONGDATE},
    {L"sYearMonth", LOCALE_SYEARMONTH},
    {L"sDate", LOCALE_SDATE},
    {L"sTime", LOCALE_STIME},
    {L"sShortTime", LOCALE_SSHORTTIME},
    {L"sTimeFormat", LOCALE_STIMEFORMAT},
    {L"s1159", LOCALE_S1159},
    {L"s2359", LOCALE_S2359},
    {L"sCurrency", LOCALE_SCURRENCY},
    {L"sNegativeSign", LOCALE_SNEGATIVESIGN},
    {L"sPositiveSign", LOCALE_SPOSITIVESIGN},
    {L"sNativeDigits", LOCALE_SNATIVEDIGITS},
};
static const LocaleDwordField kLocaleDwordFields[] = {
    {L"iFirstDayOfWeek", LOCALE_IFIRSTDAYOFWEEK},
    {L"iFirstWeekOfYear", LOCALE_IFIRSTWEEKOFYEAR},
    {L"iMeasure", LOCALE_IMEASURE},
    {L"iDigits", LOCALE_IDIGITS},
    {L"iNegNumber", LOCALE_INEGNUMBER},
    {L"iCurrDigits", LOCALE_ICURRDIGITS},
    {L"iCurrency", LOCALE_ICURRENCY},
    {L"iDate", LOCALE_IDATE},
    {L"iTime", LOCALE_ITIME},
    {L"iTLZero", LOCALE_ITLZERO},
    {L"iTimePrefix", LOCALE_ITIMEMARKPOSN},
    {L"iLZero", LOCALE_ILZERO},
    {L"iNegCurr", LOCALE_INEGCURR},
    {L"iCountry", LOCALE_ICOUNTRY},
    {L"iPaperSize", LOCALE_IPAPERSIZE},
    {L"iCalendarType", LOCALE_ICALENDARTYPE},
    {L"NumShape", LOCALE_IDIGITSUBSTITUTION},
};

// Снимок всех значений ключа языка: имя, тип, размер и до 512 байт данных.
const uint32_t kLocaleSnapshotMagic = 0x32434C4D;  // "MLC2"
const uint32_t kLocaleSnapshotVersion = 1;
struct LocaleSnapshotHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
};
struct LocaleSnapshotEntry {
    wchar_t name[64];
    uint32_t type;
    uint32_t size;
    uint8_t data[512];
};

QStringList intlValueNames(HKEY key) {
    QStringList out;
    for (DWORD i = 0;; i++) {
        wchar_t name[256] = {};
        DWORD nameLen = 256;
        LONG rc = RegEnumValueW(key, i, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        if (nameLen > 0) out << QString::fromWCharArray(name);
    }
    return out;
}

bool saveLocaleSnapshot() {
    if (QFile::exists(localeBackupPath())) return true;  // прежнее состояние уже снято
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, KEY_READ, &key) != ERROR_SUCCESS) {
        maskLog("Маскировка: не удалось сохранить прежние язык и регион — они могут не вернуться.");
        return false;
    }
    std::vector<LocaleSnapshotEntry> entries;
    for (DWORD i = 0;; i++) {
        wchar_t name[256] = {};
        DWORD nameLen = 256, type = 0;
        LONG rc = RegEnumValueW(key, i, name, &nameLen, nullptr, &type, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        if (nameLen == 0 || nameLen >= 64) {
            maskLog(QString("Маскировка: не удалось сохранить значение «%1», пропускаю.").arg(QString::fromWCharArray(name)));
            continue;
        }
        LocaleSnapshotEntry e{};
        wcsncpy(e.name, name, 63);
        DWORD got = 512, gotType = 0;
        if (RegQueryValueExW(key, name, nullptr, &gotType, e.data, &got) != ERROR_SUCCESS) continue;  // больше 512 байт
        e.type = gotType;
        e.size = got;
        entries.push_back(e);
    }
    RegCloseKey(key);
    LocaleSnapshotHeader h{kLocaleSnapshotMagic, kLocaleSnapshotVersion, (uint32_t)entries.size()};
    QDir().mkpath(dataDir());
    QSaveFile f(localeBackupPath());
    if (!f.open(QIODevice::WriteOnly)) {
        maskLog("Маскировка: не удалось сохранить прежний язык — он может не вернуться.");
        return false;
    }
    f.write(reinterpret_cast<const char*>(&h), (qint64)sizeof(h));
    if (!entries.empty())
        f.write(reinterpret_cast<const char*>(entries.data()), (qint64)(entries.size() * sizeof(LocaleSnapshotEntry)));
    if (!f.commit()) {
        maskLog("Маскировка: не удалось сохранить прежний язык — он может не вернуться.");
        return false;
    }
    return true;
}

// LocaleFieldValue объявлен в client_mask.hpp: по нему ходят снимок и запись.

// Считать значения локали до записи: LocaleName/Locale меняют то, что потом
// отдаёт GetLocaleInfoEx, поэтому сначала собираем весь набор.
void collectLocaleValues(const std::wstring& wtag, std::vector<LocaleFieldValue>& out) {
    for (const auto& f : kLocaleStringFields) {
        wchar_t buf[512] = {};
        int n = GetLocaleInfoEx(wtag.c_str(), f.kind, buf, 512);
        if (n <= 1) continue;  // пустые значения не пишем
        out.push_back({f.name, LocaleFieldValue::Str, std::wstring(buf), 0});
    }
    for (const auto& f : kLocaleDwordFields) {
        wchar_t buf[64] = {};
        int n = GetLocaleInfoEx(wtag.c_str(), f.kind, buf, 64);
        if (n <= 0) continue;
        out.push_back({f.name, LocaleFieldValue::Dec, std::wstring(buf), (DWORD)wcstoul(buf, nullptr, 10)});
    }
    // Locale — LCID нового языка. Windows хранит его строкой из четырёх
    // шестнадцатеричных цифр; без него локаль считается прежней и форматы
    // возвращаются старые.
    wchar_t lang[32] = {};
    if (GetLocaleInfoEx(wtag.c_str(), LOCALE_ILANGUAGE, lang, 32) > 0) {
        DWORD lcid = (DWORD)wcstoul(lang, nullptr, 16);
        // Windows держит LCID строкой из восьми hex-цифр: 00000413.
        QString hex = QString::number(lcid, 16).toUpper().rightJustified(8, QChar('0'));
        out.push_back({L"Locale", LocaleFieldValue::Hex, hex.toStdWString(), lcid});
    }
}

// Записать значение тем типом, который уже лежит в реестре: на этой Windows
// локаль хранится строками (REG_SZ), но на случай DWORD-значений пишем DWORD.
bool writeLocaleValue(HKEY key, const LocaleFieldValue& v) {
    DWORD existingType = 0;
    const bool exists = RegQueryValueExW(key, v.name.c_str(), nullptr, &existingType, nullptr, nullptr) == ERROR_SUCCESS;
    const bool asDword = (v.kind != LocaleFieldValue::Str) && exists && existingType == REG_DWORD;
    if (asDword)
        return RegSetValueExW(key, v.name.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&v.number),
                              sizeof(v.number)) == ERROR_SUCCESS;
    return RegSetValueExW(key, v.name.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(v.text.c_str()),
                          (DWORD)((v.text.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

// Применить локаль страны профиля. Порядок: BCP-47 по коду страны, при
// недоступности — en-US, и только если недоступен и он — ничего не менять.
bool applyMaskedLocale(const QString& cc, QString* appliedTag) {
    QString tag = bcp47ForCountry(cc);
    if (!localeIsAvailable(tag)) {
        maskLog(QString("Маскировка: язык %1 недоступен в Windows, пробую английский.").arg(tag));
        tag = "en-US";
    }
    if (!localeIsAvailable(tag)) {
        maskLog("Маскировка: английский язык недоступен, язык и регион Windows не меняю.");
        return false;
    }
    if (appliedTag) *appliedTag = tag;
    if (!saveLocaleSnapshot()) return false;
    std::wstring wtag = tag.toStdWString();
    std::vector<LocaleFieldValue> values;
    collectLocaleValues(wtag, values);
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, KEY_READ | KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        QFile::remove(localeBackupPath());  // ничего не изменили — снимок не нужен
        maskLog("Маскировка: не удалось изменить язык и регион Windows.");
        return false;
    }
    int bad = 0;
    for (const auto& v : values)
        if (!writeLocaleValue(key, v)) bad++;
    RegCloseKey(key);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"intl", SMTO_ABORTIFHUNG, 200, nullptr);
    if (bad) maskLog(QString("Маскировка: часть настроек языка не применилась (%1).").arg(bad));
    return true;
}

// Вернуть локаль по снимку: чужие (появившиеся позже) значения удалить, свои
// записать обратно с прежним типом.
bool restoreMaskedLocale() {
    QFile f(localeBackupPath());
    if (!f.open(QIODevice::ReadOnly)) return false;
    LocaleSnapshotHeader h{};
    bool ok = f.read(reinterpret_cast<char*>(&h), (qint64)sizeof(h)) == (qint64)sizeof(h) &&
              h.magic == kLocaleSnapshotMagic && h.version == kLocaleSnapshotVersion && h.count <= 4096;
    std::vector<LocaleSnapshotEntry> saved;
    if (ok && h.count) {
        saved.resize(h.count);
        qint64 need = (qint64)h.count * (qint64)sizeof(LocaleSnapshotEntry);
        ok = f.read(reinterpret_cast<char*>(saved.data()), need) == need;
    }
    f.close();
    if (!ok) {
        QFile::remove(localeBackupPath());
        maskLog("Маскировка: сохранённые настройки языка повреждены — убрал их.");
        return false;
    }
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, KEY_READ | KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        maskLog("Маскировка: ключ языка и региона не открылся для восстановления.");
        return false;
    }
    QSet<QString> keep;
    for (const auto& e : saved) keep.insert(QString::fromWCharArray(e.name));
    for (const QString& name : intlValueNames(key))
        if (!keep.contains(name)) RegDeleteValueW(key, (LPCWSTR)name.utf16());
    int bad = 0;
    for (const auto& e : saved)
        if (RegSetValueExW(key, e.name, 0, e.type, e.data, e.size) != ERROR_SUCCESS) bad++;
    RegCloseKey(key);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"intl", SMTO_ABORTIFHUNG, 200, nullptr);
    QFile::remove(localeBackupPath());
    if (bad) maskLog(QString("Маскировка: %1 значений языка не вернулись.").arg(bad));
    return true;
}

// Запущенные браузеры: профиль при правке может быть занят, поэтому исходники
// для отката сохраняем всегда, а о перезапуске пишем в журнал.
QSet<QString> runningBrowserExes() {
    QSet<QString> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do out.insert(QString::fromWCharArray(pe.szExeFile).toLower());
        while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

QString browserLabel(const QString& exe) {
    if (exe == "msedge.exe") return "Edge";
    if (exe == "chrome.exe") return "Chrome";
    if (exe == "browser.exe") return "Yandex Browser";
    if (exe == "firefox.exe") return "Firefox";
    return exe;
}

// BrowserProfileFile и ChromiumBase объявлены в client_mask.hpp.

// Каталоги User Data установленных Chromium-браузеров: Edge, Chrome и
// Yandex Browser. Отсутствующие каталоги пропускаем, новых не создаём.
QVector<ChromiumBase> chromiumBases() {
    QVector<ChromiumBase> out;
    QString local = qEnvironmentVariable("LOCALAPPDATA");
    if (local.isEmpty()) return out;
    struct Row {
        QString dir;
        QString exe;
    };
    const Row rows[] = {
        {local + "/Microsoft/Edge/User Data", "msedge.exe"},
        {local + "/Google/Chrome/User Data", "chrome.exe"},
        {local + "/Yandex/YandexBrowser/User Data", "browser.exe"},
    };
    for (const Row& row : rows) {
        if (!QDir(row.dir).exists()) continue;
        ChromiumBase b;
        b.dir = row.dir;
        b.exe = row.exe;
        b.label = browserLabel(row.exe);
        out.push_back(b);
    }
    return out;
}

// Профили браузера: каталоги Default и Profile *, где уже есть Preferences.
QVector<BrowserProfileFile> chromiumProfileFiles() {
    QVector<BrowserProfileFile> out;
    for (const ChromiumBase& base : chromiumBases()) {
        QDir root(base.dir);
        for (const QString& name : root.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden, QDir::Name)) {
            if (name != "Default" && !name.startsWith("Profile ")) continue;
            QString prefs = base.dir + "/" + name + "/Preferences";
            if (!QFileInfo::exists(prefs)) continue;
            BrowserProfileFile f;
            f.path = prefs;
            f.exe = base.exe;
            f.label = base.label;
            out.push_back(f);
        }
    }
    return out;
}

// Local State браузера: в нём intl.app_locale — язык интерфейса и Intl-локаль
// Chromium (форматы дат, чисел, Intl.DateTimeFormat).
QVector<BrowserProfileFile> chromiumLocalStateFiles() {
    QVector<BrowserProfileFile> out;
    for (const ChromiumBase& base : chromiumBases()) {
        QString path = base.dir + "/Local State";
        if (!QFileInfo::exists(path)) continue;
        BrowserProfileFile f;
        f.path = path;
        f.exe = base.exe;
        f.label = base.label;
        out.push_back(f);
    }
    return out;
}

QStringList firefoxUserJsFiles() {
    QStringList out;
    QString roaming = qEnvironmentVariable("APPDATA");
    if (roaming.isEmpty()) return out;
    QString base = roaming + "/Mozilla/Firefox";
    QFile ini(base + "/profiles.ini");
    if (!ini.open(QIODevice::ReadOnly)) return out;
    QSet<QString> seen;
    for (const QString& line : QString::fromUtf8(ini.readAll()).split('\n')) {
        QString t = line.trimmed();
        if (!t.startsWith("Path=")) continue;
        QString rel = t.mid(5).trimmed();
        if (rel.isEmpty()) continue;
        QString dir = QFileInfo(rel).isAbsolute() ? rel : base + "/" + rel;
        if (!QFileInfo(dir).isDir()) continue;
        QString js = dir + "/user.js";
        if (seen.contains(js)) continue;
        seen.insert(js);
        out << js;
    }
    return out;
}

QString firefoxMaskBlock(const QString& tag) {
    QString block;
    block += "// Lazeyka mask begin\n";
    block += QString("user_pref(\"intl.accept_languages\", \"%1\");\n").arg(browserSelectedLanguages(tag));
    block += "user_pref(\"media.peerconnection.ice.proxy_only\", true);\n";
    block += "user_pref(\"network.http.http3.enable\", false);\n";
    block += "user_pref(\"network.trr.mode\", 5);\n";
    block += "// Lazeyka mask end\n";
    return block;
}

// Убрать прежний блок маскировки, чтобы повторное применение не дублировало его.
QString withoutFirefoxMaskBlock(QString text) {
    const QString begin = "// Lazeyka mask begin";
    const QString end = "// Lazeyka mask end";
    for (;;) {
        int a = text.indexOf(begin);
        if (a < 0) break;
        int e = text.indexOf(end, a);
        int stop = e < 0 ? text.size() : e + end.size();
        text.remove(a, stop - a);
        while (a < text.size() && (text[a] == '\n' || text[a] == '\r')) text.remove(a, 1);
        while (a > 0 && (text[a - 1] == '\n' || text[a - 1] == '\r')) text.remove(a - 1, 1);
    }
    return text;
}

bool loadMaskBackup(QJsonObject& out) {
    out = QJsonObject();
    QFile f(maskBackupPath());
    if (!f.open(QIODevice::ReadOnly)) return false;
    QByteArray raw = withoutBom(f.readAll());
    f.close();
    QJsonParseError err{};
    QJsonDocument doc = QJsonDocument::fromJson(raw, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        maskLog("Маскировка: сохранённые настройки браузеров повреждены — убираю их.");
        QFile::remove(maskBackupPath());
        return false;
    }
    out = doc.object();
    return true;
}

bool saveMaskBackup(const QJsonObject& obj) {
    QDir().mkpath(dataDir());
    QSaveFile f(maskBackupPath());
    if (!f.open(QIODevice::WriteOnly)) {
        maskLog("Маскировка: не удалось сохранить прежние настройки браузеров.");
        return false;
    }
    f.write(QJsonDocument(obj).toJson(QJsonDocument::Compact));
    if (!f.commit()) {
        maskLog("Маскировка: не удалось сохранить прежние настройки браузеров.");
        return false;
    }
    return true;
}

QString maskBackupDir() { return dataDir() + "/mask-backup"; }

int findMaskEntry(const QJsonArray& entries, const QString& path) {
    for (int i = 0; i < entries.size(); i++)
        if (entries.at(i).toObject().value("path").toString() == path) return i;
    return -1;
}

// Понятное имя для копии исходного файла: file-0.orig, file-1.orig, ...
QString nextMaskOrigName(const QJsonArray& entries) {
    QDir().mkpath(maskBackupDir());
    for (int n = entries.size();; n++) {
        QString name = QString("file-%1.orig").arg(n);
        if (!QFile::exists(maskBackupDir() + "/" + name)) return name;
    }
}

// Исходный файл браузера сохраняется целиком и возвращается байт-в-байт:
// так большие Preferences и Local State не портятся пересборкой JSON.
bool saveOriginalFile(const QString& src, const QString& origName, bool* existed) {
    QDir().mkpath(maskBackupDir());
    const bool has = QFile::exists(src);
    if (existed) *existed = has;
    if (!has) return true;
    QFile in(src);
    if (!in.open(QIODevice::ReadOnly)) return false;
    QByteArray bytes = in.readAll();
    in.close();
    QSaveFile out(maskBackupDir() + "/" + origName);
    if (!out.open(QIODevice::WriteOnly)) return false;
    out.write(bytes);
    return out.commit();
}

bool restoreOriginalFile(const QString& dst, const QString& origName, bool existed) {
    if (!existed) {
        if (!QFile::exists(dst)) return true;
        return QFile::remove(dst);
    }
    QFile in(maskBackupDir() + "/" + origName);
    if (!in.open(QIODevice::ReadOnly)) return false;
    QByteArray bytes = in.readAll();
    in.close();
    QSaveFile out(dst);
    if (!out.open(QIODevice::WriteOnly)) return false;
    out.write(bytes);
    return out.commit();
}

// Перед первой правкой файла запомнить его исходное состояние. Повторное
// применение снимок не перезаписывает — откат всегда к самому первому виду.
bool ensureMaskSnapshot(const QString& path, const QString& exe, const QString& label, QJsonArray& entries) {
    if (findMaskEntry(entries, path) >= 0) return true;
    const QString origName = nextMaskOrigName(entries);
    bool existed = false;
    if (!saveOriginalFile(path, origName, &existed)) {
        maskLog(QString("Маскировка: не удалось сохранить исходный файл %1, не трогаю его.").arg(path));
        return false;
    }
    QJsonObject rec;
    rec["path"] = path;
    rec["orig"] = existed ? origName : QString();
    rec["existed"] = existed;
    rec["exe"] = exe;
    rec["label"] = label;
    entries.append(rec);
    return true;
}

bool writeMaskJson(const QString& path, const QJsonObject& root) {
    QSaveFile out(path);
    if (!out.open(QIODevice::WriteOnly)) return false;
    out.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
    return out.commit();
}

bool writeMaskText(const QString& path, const QString& text) {
    QSaveFile out(path);
    if (!out.open(QIODevice::WriteOnly)) return false;
    out.write(text.toUtf8());
    return out.commit();
}

// Прочитать JSON-файл браузера, поправить intl и записать обратно, сохранив
// прочие поля. При битом JSON файл не трогаем.
bool maskJsonIntlFile(const BrowserProfileFile& file, QJsonArray& entries,
                      const std::function<void(QJsonObject&)>& mutate) {
    QFile in(file.path);
    if (!in.open(QIODevice::ReadOnly)) {
        maskLog(QString("Маскировка: %1 не открылся, пропускаю.").arg(file.path));
        return false;
    }
    QByteArray raw = withoutBom(in.readAll());
    in.close();
    QJsonParseError err{};
    QJsonDocument doc = QJsonDocument::fromJson(raw, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        maskLog(QString("Маскировка: файл %1 не удалось прочитать, пропускаю.").arg(file.path));
        return false;
    }
    QJsonObject root = doc.object();
    QJsonObject intl = root.value("intl").toObject();
    mutate(intl);
    root["intl"] = intl;
    if (!ensureMaskSnapshot(file.path, file.exe, file.label, entries)) return false;
    if (!writeMaskJson(file.path, root)) {
        maskLog(QString("Маскировка: файл %1 не сохранился (возможно, браузер запущен).").arg(file.path));
        return false;
    }
    return true;
}

// Выставить язык Chromium-браузеров (Local State + профили) и блок user.js у
// Firefox. Перед первой правкой исходные файлы сохраняются целиком.
bool applyMaskedBrowsers(const QString& tag, bool onlyIdle) {
    const QString selected = browserSelectedLanguages(tag);
    const QString accept = browserAcceptLanguages(tag);
    QJsonObject backup;
    loadMaskBackup(backup);
    QJsonArray files = backup.value("files").toArray();
    const QSet<QString> running = runningBrowserExes();
    QSet<QString> warned;
    auto warnRunning = [&](const QString& exe, const QString& label) {
        if (onlyIdle || !running.contains(exe) || warned.contains(exe)) return;
        warned.insert(exe);
        maskLog(QString("Маскировка: %1 запущен — закройте его, чтобы язык применился.").arg(label));
    };
    int changed = 0;
    // Local State: язык интерфейса и Intl-локаль Chromium.
    for (const BrowserProfileFile& file : chromiumLocalStateFiles()) {
        warnRunning(file.exe, file.label);
        if (onlyIdle && running.contains(file.exe)) continue;
        if (maskJsonIntlFile(file, files, [&](QJsonObject& intl) { intl["app_locale"] = tag; })) changed++;
    }
    // Профили: Accept-Language и navigator.languages.
    for (const BrowserProfileFile& file : chromiumProfileFiles()) {
        warnRunning(file.exe, file.label);
        if (onlyIdle && running.contains(file.exe)) continue;
        bool touched = maskJsonIntlFile(file, files, [&](QJsonObject& intl) {
            intl["selected_languages"] = selected;
            if (intl.contains("accept_languages")) intl["accept_languages"] = accept;
            // У Yandex Browser язык интерфейса лежит ещё и в профиле.
            if (intl.contains("app_locale")) intl["app_locale"] = tag;
        });
        if (touched) changed++;
    }
    const QStringList ffProfiles = firefoxUserJsFiles();
    if (!ffProfiles.isEmpty()) warnRunning("firefox.exe", "Firefox");
    const bool ffIdle = !running.contains("firefox.exe");
    const QString block = firefoxMaskBlock(tag);
    for (const QString& jsPath : ffProfiles) {
        if (onlyIdle && !ffIdle) continue;
        QFile in(jsPath);
        QString content;
        if (in.open(QIODevice::ReadOnly)) {
            content = QString::fromUtf8(in.readAll());
            in.close();
        }
        if (!ensureMaskSnapshot(jsPath, "firefox.exe", "Firefox", files)) continue;
        QString next = withoutFirefoxMaskBlock(content);
        if (!next.isEmpty() && !next.endsWith('\n')) next += '\n';
        next += block;
        if (!writeMaskText(jsPath, next)) {
            maskLog(QString("Маскировка: файл браузера %1 не сохранился.").arg(jsPath));
            continue;
        }
        changed++;
    }
    if (changed || !files.isEmpty()) {
        backup["version"] = 2;
        backup["files"] = files;
        saveMaskBackup(backup);
    }
    return changed > 0;
}

// Список хостов, которым прокси не нужен: локальные и адреса самих серверов
// проекта, иначе программа не сможет достучаться до узлов цепочки.
QString envProxyNoDomains() {
    QStringList out;
    out << "localhost" << "127.0.0.1";
    if (S) {
        std::lock_guard<std::mutex> g(S->mu);
        auto add = [&](const QString& d) {
            QString v = d.trimmed();
            if (!v.isEmpty() && !out.contains(v)) out << v;
        };
        for (const auto& s : S->servers) {
            for (const QString& d : s.domains) add(d);
            add(s.connect_ip);
        }
        for (const auto& c : S->chains)
            for (const auto& h : c.hops) {
                add(h.domain);
                for (const auto& ch : h.choices) add(ch.domain);
            }
    }
    return out.join(",");
}

// Переменные среды прокси для программ (Node, curl, Claude Code и т.п.).
// Пишем только HKCU\Environment; уже запущенные программы подхватят их после
// перезапуска. Прежние значения запоминаем в mask-backup.json.
bool applyMaskedEnv() {
    QJsonObject backup;
    loadMaskBackup(backup);
    QJsonArray env = backup.value("env").toArray();
    QSet<QString> known;
    for (const QJsonValue& v : env) known.insert(v.toObject().value("name").toString());
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ | KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        maskLog("Маскировка: не удалось изменить настройки прокси для программ.");
        return false;
    }
    const QString proxy = "http://127.0.0.1:1080";
    struct EnvVar {
        const wchar_t* name;
        QString value;
    };
    const EnvVar vars[] = {
        {L"HTTP_PROXY", proxy},
        {L"HTTPS_PROXY", proxy},
        {L"ALL_PROXY", proxy},
        {L"NO_PROXY", envProxyNoDomains()},
        {L"NODE_USE_ENV_PROXY", "1"},
    };
    int bad = 0;
    for (const EnvVar& var : vars) {
        const QString name = QString::fromWCharArray(var.name);
        if (!known.contains(name)) {
            wchar_t old[4096] = {};
            DWORD n = sizeof(old), type = 0;
            LONG rc = RegQueryValueExW(key, var.name, nullptr, &type, reinterpret_cast<BYTE*>(old), &n);
            const bool existed = rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ);
            QJsonObject rec;
            rec["name"] = name;
            rec["existed"] = existed;
            rec["type"] = existed ? (int)type : (int)REG_SZ;
            rec["value"] = existed ? QString::fromWCharArray(old) : QString();
            env.append(rec);
            known.insert(name);
        }
        std::wstring w = var.value.toStdWString();
        if (RegSetValueExW(key, var.name, 0, REG_SZ, reinterpret_cast<const BYTE*>(w.c_str()),
                           (DWORD)((w.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS) bad++;
    }
    RegCloseKey(key);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 200, nullptr);
    if (bad) maskLog(QString("Маскировка: часть настроек прокси для программ не применилась (%1).").arg(bad));
    backup["version"] = 2;
    backup["env"] = env;
    saveMaskBackup(backup);
    maskLog("Прокси для программ: переменные среды выставлены; уже запущенные программы нужно перезапустить.");
    return bad == 0;
}

// Вернуть файлы браузеров по снимку байт-в-байт (или удалить созданный user.js).
bool restoreMaskedBrowserFiles() {
    QJsonObject backup;
    if (!loadMaskBackup(backup)) return false;
    QJsonArray files = backup.value("files").toArray();
    if (files.isEmpty()) return false;
    bool changed = false;
    int failed = 0;
    QJsonArray remaining;
    const QSet<QString> running = runningBrowserExes();
    QSet<QString> warned;
    for (const QJsonValue& v : files) {
        QJsonObject rec = v.toObject();
        const QString path = rec.value("path").toString();
        if (path.isEmpty()) continue;
        const QString exe = rec.value("exe").toString();
        const QString label = rec.value("label").toString().isEmpty() ? browserLabel(exe) : rec.value("label").toString();
        // Браузер держит настройки в памяти и при выходе перезапишет файл,
        // поэтому возвращаем файл всегда, но запись оставляем в снимке и
        // повторим возврат позже, когда браузер уже будет закрыт.
        const bool busy = !exe.isEmpty() && running.contains(exe);
        if (busy && !warned.contains(exe)) {
            warned.insert(exe);
            maskLog(QString("Маскировка: %1 запущен — закройте его, чтобы прежний язык вернулся.").arg(label));
        }
        if (!restoreOriginalFile(path, rec.value("orig").toString(), rec.value("existed").toBool())) {
            maskLog(QString("Маскировка: не удалось вернуть прежние настройки %1.").arg(path));
            failed++;
            remaining.append(rec);
            continue;
        }
        changed = true;
        if (busy) remaining.append(rec);
    }
    if (failed) maskLog(QString("Маскировка: часть настроек браузеров не вернулась (%1 файлов), прежние данные сохранены.").arg(failed));
    if (!remaining.isEmpty()) {
        backup["files"] = remaining;
        backup["version"] = 2;
        saveMaskBackup(backup);
        return changed;
    }
    backup["files"] = QJsonArray();
    const QJsonArray env = backup.value("env").toArray();
    if (env.isEmpty()) {
        QFile::remove(maskBackupPath());
        QDir(maskBackupDir()).removeRecursively();
    } else {
        backup["version"] = 2;
        saveMaskBackup(backup);
    }
    return changed;
}

int restoreMaskedEnvEntries(const QJsonArray& env, bool& changed) {
    if (env.isEmpty()) return 0;
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ | KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        maskLog("Маскировка: не удалось вернуть прежние настройки прокси для программ.");
        return (int)env.size();
    }
    int failed = 0, done = 0;
    for (const QJsonValue& v : env) {
        QJsonObject rec = v.toObject();
        const QString name = rec.value("name").toString();
        if (name.isEmpty()) continue;
        std::wstring wname = name.toStdWString();
        if (!rec.value("existed").toBool()) {
            LONG rc = RegDeleteValueW(key, wname.c_str());
            if (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND) done++;
            else failed++;
            continue;
        }
        std::wstring w = rec.value("value").toString().toStdWString();
        DWORD type = (DWORD)rec.value("type").toInt();
        if (type != REG_SZ && type != REG_EXPAND_SZ) type = REG_SZ;
        if (RegSetValueExW(key, wname.c_str(), 0, type, reinterpret_cast<const BYTE*>(w.c_str()),
                           (DWORD)((w.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS) done++;
        else failed++;
    }
    RegCloseKey(key);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 200, nullptr);
    if (done) changed = true;
    return failed;
}

bool restoreMaskedEnv() {
    QJsonObject backup;
    if (!loadMaskBackup(backup)) return false;
    QJsonArray env = backup.value("env").toArray();
    if (env.isEmpty()) return false;
    bool changed = false;
    int failed = restoreMaskedEnvEntries(env, changed);
    if (failed) {
        maskLog(QString("Маскировка: часть настроек прокси для программ не вернулась (%1), прежние данные сохранены.").arg(failed));
        return changed;
    }
    backup["env"] = QJsonArray();
    const QJsonArray files = backup.value("files").toArray();
    if (files.isEmpty()) {
        QFile::remove(maskBackupPath());
        QDir(maskBackupDir()).removeRecursively();
    } else {
        backup["version"] = 2;
        saveMaskBackup(backup);
    }
    return changed;
}

QString timeBackupPath() { return dataDir() + "/time-backup.bin"; }

// TimeBackup объявлен в client_mask.hpp: файл читает и окно (меню времени).

const wchar_t* windowsZoneName(const QString& iana, const QString& cc) {
    struct Row { const char* iana; const wchar_t* win; };
    static const Row rows[] = {
        {"Europe/Amsterdam", L"W. Europe Standard Time"},
        {"Europe/Berlin", L"W. Europe Standard Time"},
        {"Europe/Stockholm", L"W. Europe Standard Time"},
        {"Europe/Oslo", L"W. Europe Standard Time"},
        {"Europe/Copenhagen", L"Romance Standard Time"},
        {"Europe/Paris", L"Romance Standard Time"},
        {"Europe/Madrid", L"Romance Standard Time"},
        {"Europe/Rome", L"W. Europe Standard Time"},
        {"Europe/Brussels", L"Romance Standard Time"},
        {"Europe/Zurich", L"W. Europe Standard Time"},
        {"Europe/Vienna", L"W. Europe Standard Time"},
        {"Europe/London", L"GMT Standard Time"},
        {"Europe/Dublin", L"GMT Standard Time"},
        {"Europe/Lisbon", L"GMT Standard Time"},
        {"Europe/Moscow", L"Russian Standard Time"},
        {"Europe/Helsinki", L"FLE Standard Time"},
        {"Europe/Kyiv", L"FLE Standard Time"},
        {"Europe/Kiev", L"FLE Standard Time"},
        {"Europe/Warsaw", L"Central European Standard Time"},
        {"Europe/Prague", L"Central Europe Standard Time"},
        {"Europe/Budapest", L"Central Europe Standard Time"},
        {"Europe/Athens", L"GTB Standard Time"},
        {"Europe/Bucharest", L"GTB Standard Time"},
        {"Europe/Istanbul", L"Turkey Standard Time"},
        {"America/New_York", L"Eastern Standard Time"},
        {"America/Chicago", L"Central Standard Time"},
        {"America/Denver", L"Mountain Standard Time"},
        {"America/Los_Angeles", L"Pacific Standard Time"},
        {"America/Toronto", L"Eastern Standard Time"},
        {"Asia/Tokyo", L"Tokyo Standard Time"},
        {"Asia/Seoul", L"Korea Standard Time"},
        {"Asia/Shanghai", L"China Standard Time"},
        {"Asia/Hong_Kong", L"China Standard Time"},
        {"Asia/Singapore", L"Singapore Standard Time"},
        {"Asia/Dubai", L"Arabian Standard Time"},
        {"Asia/Kolkata", L"India Standard Time"},
        {"Australia/Sydney", L"AUS Eastern Standard Time"},
        {"UTC", L"UTC"},
    };
    for (const auto& row : rows)
        if (iana == QLatin1String(row.iana)) return row.win;
    if (cc == "NL" || cc == "DE" || cc == "SE" || cc == "NO" || cc == "IT" || cc == "CH" || cc == "AT") return L"W. Europe Standard Time";
    if (cc == "FR" || cc == "ES" || cc == "BE" || cc == "DK") return L"Romance Standard Time";
    if (cc == "GB" || cc == "IE" || cc == "PT") return L"GMT Standard Time";
    if (cc == "RU") return L"Russian Standard Time";
    if (cc == "FI" || cc == "UA" || cc == "EE" || cc == "LV" || cc == "LT") return L"FLE Standard Time";
    if (cc == "PL") return L"Central European Standard Time";
    if (cc == "US") return L"Eastern Standard Time";
    if (cc == "CA") return L"Eastern Standard Time";
    if (cc == "JP") return L"Tokyo Standard Time";
    if (cc == "CN" || cc == "HK") return L"China Standard Time";
    if (cc == "SG") return L"Singapore Standard Time";
    if (cc == "AU") return L"AUS Eastern Standard Time";
    if (cc == "IL") return L"Israel Standard Time";
    if (cc == "TR") return L"Turkey Standard Time";
    if (cc == "IN") return L"India Standard Time";
    if (cc == "AE") return L"Arabian Standard Time";
    if (cc == "SA") return L"Arab Standard Time";
    if (cc == "BR") return L"E. South America Standard Time";
    if (cc == "MX") return L"Central Standard Time (Mexico)";
    if (cc == "AR") return L"Argentina Standard Time";
    if (cc == "CL") return L"Pacific SA Standard Time";
    if (cc == "ZA") return L"South Africa Standard Time";
    if (cc == "EG") return L"Egypt Standard Time";
    if (cc == "KR") return L"Korea Standard Time";
    if (cc == "TW") return L"Taipei Standard Time";
    if (cc == "NZ") return L"New Zealand Standard Time";
    if (cc == "KZ") return L"Central Asia Standard Time";
    if (cc == "BY") return L"Belarus Standard Time";
    if (cc == "GE") return L"Georgian Standard Time";
    if (cc == "AM") return L"Caucasus Standard Time";
    if (cc == "MD") return L"E. Europe Standard Time";
    if (cc == "RS") return L"Central Europe Standard Time";
    if (cc == "HR") return L"Central European Standard Time";
    if (cc == "SI") return L"Central Europe Standard Time";
    if (cc == "IS") return L"Greenwich Standard Time";
    if (cc == "LU") return L"W. Europe Standard Time";
    if (cc == "MT") return L"W. Europe Standard Time";
    if (cc == "ID") return L"SE Asia Standard Time";
    if (cc == "MY" || cc == "PH") return L"Singapore Standard Time";
    if (cc == "TH" || cc == "VN") return L"SE Asia Standard Time";
    return L"UTC";
}

QHash<QString, GEOID> geoIsoMap;
BOOL CALLBACK collectGeoId(GEOID id) {
    wchar_t iso[8] = {};
    if (GetGeoInfoW(id, GEO_ISO2, iso, 8, 0) > 0) geoIsoMap.insert(QString::fromWCharArray(iso).toUpper(), id);
    return TRUE;
}

GEOID geoIdForCountry(const QString& cc) {
    static bool ready = false;
    if (!ready) {
        EnumSystemGeoID(GEOCLASS_NATION, 0, collectGeoId);
        ready = true;
    }
    return geoIsoMap.value(cc.toUpper(), 0);
}

QString countryFromGeo(GEOID id) {
    wchar_t iso[8] = {};
    if (id && GetGeoInfoW(id, GEO_ISO2, iso, 8, 0) > 0) return QString::fromWCharArray(iso).toUpper();
    return {};
}

bool readWindowsZone(const wchar_t* keyName, DYNAMIC_TIME_ZONE_INFORMATION& dtz) {
    std::wstring path = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\";
    path += keyName;
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return false;
    BYTE tzi[64] = {};
    DWORD n = sizeof(tzi), typ = 0;
    bool ok = RegQueryValueExW(key, L"TZI", nullptr, &typ, tzi, &n) == ERROR_SUCCESS && n >= 44;
    wchar_t stdName[32] = {}, dltName[32] = {};
    DWORD ns = sizeof(stdName);
    RegQueryValueExW(key, L"Std", nullptr, &typ, (BYTE*)stdName, &ns);
    ns = sizeof(dltName);
    RegQueryValueExW(key, L"Dlt", nullptr, &typ, (BYTE*)dltName, &ns);
    RegCloseKey(key);
    if (!ok) return false;
    ZeroMemory(&dtz, sizeof(dtz));
    dtz.Bias = *reinterpret_cast<LONG*>(tzi);
    dtz.StandardBias = *reinterpret_cast<LONG*>(tzi + 4);
    dtz.DaylightBias = *reinterpret_cast<LONG*>(tzi + 8);
    std::memcpy(&dtz.StandardDate, tzi + 12, sizeof(SYSTEMTIME));
    std::memcpy(&dtz.DaylightDate, tzi + 28, sizeof(SYSTEMTIME));
    wcsncpy(dtz.StandardName, stdName, 31);
    wcsncpy(dtz.DaylightName, dltName, 31);
    wcsncpy(dtz.TimeZoneKeyName, keyName, 127);
    return true;
}

void restoreSavedTime() {
    bool restored = false;
    QFile f(timeBackupPath());
    if (f.open(QIODevice::ReadOnly)) {
        TimeBackup bak;
        if (f.read(reinterpret_cast<char*>(&bak), sizeof(bak)) != (qint64)sizeof(bak) || bak.magic != 0x315A4D54) {
            f.close();
            QFile::remove(timeBackupPath());
        } else {
            f.close();
            SetDynamicTimeZoneInformation(&bak.tz);
            if (bak.geoid) SetUserGeoID((GEOID)bak.geoid);
            QFile::remove(timeBackupPath());
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"intl", SMTO_ABORTIFHUNG, 200, nullptr);
            restored = true;
        }
    }
    if (restoreMaskedLocale()) restored = true;
    if (restoreMaskedBrowserFiles()) restored = true;
    if (restoreMaskedEnv()) restored = true;
    if (restored) maskLog("Маскировка снята.");
}

bool applyRegionTime(const wchar_t* zone, GEOID geo) {
    DYNAMIC_TIME_ZONE_INFORMATION dtz{};
    if (!readWindowsZone(zone, dtz)) return false;
    if (!QFile::exists(timeBackupPath())) {
        TimeBackup bak;
        bak.geoid = (uint32_t)GetUserGeoID(GEOCLASS_NATION);
        GetDynamicTimeZoneInformation(&bak.tz);
        QDir().mkpath(dataDir());
        QFile f(timeBackupPath());
        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write(reinterpret_cast<const char*>(&bak), sizeof(bak));
    }
    BOOL tzOk = SetDynamicTimeZoneInformation(&dtz);
    BOOL geoOk = geo ? SetUserGeoID(geo) : FALSE;
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"intl", SMTO_ABORTIFHUNG, 200, nullptr);
    return tzOk || geoOk;
}

// PlaceZone объявлен в client_mask.hpp.
QHash<QString, PlaceZone> placeByIp;
std::mutex placeMu;

// Язык браузера живёт в его файлах и читается только при запуске. Браузер,
// который уже работает, держит прежний язык в памяти и при случае
// перезаписывает файлы обратно. Поэтому подключённый клиент следит: как
// только все браузеры закрылись, файлы снова получают маскировку, и
// следующее открытие браузера уже подставляет язык сервера.
std::atomic<bool> gMaskBrowserDirty{true};
std::atomic<bool> gMaskBrowserWasRunning{false};
std::mutex gAutoMu;
QString gAutoProfile;  // "<страна>|<IANA>" текущего выходного узла для профиля «авто»

QString autoMaskProfile() {
    std::lock_guard<std::mutex> g(gAutoMu);
    return gAutoProfile;
}

void setAutoMaskProfile(const QString& v) {
    std::lock_guard<std::mutex> g(gAutoMu);
    gAutoProfile = v;
}

namespace {
std::mutex gChainProfMu;
ChainTimeProfileFn gChainProfile;
}

void setChainTimeProfileResolver(ChainTimeProfileFn fn) {
    std::lock_guard<std::mutex> g(gChainProfMu);
    gChainProfile = std::move(fn);
}

QString resolveTimeProfile(const QString& raw) {
    if (raw == "auto") return autoMaskProfile();
    if (!raw.startsWith("chain:")) return raw;
    bool num = false;
    const int uid = raw.mid(6).toInt(&num);
    if (!num) return {};
    ChainTimeProfileFn fn;
    {
        std::lock_guard<std::mutex> g(gChainProfMu);
        fn = gChainProfile;
    }
    return fn ? fn(uid) : QString();
}

bool maskBrowserFilesApplied(const QString& tag) {
    const QString selected = browserSelectedLanguages(tag);
    const QString accept = browserAcceptLanguages(tag);
    int checked = 0;
    for (const BrowserProfileFile& file : chromiumLocalStateFiles()) {
        QFile f(file.path);
        if (!f.open(QIODevice::ReadOnly)) continue;
        QJsonParseError err{};
        QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &err);
        f.close();
        if (err.error != QJsonParseError::NoError || !doc.isObject()) return false;
        QJsonObject intl = doc.object().value("intl").toObject();
        if (intl.value("app_locale").toString() != tag) return false;
        checked++;
    }
    for (const BrowserProfileFile& file : chromiumProfileFiles()) {
        QFile f(file.path);
        if (!f.open(QIODevice::ReadOnly)) continue;
        QJsonParseError err{};
        QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &err);
        f.close();
        if (err.error != QJsonParseError::NoError || !doc.isObject()) return false;
        QJsonObject intl = doc.object().value("intl").toObject();
        if (intl.value("selected_languages").toString() != selected) return false;
        if (intl.contains("accept_languages") && intl.value("accept_languages").toString() != accept) return false;
        checked++;
    }
    for (const QString& jsPath : firefoxUserJsFiles()) {
        QFile f(jsPath);
        if (!f.open(QIODevice::ReadOnly)) continue;
        const QString text = QString::fromUtf8(f.readAll());
        f.close();
        if (!text.contains("// Lazeyka mask begin") || !text.contains(tag)) return false;
        checked++;
    }
    (void)checked;
    return true;
}

QString maskProfileTag() {
    QString profile;
    bool want = true;
    {
        std::lock_guard<std::mutex> g(settingsMu);
        profile = GSettings.timeProfile.trimmed();
        want = GSettings.maskBrowsers;
    }
    if (!want || profile.isEmpty() || profile == "native") return {};
    profile = resolveTimeProfile(profile);
    if (profile.isEmpty()) return {};
    return bcp47ForCountry(profile.section('|', 0, 0));
}

// Вызывается таймером окна while подключено. Пока браузеры открыты, файлы
// не трогаем (они всё равно будут перезаписаны), а как только закрылись —
// возвращаем маскировку, чтобы следующее открытие было с языком сервера.
void maskBrowserTick() {
    static QSet<QString> lastRunning;
    if (!S) return;
    bool enabled = false;
    { std::lock_guard<std::mutex> g(S->mu); enabled = S->enabled; }
    if (!enabled) {
        lastRunning.clear();
        gMaskBrowserDirty = true;
        gMaskBrowserWasRunning = false;
        return;
    }
    const QString tag = maskProfileTag();
    if (tag.isEmpty()) {
        lastRunning.clear();
        return;
    }
    const QSet<QString> running = runningBrowserExes();
    const bool justChanged = (running != lastRunning);
    lastRunning = running;
    gMaskBrowserWasRunning = !running.isEmpty();
    if (!justChanged && !gMaskBrowserDirty.load()) return;
    gMaskBrowserDirty = false;
    // Применяем только к браузерам, которых сейчас нет в памяти: открытый
    // браузер держит язык в памяти и перезапишет файлы при выходе. Так
    // закрыли именно Yandex — его файлы получат маскировку, даже если
    // Firefox ещё открыт, и наоборот.
    if (applyMaskedBrowsers(tag, true))
        maskLog("Маскировка: браузер закрыт, язык снова применён. Откройте его заново.");
}

void syncRegionTime(bool connected) {
    QString profile = "native";
    bool maskLocale = true, maskBrowsers = true, maskEnv = true;
    {
        std::lock_guard<std::mutex> g(settingsMu);
        profile = GSettings.timeProfile.trimmed();
        maskLocale = GSettings.maskLocale;
        maskBrowsers = GSettings.maskBrowsers;
        maskEnv = GSettings.maskEnv;
    }
    if (!connected || profile.isEmpty() || profile == "native") {
        restoreSavedTime();
        return;
    }
    if (profile == "auto" || profile.startsWith("chain:")) {
        profile = resolveTimeProfile(profile);
        if (profile.isEmpty()) return;  // страна нужного сервера ещё не определилась
    }
    QString cc = profile.section('|', 0, 0);
    QString iana = profile.section('|', 1, 1);
    GEOID geo = geoIdForCountry(cc);
    const wchar_t* zone = windowsZoneName(iana, cc);
    if (!applyRegionTime(zone, geo)) logm("Не удалось переключить время компьютера на регион сервера.");
    else logm(QString("Время компьютера переключено на регион %1.").arg(cc));
    if (!maskLocale && !maskBrowsers && !maskEnv) return;
    // Язык Windows и браузеров — под страну выбранного профиля времени.
    QString tag = bcp47ForCountry(cc);
    bool localeOk = true, browserOk = true;
    QString appliedTag;
    if (maskLocale) {
        localeOk = applyMaskedLocale(cc, &appliedTag);
        if (localeOk && !appliedTag.isEmpty()) tag = appliedTag;
    } else {
        restoreMaskedLocale();  // настройку выключили — вернуть прежний язык
    }
    if (maskBrowsers) browserOk = applyMaskedBrowsers(tag);
    else restoreMaskedBrowserFiles();
    gMaskBrowserDirty = true;
    gMaskBrowserWasRunning = false;
    if (maskEnv) applyMaskedEnv();
    else restoreMaskedEnv();
    if (!maskLocale && !maskBrowsers) return;
    QStringList bits;
    if (maskLocale) bits << QString("язык %1").arg(localeOk ? tag : QString("не изменён"));
    bits << QString("регион %1").arg(cc);
    if (maskBrowsers) bits << QString("браузеры под %1").arg(browserOk ? tag : QString("не изменены"));
    logm("Маскировка: " + bits.join(", ") + ".");
}
#endif  // _WIN32
