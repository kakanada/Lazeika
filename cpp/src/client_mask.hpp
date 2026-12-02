#pragma once
// Маскировка под сервер: язык и регион Windows, профили браузеров, переменные
// среды с прокси, часовой пояс. Перед первой правкой снимки кладутся в
// locale-backup.bin / mask-backup.json / time-backup.bin, а *_restore()
// возвращают всё назад байт-в-байт.
//
// Здесь только Windows-часть: реестр, файлы браузеров, системное время.
#include "client_types.hpp"
#include <functional>

#ifdef _WIN32

struct LocaleFieldValue {
    std::wstring name;
    enum Kind { Str, Dec, Hex } kind;
    std::wstring text;   // как значение вернула Windows
    DWORD number = 0;    // то же в виде числа
};

struct BrowserProfileFile {
    QString path;
    QString exe;
    QString label;
};

struct ChromiumBase {
    QString dir;
    QString exe;
    QString label;
};

// Снимок часового пояса: magic «TMZ1», прежний GEOID и полное описание зоны.
struct TimeBackup {
    uint32_t magic = 0x315A4D54;
    uint32_t geoid = 0;
    DYNAMIC_TIME_ZONE_INFORMATION tz{};
};

// Кеш «страна/зона по адресу узла» для меню времени: наполняется фоном в окне,
// читается и модулем времени, и окном (показ часов на кнопке сервера).
struct PlaceZone {
    QString cc, country, iana;
    int offset = 0;
};
extern QHash<QString, PlaceZone> placeByIp;
extern std::mutex placeMu;

// Снять ручную правку Firefox (user.js) перед взятием маскировки.
void undoFirefoxOverride();

QString localeBackupPath();
QString maskBackupPath();
QString bcp47ForCountry(const QString& ccRaw);
bool localeIsAvailable(const QString& tag);
QString browserSelectedLanguages(const QString& tag);
QString browserAcceptLanguages(const QString& tag);

bool saveLocaleSnapshot();
void collectLocaleValues(const std::wstring& wtag, std::vector<LocaleFieldValue>& out);
bool writeLocaleValue(HKEY key, const LocaleFieldValue& v);
bool applyMaskedLocale(const QString& cc, QString* appliedTag = nullptr);
bool restoreMaskedLocale();

QSet<QString> runningBrowserExes();
QString browserLabel(const QString& exe);
QVector<ChromiumBase> chromiumBases();
QVector<BrowserProfileFile> chromiumProfileFiles();
QVector<BrowserProfileFile> chromiumLocalStateFiles();
QStringList firefoxUserJsFiles();
QString firefoxMaskBlock(const QString& tag);
QString withoutFirefoxMaskBlock(QString text);

bool loadMaskBackup(QJsonObject& out);
bool saveMaskBackup(const QJsonObject& obj);
QString maskBackupDir();
int findMaskEntry(const QJsonArray& entries, const QString& path);
QString nextMaskOrigName(const QJsonArray& entries);
bool saveOriginalFile(const QString& src, const QString& origName, bool* existed);
bool restoreOriginalFile(const QString& dst, const QString& origName, bool existed);
bool ensureMaskSnapshot(const QString& path, const QString& exe, const QString& label,
                        QJsonArray& entries);
bool writeMaskJson(const QString& path, const QJsonObject& root);
bool writeMaskText(const QString& path, const QString& text);
bool maskJsonIntlFile(const BrowserProfileFile& file, QJsonArray& entries,
                      const std::function<void(QJsonObject&)>& mutate);
bool applyMaskedBrowsers(const QString& tag, bool onlyIdle = false);

QString envProxyNoDomains();
bool applyMaskedEnv();
bool restoreMaskedBrowserFiles();
int restoreMaskedEnvEntries(const QJsonArray& env, bool& changed);
bool restoreMaskedEnv();

QString timeBackupPath();
const wchar_t* windowsZoneName(const QString& iana, const QString& cc);
BOOL CALLBACK collectGeoId(GEOID id);
GEOID geoIdForCountry(const QString& cc);
QString countryFromGeo(GEOID id);
bool readWindowsZone(const wchar_t* keyName, DYNAMIC_TIME_ZONE_INFORMATION& dtz);
void restoreSavedTime();
bool applyRegionTime(const wchar_t* zone, GEOID geo);

QString autoMaskProfile();
void setAutoMaskProfile(const QString& v);
// Профиль времени может быть привязан к конкретной цепочке («chain:<uid>»).
// Окно знает, какой сервер стоит последним в цепочке, а этот модуль — как из
// страны получить часовой пояс: разрешение идёт через переданную функцию.
using ChainTimeProfileFn = std::function<QString(int)>;
void setChainTimeProfileResolver(ChainTimeProfileFn fn);
// «auto», «chain:<uid>» или готовый «страна|зона» → «страна|зона» (пусто,
// если страна ещё не определилась).
QString resolveTimeProfile(const QString& raw);
bool maskBrowserFilesApplied(const QString& tag);
QString maskProfileTag();
void maskBrowserTick();
void syncRegionTime(bool connected);

#endif  // _WIN32
