# Play Protect: правила для приложений проекта

Play Protect блокирует APK по вердикту PHA (Potentially Harmful Application).
Вердикт ставится по паре «пакет + подпись + поведение», а не по тому, есть ли
приложение в Google Play. Ниже — какая категория нам грозит и как её не
получить.

## 1. Наша категория: Hostile downloader

Формулировка Google (дословно): «Code that isn't in itself potentially
harmful, but downloads other PHAs». Признак срабатывает, если есть основания
считать, что код создан распространять PHA, **и** код «could download and
install apps», либо не менее 5% скачанных им приложений — PHA (порог 500
наблюдений).

Практический смысл для нас: опасна не загрузка APK сама по себе, а **пара**
«скачивает APK + умеет его устанавливать», то есть наличие разрешения
`REQUEST_INSTALL_PACKAGES` рядом с собственным загрузчиком обновлений.

Клиент проекта (`ru.lazeyka.app`) эту пару имеет и раздаётся как debug-сборка
с согласованными ключом и флагом `debuggable=true` — Play Protect его не
трогает. Ломать это нельзя.

## 2. Что НЕ является признаком

- **Debug-подпись.** Сама по себе отладочная подпись претензий не вызывает,
  если сборка действительно `debuggable=true`. Опасна несогласованность:
  debug-сертификат при `debuggable=false` выглядит как перепакованный APK —
  именно на этом админка до 0.18 и попала под блокировку.
- **Самоподписанный сертификат.** Android и Play Protect не требуют
  сертификата от удостоверяющего центра; важен lineage для обновлений.
- **Отсутствие приложения в Google Play.** Распространение APK с узлов
  вердикта не создаёт; проверяется поведение кода, а не магазин.
- **Разрешение `INTERNET`.** Само по себе вердикта не создаёт: это штатное
  сетевое разрешение, оно есть почти у любого приложения.

## 3. Правило проекта

- В админке (`android-admin/`, пакет `ru.lazeyka.panel`) разрешения
  `REQUEST_INSTALL_PACKAGES` быть **не должно**: пара «скачивает APK + умеет
  ставить» — это и есть формальный признак Hostile downloader.
- Обновление админки скачивает системный `DownloadManager` в общую папку
  «Загрузки»; он же показывает уведомление «Загрузка завершена», установку по
  нему открывает система. Приложению остаётся сверить `sha256` с JSON и
  объяснить человеку, куда нажать.
- Если системный менеджер загрузок недоступен — запасной путь: скачать
  внутри приложения в «Загрузки», открывать файловым менеджером.
- Пакет `ru.lazeyka.admin` не воскрешать: он получил жёсткий PHA-вердикт.
- Целостность обновления держится на сверке `sha256` из JSON версии, а не на
  отключённой проверке TLS-имени (TOFU-pinning из админки убран намеренно).

### 3а. Текущее расхождение с правилом (02.12.2026)

На момент написания документа дерево правило **нарушает**: в
`android-admin/app/src/main/AndroidManifest.xml:5-8` разрешение
`REQUEST_INSTALL_PACKAGES` снова объявлено, `FileProvider` и `file_paths.xml`
возвращены, `UpdateFragment.kt:26-31` описывает установку через
`ACTION_VIEW` на `application/vnd.android.package-archive`, и собранный
`app-release.apk` (02.12.2026 20:21) содержит это разрешение — проверено
`aapt2 dump permissions`.

Это расходится с решением, принятым для версии 0.19, и с описанием в
`docs/АДМИНКА-ANDROID.md:349-352`. Прежняя схема была заменена на
`DownloadManager` именно после блокировки Play Protect. Поэтому:

- такую сборку не публиковать и не раздавать, пока пользователь явно не
  решил, что возврат к прямой установке допустим;
- в отчёте по любой задаче вокруг обновлений указывать фактическое состояние
  манифеста и дату сборки APK, а не ссылаться на этот документ;
- если правило меняется, первым правится этот раздел и
  `docs/АДМИНКА-ANDROID.md`, потом код.

## 4. Как проверить APK

```powershell
# разрешения — INTERNET должен быть единственным
& C:\asdk\build-tools\34.0.0\aapt2.exe dump permissions F:\my_proxy\android-admin\app\build\outputs\apk\release\app-release.apk

# пакет и версия
& C:\asdk\build-tools\34.0.0\aapt2.exe dump badging F:\my_proxy\android-admin\app\build\outputs\apk\release\app-release.apk |
  Select-String 'package:|versionCode'

# подпись: ожидается CN=Lazeyka, у админки — плюс lineage
$env:JAVA_HOME = 'F:\my_proxy\tools\jdk-17.0.21.1+2'
& C:\asdk\build-tools\34.0.0\apksigner.bat verify --print-certs F:\my_proxy\android-admin\app\build\outputs\apk\release\app-release.apk
```

Строка `uses-permission: name='android.permission.REQUEST_INSTALL_PACKAGES'`
в выводе админки — стоп-сигнал: разбираться до публикации, а не после.

Манифесты в дереве (источник правды):
`android-admin/app/src/main/AndroidManifest.xml` — только `INTERNET`;
`android/app/src/main/AndroidManifest.xml` — клиент, `REQUEST_INSTALL_PACKAGES`
имеет намеренно.

## 5. Ссылки

- Категории PHA, раздел Hostile downloaders —
  https://developers.google.com/android/play-protect/phacategories
- Общее описание PHA —
  https://developers.google.com/android/play-protect/potentially-harmful-applications
- Форма «Report a PHA» (тот же канал, чтобы оспорить ложный вердикт; ссылка
  на Android Security Malware Report Form) —
  https://developers.google.com/android/play-protect/pha-reporting
- `DownloadManager`, штатная загрузка файлов —
  https://developer.android.com/reference/android/app/DownloadManager

Прежний адрес формы `support.google.com/googleplay/android-developer/contact/playprotect`
отдаёт 404 — не использовать. Апелляция идёт через форму «Report a PHA» и
поддержку Play Console; в обращении указывать пакет, `sha256` APK, отпечаток
сертификата и описание, почему установку выполняет система, а не приложение.

## 6. Чек-лист

- [ ] `aapt2 dump permissions` по админке показывает только `INTERNET` (в снимке 02.12.2026 — не так, см. §3а).
- [ ] В манифесте админки нет `REQUEST_INSTALL_PACKAGES` (проверено в дереве).
- [ ] `FileProvider` / `file_paths.xml` для раздачи APK не возвращены.
- [ ] Скачивание идёт через `DownloadManager`, сверка `sha256` на месте.
- [ ] Debug-сборка клиента осталась `debuggable=true` с отладочным ключом.
- [ ] Release-админка подписана `CN=Lazeyka` + lineage, `debuggable=false`.
- [ ] Пакет админки — `ru.lazeyka.panel`, не `ru.lazeyka.admin`.
- [ ] В отчёте есть вывод `aapt2 dump permissions` и `apksigner verify`.
