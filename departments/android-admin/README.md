## Отдел: Android-админка

**Что делает:** админка узлов «Лазейки» (`ru.lazeyka.panel`) — обзор,
серверы, клиенты, подключения, фильтр, веб-панель, настройки, журнал,
обновление, справка, конфигурация.

**Код отдела (физические пути):**

- `android-admin/` — Gradle-проект целиком
- `android-admin/app/src/main/java/ru/lazeyka/panel/` — `MainActivity.kt`
  (шторка из 8 пунктов, шапка, смена сервера и темы), `Api.kt` (HTTPS к
  админ-API со штатной проверкой сертификата и имени), `Base.kt`, `Bg.kt`,
  `Ui.kt`, `Fmt.kt`, `Store.kt`, `Model.kt`, `*Fragment.kt`, `WorldMapView.kt`
- `secrets/signing.properties`, `secrets/lazeyka-release.keystore`,
  `secrets/lineage.bin` — подпись (в `.gitignore`, в отчёт не выносить)

**Сборка и проверка:**

```powershell
$env:JAVA_HOME = 'F:\my_proxy\tools\jdk-17.0.21.1+2'
& C:\gradle-8.10.2\bin\gradle.bat -p F:\my_proxy\android-admin assembleRelease --console=plain
```

**Подпись:** свой release-ключ `CN=Lazeyka` плюс `SigningCertificateLineage`.
APK подписывается отдельным шагом:

```
apksigner sign --next-signer ... --lineage secrets\lineage.bin
```

Без lineage Android отказал бы в установке поверх версий 0.5–0.18,
подписанных отладочным ключом. Проверять обновление **поверх предыдущей
версии** (`adb install -r`), а не только чистую установку.

**Границы ответственности:**

Входит: приложение `ru.lazeyka.panel`, его экраны, стиль и выпуск APK.

Не входит: клиент `ru.lazeyka.app` (отдел `android-client`), серверный
админ-API (отдел `server`) — админка только вызывает его. Паритет экранов
админки с клиентом — `docs/ПАРИТЕТ-ИНТЕРФЕЙСА.md`.

**Журнал отдела:** `JOURNAL.md` (рядом)
