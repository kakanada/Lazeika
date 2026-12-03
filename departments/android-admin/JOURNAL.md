# Журнал отдела Android-админка

## Состояние на 03.12.2026

Админка 0.21 / код 21 (`android-admin/app/build.gradle.kts`), раздаётся всеми
узлами. Подпись — свой release-ключ `CN=Lazeyka` плюс lineage.

## Что сделано

- (заполняется по мере работы)

## Что осталось

- (заполняется по мере работы)

## Решения и почему

- 0.21 перешла на свой release-ключ с `SigningCertificateLineage`: отладочный
  ключ в release-сборке (`debuggable=false`) — типичный признак перепакованного
  APK, за который цепляется Play Protect.

## Грабли и обходы

- Без lineage Android отказывает в установке поверх 0.5–0.18 (они подписаны
  отладочным ключом). `apksigner sign --next-signer … --lineage secrets\lineage.bin`.
- Проверять `adb install -r` поверх предыдущей версии, а не чистую установку.

## Ограничения

- Ключи и пароли (`secrets/signing.properties`, `secrets/*.keystore`,
  `secrets/lineage.bin`) в чат, коммит и документацию не выносить.
- Паритет экранов с клиентом — по `docs/ПАРИТЕТ-ИНТЕРФЕЙСА.md`.
