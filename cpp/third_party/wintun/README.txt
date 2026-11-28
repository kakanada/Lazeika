Wintun 0.14.1
=============

Официальный TUN-драйвер Wintun (https://www.wintun.net/) от WireGuard LLC.
Используется службой-помощником TUN-режима Windows-клиента «Лазейки»
(cpp/src/tun_helper.cpp, сборка myproxy-tun). Сам драйвер в систему при
сборке не устанавливается: установка — только через `myproxy-tun.exe
--install` (и только по явной команде пользователя).

Что лежит в каталоге
--------------------

  amd64/wintun.dll     подписанная DLL драйвера для x86-64
  include/wintun.h     официальный заголовок API (для точных сигнатур; в
                       библиотеку не линкуется, функции берутся через
                       LoadLibrary/GetProcAddress)
  LICENSE.txt          лицензия на предварительно собранные бинарники
                       (permissive, не GPL; полный текст — в файле)

Источник и контрольные суммы
----------------------------

  Скачано:   https://www.wintun.net/builds/wintun-0.14.1.zip
  Дата:      28 ноября 2026
  zip sha256:   07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
  amd64/wintun.dll sha256:
                e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce
  include/wintun.h sha256:
                510a5984fbf73efd21a61ada60edfe05e1a38a77c8c47f6d62e0ab1cdbdd460f

Контрольная сумма zip сверена с сайтом wintun.net; подпись amd64/wintun.dll
проверена Authenticode: CN=WireGuard LLC, статус Valid.

Версия API, которую использует myproxy-tun (0.14.1)
---------------------------------------------------

  WintunCreateAdapter / WintunOpenAdapter / WintunCloseAdapter
  WintunGetAdapterLuid
  WintunStartSession / WintunEndSession / WintunGetReadWaitEvent
  WintunReceivePacket / WintunReleaseReceivePacket
  WintunAllocateSendPacket / WintunSendPacket
  WintunGetRunningDriverVersion / WintunSetLogger (диагностика)

Особенности, важные для службы
------------------------------

* WintunCloseAdapter удаляет адаптер, если он был создан через
  WintunCreateAdapter в этом же процессе. Отдельной функции «удалить
  адаптер» в API нет; для «осиротевшего» адаптера (после падения службы)
  используется удаление PnP-устройства `SWD\WINTUN\{GUID}` через SetupAPI
  (DIF_REMOVE) — см. RemoveWintunDevice в tun_helper.cpp.
* Тунельный тип адаптера — "Lazeyka", имя — первый свободный из
  "Ethernet 2", "Ethernet 3", ... (чтобы не конфликтовать с обычными
  адаптерами Windows, которые обычно называются "Ethernet").
* Wintun — L3-адаптер: в него ходят IP-пакеты (IPv4/IPv6), без Ethernet- и
  ARP-заголовков. Пакеты передаются службой клиенту по named pipe как есть;
  TCP/IP-стек — отдельный, будущий этап, в этой части его нет.

См. также
---------

  cpp/src/tun_helper.hpp — протокол named pipe и клиентский API;
  cpp/src/tun_helper.cpp — служба, снимок сети, откат, установка.
