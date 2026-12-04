## Отдел: ПК-клиент и Windows

**Что делает:** Windows-клиент `myproxy.exe` — окно со списком серверов,
системный прокси, TUN-режим и маскировка — вместе со службой `LazeykaTun`,
которая поднимает адаптер, правит маршруты и откатывает сеть.

**Код отдела (физические пути):**

- `cpp/src/desktop.cpp` — точка входа клиента (только разбор argv)
- `cpp/src/client_*.cpp` и `cpp/src/client_*.hpp` — окно (`client_ui`), TUN
  (`client_tun`), цепочки, маскировка, системный прокси, настройки, потоки,
  журнал, API, версия
- `cpp/src/tun_stack.cpp` — userspace TCP/UDP/DNS для TUN
- `cpp/src/tap_device.hpp` — канальный уровень TAP: кадры Ethernet, ARP,
  `TAP_IOCTL_*` (L2 живёт в службе, а не в клиенте)
- `cpp/src/tun_helper.cpp` — служба `LazeykaTun`: адаптер, маршруты, откат сети
- `cpp/src/qtpipe.cpp`
- `cpp/CMakeLists.txt`, `cpp/bump_version.cmake`
- `cpp/build-win/` — дерево сборки и готовый `myproxy.exe`

**Сборка и проверка:**

```powershell
$env:PATH = 'C:\Qt\Tools\mingw1310_64\bin;' + $env:PATH
cmake --build cpp\build-win --config Release
```

Перед линковкой остановить `myproxy.exe` — иначе файл занят. Qt **6.8.3 LTS**
mingw из `C:\Qt68\6.8.3\mingw_64` (кеш дерева на неё настроен). Qt 6.11.1
оставлена для откатa и на этой машине даёт падения потоков `0xc0000005` в
`Qt6Core.dll+0x26988c` — собирать на ней нельзя, разбор в
`docs/журнал/crash-loop.md`.

После правки обязательно проверить, что при выключенном прокси реестр
возвращается к прежнему состоянию (на этом ПК Throne на `127.0.0.1:2080`,
сейчас выключен), а маскировка языка, браузеров и переменных среды снимается
байт-в-байт. Подробности — `docs/МАСКИРОВКА-WINDOWS.md`, устройство модулей —
`docs/КЛИЕНТ-WINDOWS.md`, TUN — `docs/TUN-РЕЖИМ.md` и `docs/ОТЛАДКА-TUN.md`.

**Требование: установленный драйвер TAP-Windows.** С 04.12.2026 TUN-режим
работает через драйвер **TAP-Windows6 9.27.0** (OpenVPN, WHQL-подпись
Microsoft), а не Wintun. Клиент адаптер не создаёт, а находит уже
установленный по `NetCfgInstanceId`, поэтому **без драйвера TUN не
включается вообще**; обычный прокси-режим работает и без него.

Порядок установки (нужен администратор):

```cmd
pnputil /add-driver "<путь>\tap-windows6\amd64\OemVista.inf" /install
devcon.exe install "<путь>\tap-windows6\amd64\OemVista.inf" tap0901
```

Файлы драйвера — `dist.win10.zip` с GitHub `OpenVPN/tap-windows6` (в архиве
`amd64/`: `OemVista.inf`, `tap0901.sys`, `tap0901.cat`, `devcon.exe`).
Подпись проверять `Get-AuthenticodeSignature`: у `.sys` и `.cat` — `Valid`,
издатель `CN=Microsoft Windows Hardware Compatibility Publisher`; у `.inf`
подписи нет и быть не должно, подписан каталог. В проекте установка идёт
через задачу `LazeykaElevated` (`elevated.cmd` + `Start-ScheduledTask`), как
и прочие действия с правами администратора.

Почему TAP, а не Wintun: у Wintun нет MAC и тип среды `NdisMediumIP`,
поэтому окно «Состояние» в «Сетевых подключениях» не создавалось вовсе. У TAP
настоящий MAC, `MediaType = 802.3`, работают «Состояние» и «Сведения» с
настоящей DHCP-арендой. Разбор с числами — `docs/журнал/tap-driver.md`.

**Границы ответственности:**

Входит: всё, что видит пользователь на ПК, и служба `LazeykaTun`.

Не входит: серверная часть (отдел `server`), оба Android-приложения.

**Внимание, общий код.** `wire`, `crypto`, `net`, `h2client`, `util` общие с
сервером — только по согласованию с отделом `server`.

**Жёсткое правило проекта:** клиент правится только по прямой просьбе
пользователя. Без такой просьбы — не трогать.

**Журнал отдела:** `JOURNAL.md` (рядом)
