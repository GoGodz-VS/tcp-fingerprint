# tcp-fingerprint

Управляемый TCP/IP-отпечаток сервера под выбранную ОС — Debian 12 / 13, bash, без установки
(кроме `tcpdump` для верификации и `nftables` для IP ID/stealth — меню предложит поставить
их само).

Скрипт заставляет **исходящий** TCP-трафик сервера выглядеть для пассивных детекторов
(DPI-системы, p0f, JA4T, browserleaks и т.п.) как трафик Windows, Android или iPhone.
Типичное применение — выходная нода VPN/proxy: сайты видят «обычного пользователя»,
а не Linux-сервер.

## Одна команда: интерактивное меню и установка в систему

```bash
bash -c "$(wget -qO- --timeout=15 --tries=2 https://raw.githubusercontent.com/GoGodz-VS/tcp-fingerprint/main/tcp-fingerprint.sh)"
```

Скрипт исполняется **из памяти** — в системе не остаётся даже временного файла, при этом
stdin свободен и меню работает. Откроется цветное меню (apply / status / verify / uninstall).
Установка в систему — пункт 9: после неё доступна команда `tcp-fingerprint` из любого места.

## Одна команда, без установки (сразу применить пресет)

```bash
wget -qO- --timeout=15 --tries=2 https://raw.githubusercontent.com/GoGodz-VS/tcp-fingerprint/main/tcp-fingerprint.sh \
  | bash -s -- apply windows --exit-ip 203.0.113.10 -y
```

или через curl:

```bash
curl -fsSL --max-time 30 https://raw.githubusercontent.com/GoGodz-VS/tcp-fingerprint/main/tcp-fingerprint.sh \
  | bash -s -- apply windows --exit-ip 203.0.113.10 -y
```

`--exit-ip` — выходящий IP (если VPN-трафик уходит с конкретного адреса): включает nft-страховку
TTL именно для него и калибровку окна с него как источника. **Не указывать IP можно** —
отпечаток будет корректным в любом случае (TTL/окно/WS применяются глобально через sysctl);
без `--exit-ip` не создаётся лишь nft-страховка и калибровка идёт с адреса default-маршрута.
После успешного apply скрипт сам напомнит перезагрузить сервер для контроля настройки
с чистой загрузки.

## Два режима: «без установки» и «установлен»

- **Одноразово (pipа)**: `wget -qO- ... | bash -s -- <команда>` — скачалось, выполнилось,
  в системе не осталось ничего (кроме применённых настроек).
- **Установленно**: `install` (командой или пунктом 9 меню) копирует скрипт в
  `/usr/local/sbin/tcp-fingerprint` — после этого доступна команда `tcp-fingerprint`
  из любого места. `uninstall` откатывает настройки и удаляет всё, включая саму
  установленную копию.

Запуск **без аргументов в терминале** открывает интерактивное цветное меню
(apply/status/verify/uninstall/install).

## Пресеты

| Пресет | TTL | Timestamps | Окно SYN | WScale | Порты (ephemeral) | IP ID | Совпадение с реальной ОС |
|---|---|---|---|---|---|---|---|
| `windows` | 128 | нет | 64240 | 8 | 49152-65535 | глобальный счётчик +1/пакет | **full** — JA4T неотличим от Win10/11: `64240_2-1-1-4-1-3_1460_8` |
| `android` | 64 | да | 65535 | 9 | 32768-60999 | нативный (не трогаем) | **full** — стек Linux ≈ Android, порядок опций совпадает |
| `iphone`  | 64 | да | 65535 | 4 | 49152-65535 | нативный (не трогаем) | **partial** — параметры совпадают, но порядок TCP-опций iOS (`mss,nop,ws,nop,nop,ts,sok,eol`) невоспроизводим через sysctl |
| `off` | — | — | — | — | — | — | восстановить оригинальные настройки сервера |

Эталоны: живые замеры (browserleaks JA4T) + база сигнатур [p0f](https://github.com/p0f/p0f)
и описание [JA4T (FoxIO)](https://foxio.io/blog/ja4t-tcp-fingerprinting).

⚠️ `iphone` жертвует скоростью: wscale 4 требует `rmem_max=512KB` → потолок окна ~1MB →
скорость **одного** соединения ≈ окно/RTT (при RTT 100мс ≈ 84 Мбит/с). Веб-сёрфинг (много
параллельных соединений) почти не страдает, один поток на большой файл — да.

## Команды

```
tcp-fingerprint                                   # интерактивное меню (только в TTY)
tcp-fingerprint apply <windows|android|iphone|off> [--exit-ip IP] [--mss-strict] [--stealth|--no-stealth] [-y]
tcp-fingerprint status                            # текущий пресет, значения ядра, stealth
tcp-fingerprint verify [--ip IP]                  # захват живого SYN, сверка 10 полей (PASS/FAIL)
tcp-fingerprint install                           # установить в /usr/local/sbin
tcp-fingerprint uninstall [-y]                    # вернуть всё как было и удалить файлы
```

`--mss-strict` — форсировать MSS 1460 через nft для exit IP (нужен `--exit-ip`). Нужен, когда
MTU интерфейса ≠ 1500: без него SYN рекламирует MSS = MTU−40 и отпечаток неполный.
При MTU ≠ 1500 без `--mss-strict` скрипт предупредит.

`--stealth` / `--no-stealth` — **по умолчанию ВКЛ**: входящие SYN/новый UDP/ping на exit IP
молча дропаются, как это выглядит у Windows за роутером (тишина снаружи — у ~99% реальных
Windows-машин: 90% сидят за NAT-роутерами, остальные — с Defender Firewall). Правило действует
только на трафик **к exit IP**: исходящий трафик и сервисы на других адресах сервера не
задеваются. На IP со слушающими сервисами stealth не включается (проверка `ss -tln` при apply).
Нюанс: при включённом stealth exit IP перестаёт отвечать на ping — учтите в диагностике.

`verify` сверяет 10 полей: TTL, окно, wscale, timestamps, ECN-флаги, SACK, MSS, **порядок
опций SYN**, **исходящий порт** (диапазон пресета) и **IP ID** (для `windows` — активность
nft-счётчика). Скрипт сам сбрасывает кэш `ip tcp_metrics` (иначе старый wscale кэшируется
по хостам-получателям).

## Сетевая активность (что уходит наружу)

| Когда | Что | Зачем |
|---|---|---|
| `apply`, `verify` | **HTTP GET `http://1.1.1.1/`** (curl, 1–5 запросов) | Сгенерировать настоящий исходящий SYN для замера/сверки отпечатка. Запрос пустой, DNS не используется (адрес IP-литералом) |
| `install`, пункт 9 меню | HTTPS GET `raw.githubusercontent.com` | Скачивание самого скрипта |
| установка пакетов (tcpdump/nft — только с вашего согласия или `-y`) | apt-get к зеркалам из вашего `/etc/apt/sources.list` + DNS | Стандартная установка пакета |

Всё остальное (status, off, uninstall, само меню) — **только локальные операции**, телеметрии
и phone-home нет. `ip route get` в detect_mtu пакеты не отправляет.

**Если политика запрещает 1.1.1.1** — задайте свой хост-зонд переменной окружения
(должен принимать plain HTTP и резолвиться в IPv4):

```bash
TCPF_DST=9.9.9.9 tcp-fingerprint verify
TCPF_DST=example.com wget -qO- ... | bash -s -- apply windows -y
```

**Чистота за собой**: при запуске из `/tmp/tcp-fingerprint.sh` (меню-однострочник) файл
автоматически удаляется при выходе из скрипта. Установленные копии и чужие файлы не трогаются.

## Зависимости

- **Ядро-утилиты** (`sysctl`, `ip`, `awk`, `grep`) — есть в любой Debian 12/13
- **nft** — нужен для nft-страховки (`--exit-ip`), счётчика IP ID (пресет `windows`)
  и stealth; в меню отсутствующий пакет предлагается установить прямо из скрипта,
  в CLI печатается команда установки
- **tcpdump** — для калибровки окна и verify; та же логика: меню предложит установить,
  CLI подскажет `sudo apt-get install -y tcpdump` (или запустите с `-y` — поставится сам)

## Что именно делает скрипт

| Параметр | Как управляется | Проверено на ядрах |
|---|---|---|
| TTL | `net.ipv4.ip_default_ttl` | 6.1, 6.12 |
| TCP timestamps | `net.ipv4.tcp_timestamps` | 6.1, 6.12 |
| ECN в SYN | `net.ipv4.tcp_ecn = 2` (не просить ECN — как Windows/Android/iOS) | 6.12 |
| SACK | `net.ipv4.tcp_sack = 1` (все пресетные ОС шлют SACK-permitted) | 6.12 |
| Окно в SYN | `net.ipv4.tcp_rmem[1]`, **автокалибровка** по фактическому SYN | 6.12 |
| Window Scale | `max(tcp_rmem[2], net.core.rmem_max)` → `ilog2(space)−15`: ws8→8MB, ws9→16MB, ws4→512KB | 6.12 |
| MSS | из MTU (1500 → 1460); при `--mss-strict` — nft `tcp option maxseg size set 1460` | 6.12 |
| Порты (ephemeral) | `net.ipv4.ip_local_port_range`: Windows/iOS 49152-65535, Android = дефолт Linux 32768-60999 | 6.12 |
| IP ID | для `windows` — nft-правило: глобальный счётчик +1/пакет на exit IP (у ядра Linux он per-destination, у Windows — общий на всё); Android/iOS и так per-flow — не трогается | 6.12 |
| Stealth | nft input-цепочка на exit IP: молча дропать голый SYN / новый UDP / ping (по умолчанию ВКЛ, `--no-stealth` отключает) | 6.12 |

Не воспроизводится в принципе (вшито в ядро): порядок TCP-опций и EOL-выравнивание,
паттерн IP ID, тайминги PSH/ACK.

Управляемые файлы (все удаляются при `uninstall`):

- `/etc/sysctl.d/99-zz-tcp-fingerprint.conf` — имя выбрано так, чтобы грузиться **последним**
  (включая порт-диапазон; конфликтующие ключи в чужих sysctl-файлах нейтрализуются с бэкапом)
- `/etc/tcp-fingerprint.nft` + `tcp-fingerprint-nft.service` — страховка TTL/MSS, счётчик
  IP ID и stealth на exit IP (таблица семейства `ip`, не `inet`: установка TCP-опций в
  inet-таблице ядром не поддерживается)
- `/var/lib/tcp-fingerprint/` — оригинальные значения, текущий пресет, бэкапы чужих конфигов

Скрипт **не трогает**: sshd, fail2ban, docker, `tcp_wmem`, nft-таблицы других сервисов
(управляет только своей таблицей `tcp_fingerprint`). Конфликтующие ключи в чужих
sysctl-файлах комментируются с бэкапом и восстанавливаются при `off`/`uninstall`.

## Ограничения сред виртуализации

Все параметры меняются от root. В **KVM/dedicated** — без ограничений. В **LXC** `tcp_*` sysctls
привязаны к network namespace контейнера и обычно меняются, если хостер не урезал права.
В **OpenVZ** и непривилегированных контейнерах (Docker без `--privileged`) запись в sysctl
запрещена — скрипт после применения **сверяет значения ядра с целевыми** и предупреждает, если
ключи реально не применились.

## Проверка результата

```bash
tcp-fingerprint verify    # 10 полей: TTL/окно/wscale/TS/ECN/SACK/MSS + порядок опций + порты + IP ID
```
или живьём: открыть `https://browserleaks.com/ip` → секция *TCP/IP Fingerprint*
(поле *OS* и *JA4T*; для `windows` сайт должен показывать **Windows**).

## Откат

```bash
tcp-fingerprint apply off -y     # вернуть оригинальные настройки, остаться под управлением скрипта
tcp-fingerprint uninstall -y     # вернуть всё и удалить файлы скрипта
```

## Совместимость

Debian 12 (bookworm, ядро 6.1) и Debian 13 (trixie, ядро 6.12). systemd + nftables обязательны.
Требуется root. Тестировано на реальном сервере с Docker/nginx/nftables.

## Спонсор

Развитие сервиса поддерживается проектом [**DarkyVS**](https://darkyvs.me/).
