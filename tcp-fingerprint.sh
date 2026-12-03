#!/usr/bin/env bash
# ============================================================================
# tcp-fingerprint — управляемый TCP/IP-отпечаток сервера (Debian 12 / 13)
# ----------------------------------------------------------------------------
# Заставляет исходящий TCP-трафик сервера выглядеть как трафик выбранной ОС
# (Windows / Android / iPhone) для пассивных детекторов (DPI, p0f, JA4T и т.п.).
#
# Управляемые параметры (проверено на ядре 6.1 и 6.12):
#   net.ipv4.ip_default_ttl      — TTL (Windows 128, Linux-семейство 64)
#   net.ipv4.tcp_timestamps      — TCP timestamps (Windows не шлёт)
#   net.ipv4.tcp_ecn             — ECN в SYN: 2 (не просить, как Windows/Android/iOS)
#   net.ipv4.tcp_sack            — SACK-permitted в SYN (все три ОС шлют)
#   net.ipv4.tcp_rmem[1]         — рекламируемое окно в SYN (калибруется по факту)
#   max(tcp_rmem[2], rmem_max)   — window scale: ilog2(space)-15
#                                  ws=8 -> 8MB, ws=9 -> 16MB, ws=4 -> 512KB
#   MSS                          — из MTU (1500 -> 1460); при --mss-strict
#                                  форсируется nft-правилом для exit IP
#   net.ipv4.ip_local_port_range — эфемерные порты: Windows/iOS 49152-65535,
#                                  Android = дефолт Linux 32768-60999
#   IP ID (nft, exit IP)         — windows: глобальный счётчик +1/пакет, как в
#                                  Windows; Android/iOS и так per-flow — не трогаем
#   stealth (nft, exit IP)       — молча дропать входящие SYN/новый UDP/ping на
#                                  exit IP: так выглядит машина за роутером, а
#                                  тишина снаружи — у ~99% реальных Windows.
#                                  Требования: 2+ публичных IPv4, явный exit-ip и
#                                  полное отсутствие слушающих сервисов на нём
#                                  (TCP и UDP, включая wildcard 0.0.0.0/*)
#
# Не трогает: sshd, fail2ban, docker, tcp_wmem, nft-таблицы других сервисов
# (управляет только своей таблицей tcp_fingerprint). Все изменения обратимы:
# `uninstall` возвращает оригиналы.
#
# Запуск без аргументов в интерактивном терминале показывает меню.
#
# Использование:
#   tcp-fingerprint.sh apply <windows|android|iphone|off> [--exit-ip IP]
#                           [--mss-strict] [--stealth|--no-stealth] [-y]
#   tcp-fingerprint.sh status
#   tcp-fingerprint.sh verify [--ip X.X.X.X]
#   tcp-fingerprint.sh ports [--exit-ip IP]   # аудит слушающих портов + вердикт
#   tcp-fingerprint.sh uninstall [-y]
#   tcp-fingerprint.sh help
#
# Работает и из pipа: curl ... | bash -s -- apply windows
# ============================================================================
set -u

VERSION="1.7.2"
NAME="tcp-fingerprint"
RAW_URL="https://raw.githubusercontent.com/GoGodz-VS/tcp-fingerprint/main/tcp-fingerprint.sh"
MENU_MODE=0   # 1 когда действие вызвано из интерактивного меню

# --- управляемые файлы ------------------------------------------------------
# 99-zz-* грузится systemd-sysctl ПОСЛЕДНИМ — перебивает чужие sysctl.d-файлы
SYSCTL_FILE="/etc/sysctl.d/99-zz-tcp-fingerprint.conf"
NFT_FILE="/etc/tcp-fingerprint.nft"
UNIT_FILE="/etc/systemd/system/tcp-fingerprint-nft.service"
STATE_DIR="/var/lib/tcp-fingerprint"
ORIG_FILE="$STATE_DIR/orig.conf"          # оригинальные значения до первого apply
PRESET_FILE="$STATE_DIR/preset"           # имя текущего пресета
EXITIP_FILE="$STATE_DIR/exit_ip"          # выходящий IP (если задан)
MSSSTRICT_FILE="$STATE_DIR/mss_strict"    # 1 = форсировать MSS 1460 через nft
STEALTH_FILE="$STATE_DIR/stealth"         # 1 = молча дропать входящие на exit IP
FOREIGN_DIR="$STATE_DIR/foreign"          # бэкапы чужих sysctl-файлов (для off/uninstall)

# --- пресеты: preset|ttl|timestamps|window|wscale|strict|ports_lo|ports_hi|synopts
# strict: 1 = жёстко подгонять wscale (для iphone требует rmem_max=512KB);
#         0 = не жертвовать пропускной способностью, wscale останется системным.
# ports_lo/ports_hi: эфемерный диапазон net.ipv4.ip_local_port_range
#   windows и iOS (BSD): 49152-65535;  Android = дефолт ядра Linux: 32768-60999
# synopts: ожидаемый порядок kinds опций SYN (меняется только ядром, не sysctl):
#   windows: 2-1-1-4-1-3 (mss,nop,nop,sackOK,nop,ws) = Win10/11      [full]
#   android: 2-4-8-1-3 (mss,sack,ts,nop,ws)          = Android       [full]
#   iphone : 2-4-8-1-3 (нативный Linux; порядок опций iOS
#            mss,nop,ws,nop,nop,ts,sok,eol невоспроизводим sysctl)   [partial]
# IP ID: windows — глобальный счётчик +1/пакет через nft (эмуляция Windows);
#        android/iphone — нативное per-flow поведение ядер этих ОС, не трогаем.
PRESET_TABLE="
windows|128|0|64240|8|1|49152|65535|2-1-1-4-1-3
android|64|1|65535|9|1|32768|60999|2-4-8-1-3
iphone|64|1|65535|4|1|49152|65535|2-4-8-1-3
off|-|-|-|-|-|-|-
"

# --- цвета (только если stdout — терминал) ----------------------------------
if [ -t 1 ]; then
    C_G="\033[1;32m"; C_R="\033[1;31m"; C_Y="\033[1;33m"; C_C="\033[1;36m"; C_D="\033[2m"; C_0="\033[0m"
else
    C_G=""; C_R=""; C_Y=""; C_C=""; C_D=""; C_0=""
fi

# ============================ утилиты =======================================
# confirm_yn "Вопрос?" [y|n] — да/нет с защитой от раскладки (y/у, n/н, да/нет)
# и переспрашиванием при нераспознанном вводе. Пустой ввод = значение по умолчанию.
confirm_yn() {
    local q="$1" d="${2:-n}" ans
    while true; do
        if [ "$d" = "y" ]; then printf "%s [Y/n] " "$q"; else printf "%s [y/N] " "$q"; fi
        read -r ans
        [ -z "$ans" ] && ans="$d"
        case "$ans" in
            y|Y|yes|Yes|YES|у|У|д|Д|да|ДА|да)  return 0 ;;
            n|N|no|No|NO|н|Н|нет|НЕТ)          return 1 ;;
            *) printf "${C_Y}введите y (да) или n (нет): ${C_0}" ;;
        esac
    done
}

log()  { printf '[%s] %s\n' "$NAME" "$*"; }
warn() { printf '[%s] ВНИМАНИЕ: %s\n' "$NAME" "$*" >&2; }
die()  { printf '[%s] ОШИБКА: %s\n' "$NAME" "$*" >&2; exit 1; }

need_root() {
    [ "$(id -u)" = "0" ] || die "запустите от root (sudo)"
}

get_preset_field() { # $1=preset $2=номер поля (1..9)
    echo "$PRESET_TABLE" | awk -F'|' -v p="$1" -v f="$2" '$1==p {print $f}'
}

trim_noncomments() { # строки без # и пустых — для чтения state-файлов
    grep -v '^#' "$1" 2>/dev/null | grep -v '^[[:space:]]*$' || true
}

sysctl_get() { sysctl -n "$1" 2>/dev/null; }

apply_sysctl() { # применить файл и убедиться, что применилось
    sysctl -p "$SYSCTL_FILE" >/dev/null || die "sysctl -p $SYSCTL_FILE не отработал"
}

flush_tcp_metrics() {
    ip tcp_metrics flush all >/dev/null 2>&1 || true
}

# MTU интерфейса, через который уходит трафик к внешним хостам.
# ВАЖНО: probe только на внешний адрес — route get на локальный IP вернёт dev lo!
detect_mtu() {
    local dev
    dev=$(ip route get 1.1.1.1 2>/dev/null | grep -oE 'dev [^ ]+' | head -1 | cut -d' ' -f2)
    if [ -z "$dev" ] || [ "$dev" = "lo" ]; then
        dev=$(ip -4 route show default 2>/dev/null | grep -oE 'dev [^ ]+' | head -1 | cut -d' ' -f2)
    fi
    [ -n "$dev" ] && cat "/sys/class/net/$dev/mtu" 2>/dev/null
}

# source-адрес маршрута по умолчанию — scope для nft-правил, когда exit IP не задан
detect_src() {
    ip route get 1.1.1.1 2>/dev/null | grep -oE 'src [0-9.]+' | awk '{print $2}' | head -1
}

# =============== аудит слушающих портов и политика stealth ==================
# Снапшот всех слушающих TCP/UDP сокетов (root-опция -p даёт процессы).
# stdout: TSV-строки "proto<TAB>addr<TAB>port<TAB>proc"; addr — без порта
# ("*", "0.0.0.0", "[::]", "48.103.138.23", "[::1]"...). IPv4-mapped адреса
# ([::ffff:1.2.3.4]) нормализуются к обычному виду.
listeners_raw() {
    local p proto
    for p in t u; do
        proto=$([ "$p" = "t" ] && echo tcp || echo udp)
        ss -H -${p}lnp 2>/dev/null | awk -v proto="$proto" '
        {
            addr = $4
            port = addr; sub(/^.*:/, "", port)
            sub(/:[0-9]+$/, "", addr)
            if (addr ~ /^\[::ffff:/) { gsub(/::ffff:/, "", addr); gsub(/[\[\]]/, "", addr) }
            proc = ""
            i = index($0, "users:")
            if (i > 0) {
                s = substr($0, i)
                sub(/^users:\(\("/, "", s)
                sub(/".*/, "", s)
                proc = s
            }
            print proto "\t" addr "\t" port "\t" proc
        }'
    done
}

# накрывает ли адрес привязки $1 IP $2: wildcard (*/0.0.0.0/[::]) или точное
# совпадение (включая нормализованный IPv4-mapped вид)
addr_covers_ip() { # $1 = addr  $2 = ip
    local a="$1" ip="$2"
    if [ "$a" = "*" ] || [ "$a" = "0.0.0.0" ] || [ "$a" = "[::]" ] \
       || [ "$a" = "$ip" ] || [ "$a" = "[::ffff:$ip]" ]; then
        return 0
    fi
    return 1
}

# есть ли на адресе $1 слушающие сокеты (TCP и UDP): stealth на таком IP
# включать нельзя — иначе вход к этим сервисам будет молча дропаться
has_listeners() { # $1 = ip
    [ -n "$(list_listeners "$1" 1)" ]
}

# слушающие сокеты, накрывающие IP $1, в виде "addr:port/proto (proc)", через
# ", ". $2 = максимум элементов (по умолчанию 6), лишнее — "...ещё N".
# Пустой вывод = на IP не слушает ничего (он «тёмный»).
list_listeners() { # $1 = ip [$2 = limit]
    local ip="$1" lim="${2:-6}" out="" n=0 pr a pt proc disp
    while IFS=$'\t' read -r pr a pt proc; do
        addr_covers_ip "$a" "$ip" || continue
        n=$((n + 1))
        [ "$n" -gt "$lim" ] && continue
        disp="$a:$pt/$pr"
        [ -n "$proc" ] && disp="$disp ($proc)"
        out="${out:+$out, }$disp"
    done < <(listeners_raw | sort -t$'\t' -k3,3n)
    [ "$n" -gt "$lim" ] && out="${out:+$out, }ещё $((n - lim))..."
    printf '%s' "$out"
}

# публичные IPv4 сервера: scope global минус loopback/RFC1918/CGNAT/link-local
# (docker-мосты с 172.17.x и т.п. сюда не попадают)
public_ipv4_list() {
    ip -4 -o addr show scope global 2>/dev/null | awk '{
        split($4, a, "/"); split(a[1], o, ".")
        if (o[1]==10 || o[1]==127) next
        if (o[1]==172 && o[2]>=16 && o[2]<=31) next
        if (o[1]==192 && o[2]==168) next
        if (o[1]==169 && o[2]==254) next
        if (o[1]==100 && o[2]>=64 && o[2]<=127) next
        print a[1]
    }' | sort -u
}

count_public_ipv4() { public_ipv4_list | grep -c .; }

# принадлежит ли IP серверу (нужно для валидации --exit-ip)
ip_on_machine() { # $1 = ip
    public_ipv4_list | grep -qx "$1"
}

# ---- политика stealth (v1.5): пустой вывод = включать можно, иначе — причина.
# Условия: (1) >=2 публичных IPv4 — один из адресов должен остаться «тёмным»;
# (2) exit-ip указан явно (--exit-ip или сохранённый; проверяет вызывающий);
# (3) на exit-ip не слушает ничего — ни прямых привязок, ни wildcard (TCP+UDP).
stealth_block_reason() { # $1 = exit-ip
    local ip="$1" n lst
    if [ -z "$ip" ]; then
        echo "exit-ip не указан (--exit-ip IP)"
        return 0
    fi
    n=$(count_public_ipv4)
    if [ "${n:-0}" -lt 2 ] 2>/dev/null; then
        echo "на сервере один публичный IP — stealth требует выделенный выходной адрес (2+ IP)"
        return 0
    fi
    lst=$(list_listeners "$ip" 6)
    if [ -n "$lst" ]; then
        echo "на $ip слушают: $lst"
        return 0
    fi
    return 0
}

# ---- таблица портов, «выдающих сервер» (для cmd_ports). $1 = номер порта.
known_port_desc() { # $1 = port
    case "$1" in
        21)     echo "FTP" ;;
        22)     echo "SSH — первый признак сервера" ;;
        23)     echo "Telnet — устаревший, небезопасен" ;;
        25|465|587) echo "почта (SMTP/SMTPS/submission)" ;;
        53)     echo "DNS" ;;
        80)     echo "HTTP — web-сервер" ;;
        111)    echo "rpcbind" ;;
        123)    echo "NTP (серверный режим)" ;;
        443)    echo "HTTPS — web-сервер" ;;
        445)    echo "SMB" ;;
        873)    echo "rsync" ;;
        1080)   echo "SOCKS-прокси" ;;
        1194)   echo "OpenVPN" ;;
        1433)   echo "MS SQL" ;;
        3000|5000|8000|8080|8081|8443|9000) echo "web-приложение/панель" ;;
        3306)   echo "MySQL/MariaDB" ;;
        3389)   echo "RDP" ;;
        5432)   echo "PostgreSQL" ;;
        6379)   echo "Redis" ;;
        9200)   echo "Elasticsearch" ;;
        11211)  echo "Memcached" ;;
        27017)  echo "MongoDB" ;;
        *)      echo "" ;;
    esac
}

# быстрая проверка исходящей связи (для автоотката новых nft-правил)
outbound_ok() { # $1 = src-ip|""
    local code
    if [ -n "$1" ]; then
        code=$(curl -4 -s --max-time 5 --interface "$1" -o /dev/null -w '%{http_code}' "http://${TCPF_DST:-1.1.1.1}/" 2>/dev/null)
    else
        code=$(curl -4 -s --max-time 5 -o /dev/null -w '%{http_code}' "http://${TCPF_DST:-1.1.1.1}/" 2>/dev/null)
    fi
    [ -n "$code" ] && [ "$code" != "000" ]
}

# ============================ зависимости ===================================
# Ядро (есть в любой Debian 12/13): sysctl, ip, awk, grep — отсутствие
# означает нестандартную систему; die с подсказкой.
ensure_tools() {
    for c in sysctl ip ss awk grep; do
        command -v "$c" >/dev/null || die "нет утилиты '$c' — установите: apt-get install -y iproute2 gawk procps"
    done
}

# nft — нужен только для nft-страховки (apply --exit-ip / переключения пресетов с ней).
# В меню предлагается установка, в CLI — подсказка.
ensure_nft() {
    command -v nft >/dev/null 2>&1 && return 0
    if apt_get_offer_install nftables "nftables (нужен для TTL/MSS-страховки, IP ID и stealth на exit IP)"; then
        return 0
    fi
    die "нет nft. Установите: sudo apt-get install -y nftables  (или запустите с --no-stealth без --exit-ip)"
}

# tcpdump — нужен для калибровки окна и verify.
# В меню предлагается установка, в CLI — подсказка. $1=1 — без вопросов (-y).
ensure_tcpdump() { # $1 = авто-установка без вопросов (1/0)
    if command -v tcpdump >/dev/null 2>&1; then return 0; fi
    if apt_get_offer_install tcpdump "tcpdump (нужен для калибровки окна и verify)" "${1:-0}"; then
        return 0
    fi
    die "нет tcpdump. Установите: sudo apt-get install -y tcpdump  — и повторите команду"
}

# Единая логика установки пакета:
#   $1=пакет  $2=зачем  $3=1 - ставить без вопросов (-y)
# Возвращает 0 если пакет установлен, 1 если пользователь отказался/нет возможности.
apt_get_offer_install() {
    local pkg="$1" why="$2" force="${3:-0}"
    if [ "$force" = "1" ] || [ "${ASSUME_YES:-0}" = "1" ]; then
        log "устанавливаю $pkg..."
        DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" >/dev/null 2>&1 \
            && command -v "$pkg" >/dev/null 2>&1 \
            || { warn "не удалось установить $pkg"; return 1; }
        log "$pkg установлен"
        return 0
    fi
    if [ "$MENU_MODE" = "1" ] && [ -t 0 ]; then
        if ! confirm_yn "$why требуется пакет $pkg. Установить сейчас?" y; then
            printf "%s\n" "${C_Y}отменено. Поставить вручную: sudo apt-get install -y $pkg${C_0}"
            return 1
        fi
        log "устанавливаю $pkg..."
        apt-get install -y "$pkg" >/dev/null 2>&1 && command -v "$pkg" >/dev/null 2>&1 \
            || { warn "не удалось установить $pkg"; return 1; }
        log "$pkg установлен"
        return 0
    fi
    # CLI без -y: только подсказка
    printf "%s требуется пакет %s.\nУстановите: sudo apt-get install -y %s  (или повторите с -y)\n" \
        "$why" "$pkg" "$pkg" >&2
    return 1
}

# ==================== замер SYN (для калибровки/verify) ======================
# measure_syn_full <src-ip|""> <dst-ip> -> "ttl|win|mss|wscale|ts|ece|id|synopts|sport"
measure_syn_full() {
    local src="$1" dst="$2" f out line1 line2
    f=$(mktemp /tmp/tcpf-syn.XXXXXX)
    flush_tcp_metrics
    (timeout 6 tcpdump -i any -n -c 1 -vvv "dst host $dst and tcp[tcpflags] & tcp-syn != 0" \
        2>/dev/null > "$f") &
    local tpid=$!
    sleep 0.8
    if [ -n "$src" ]; then
        curl -4 -s --max-time 3 --interface "$src" "http://$dst" >/dev/null 2>&1
    else
        curl -4 -s --max-time 3 "http://$dst" >/dev/null 2>&1
    fi
    wait $tpid 2>/dev/null
    out=$(cat "$f"); rm -f "$f"
    [ -z "$out" ] && return 1
    line1=$(echo "$out" | sed -n '1p')
    line2=$(echo "$out" | sed -n '2p')
    local ttl win mss ws ts flags ece
    ttl=$(echo "$line1"   | grep -oE 'ttl [0-9]+' | grep -oE '[0-9]+')
    win=$(echo "$line2"   | grep -oE 'win [0-9]+' | grep -oE '[0-9]+')
    mss=$(echo "$line2"   | grep -oE 'mss [0-9]+' | grep -oE '[0-9]+')
    ws=$(echo "$line2"    | grep -oE 'wscale [0-9]+' | grep -oE '[0-9]+')
    ts=0; echo "$line2" | grep -qiE 'ts val' && ts=1
    flags=$(echo "$line1" | grep -oE 'Flags \[[^]]*\]' | grep -oE '\[[^]]*\]')
    ece=0; echo "$flags" | grep -qE 'E|W' && ece=1   # ECE/CWR в SYN = просим ECN
    id=$(echo "$line1" | grep -oE 'id [0-9]+' | grep -oE '[0-9]+')
    # исходящий порт пробы (из "src.port > dst.port: ...")
    sport=$(echo "$line2" | sed -E 's/^[[:space:]]*IP[46]?[[:space:]]+//; s/[[:space:]]+> .*//' | awk -F'.' '{print $NF}')
    # порядок kinds опций SYN: mss=2 nop=1 wscale=3 sackOK=4 ts=8 eol=0
    kinds=$(echo "$line2" | grep -oE 'options \[[^]]*\]' | sed -E 's/^options \[//; s/\]$//' \
        | tr ',' '\n' | sed -E 's/^[[:space:]]+//' \
        | awk '{ t = tolower($1)
                 if (t=="mss") k=2; else if (t=="nop") k=1; else if (t=="wscale") k=3;
                 else if (t=="sackok") k=4; else if (t=="ts") k=8; else if (t=="eol") k=0; else k="?" }
               { s = (s=="" ? "" : s "-") k } END { print s }')
    echo "${ttl:-?}|${win:-?}|${mss:-?}|${ws:-?}|$ts|$ece|${id:-?}|${kinds:-?}|${sport:-?}"
}

# ==================== калибровка окна ========================================
# Подбирает tcp_rmem[1] так, чтобы SYN рекламировал точно $target байт окна.
# Коэффициент окна от буфера (~0.485 на ядрах 6.x) выясняется на месте.
calibrate_window() { # $1=target_window $2=rmem2 $3=src-ip|"" $4=dst
    local target="$1" rmem2="$2" src="$3" dst="${4:-1.1.1.1}"
    local rmem1 meas i
    rmem1=$(( target * 2 ))
    [ "$rmem1" -gt "$rmem2" ] && rmem1=$rmem2
    for i in 1 2 3 4; do
        sed -i "s|^net.ipv4.tcp_rmem = .*|net.ipv4.tcp_rmem = 4096 $rmem1 $rmem2|" "$SYSCTL_FILE"
        sysctl -w "net.ipv4.tcp_rmem=4096 $rmem1 $rmem2" >/dev/null
        meas=$(measure_syn_full "$src" "$dst" | cut -d'|' -f2)
        [ -z "$meas" ] || [ "$meas" = "?" ] && { warn "замер SYN не удался (попытка $i)"; continue; }
        [ "$meas" = "$target" ] && { echo "$rmem1"; return 0; }
        rmem1=$(( rmem1 * target / meas ))
        [ "$rmem1" -lt 4096 ] && rmem1=4096
        [ "$rmem1" -gt "$rmem2" ] && rmem1=$rmem2
    done
    meas=$(measure_syn_full "$src" "$dst" | cut -d'|' -f2)
    if [ "$meas" = "$target" ]; then echo "$rmem1"; return 0; fi
    warn "окно не сошлось точно: цель $target, факт ${meas:-?} (оставляю последний подбор)"
    echo "$rmem1"
}

# ==================== сохранение оригиналов =================================
save_orig() { # один раз: что было на сервере ДО нас
    mkdir -p "$STATE_DIR"
    if [ ! -f "$ORIG_FILE" ]; then
        {
            echo "# оригинальные значения $(date '+%F %T') (до первого apply)"
            echo "net.ipv4.ip_default_ttl = $(sysctl_get net.ipv4.ip_default_ttl)"
            echo "net.ipv4.tcp_timestamps = $(sysctl_get net.ipv4.tcp_timestamps)"
            echo "net.ipv4.tcp_ecn = $(sysctl_get net.ipv4.tcp_ecn)"
            echo "net.ipv4.tcp_sack = $(sysctl_get net.ipv4.tcp_sack)"
            echo "net.ipv4.tcp_rmem = $(sysctl_get net.ipv4.tcp_rmem | tr '\t' ' ')"
            echo "net.ipv4.tcp_wmem = $(sysctl_get net.ipv4.tcp_wmem | tr '\t' ' ')"
            echo "net.ipv4.ip_local_port_range = $(sysctl_get net.ipv4.ip_local_port_range | tr '\t' ' ')"
            echo "net.core.rmem_max = $(sysctl_get net.core.rmem_max)"
        } > "$ORIG_FILE"
        log "оригинальные значения сохранены в $ORIG_FILE"
    else
        # ключ появился в v1.4.0 — дописать в существующий файл оригиналов
        grep -q 'ip_local_port_range' "$ORIG_FILE" || \
            echo "net.ipv4.ip_local_port_range = $(sysctl_get net.ipv4.ip_local_port_range | tr '\t' ' ')" >> "$ORIG_FILE"
    fi
}

# ==================== миграция ручных настроек ==============================
migrate_manual_files() {
    # наши старые ручные файлы (создавались вне скрипта) — забираем под управление
    local old
    for old in /etc/sysctl.d/99-windows-fingerprint.conf /etc/sysctl.d/99-tcp-fingerprint.conf; do
        if [ -f "$old" ] && [ "$old" != "$SYSCTL_FILE" ]; then
            rm -f "$old"
            log "мигрировано: удалён файл прошлой версии $old (управление переходит к $SYSCTL_FILE)"
        fi
    done
    if systemctl list-unit-files tcp-fingerprint-nft.service >/dev/null 2>&1 \
       && [ -f "$UNIT_FILE" ]; then
        systemctl disable --now tcp-fingerprint-nft.service >/dev/null 2>&1 || true
    fi
    local oldunit="/etc/systemd/system/winfp.service"
    local oldnft="/etc/nftables-winfp.nft"
    if [ -f "$oldunit" ]; then
        systemctl disable --now winfp.service >/dev/null 2>&1 || true
        rm -f "$oldunit"
        log "мигрировано: удалён ручной unit winfp.service"
    fi
    if [ -f "$oldnft" ]; then
        nft delete table inet winfp 2>/dev/null || true
        rm -f "$oldnft"
        log "мигрировано: удалена ручная nft-таблица winfp"
    fi
    # артефакты ручных тестов функций v1.4 (до вхождения их в скрипт):
    # порт-диапазон и IP ID теперь управляются самим скриптом — дубли опасны
    if [ -f "/etc/sysctl.d/99-zz-tests.conf" ]; then
        rm -f /etc/sysctl.d/99-zz-tests.conf
        log "мигрировано: удалён ручной /etc/sysctl.d/99-zz-tests.conf (порт-диапазон теперь в $SYSCTL_FILE)"
    fi
    if [ -f "/etc/systemd/system/tcp-ipid-test.service" ]; then
        systemctl disable --now tcp-ipid-test.service >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/tcp-ipid-test.service /etc/tcp-ipid-test.nft
        nft delete table ip tcp_ipid_test 2>/dev/null || true
        log "мигрировано: удалены ручные tcp-ipid-test.service и таблица tcp_ipid_test (IP ID теперь в таблице tcp_fingerprint)"
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
}

# ==================== чужие sysctl-файлы =====================================
# Конфликтующие ключи в чужих sysctl.d/sysctl.conf комментируем (с бэкапом),
# иначе при загрузке они перебьют наш файл в зависимости от алфавитного порядка.
neutralize_foreign_sysctls() {
    mkdir -p "$FOREIGN_DIR"
    local f bak
    for f in /etc/sysctl.d/*.conf /etc/sysctl.conf; do
        [ -f "$f" ] || continue
        [ "$f" = "$SYSCTL_FILE" ] && continue
        grep -Eq "^[[:space:]]*(net\.ipv4\.(ip_default_ttl|tcp_timestamps|tcp_rmem|tcp_ecn|tcp_sack|ip_local_port_range)|net\.core\.rmem_max)[[:space:]]*=" "$f" || continue
        bak="$FOREIGN_DIR/$(echo "$f" | tr '/' '_')"
        [ -f "$bak" ] || cp "$f" "$bak"
        if sed -Ei "s@^([[:space:]]*)((net\.ipv4\.(ip_default_ttl|tcp_timestamps|tcp_rmem|tcp_ecn|tcp_sack|ip_local_port_range))|(net\.core\.rmem_max))[[:space:]]*=.*\$@\1# tcp-fingerprint: отключено (бэкап $bak): \2@" "$f"; then
            log "нейтрализованы конфликтующие ключи в $f (бэкап: $bak)"
        else
            warn "не удалось нейтрализовать ключи в $f — наш файл 99-zz-* всё равно грузится последним"
        fi
    done
}

restore_foreign_sysctls() {
    [ -d "$FOREIGN_DIR" ] || return 0
    local bak f
    for bak in "$FOREIGN_DIR"/*; do
        [ -f "$bak" ] || continue
        f=$(echo "$(basename "$bak")" | tr '_' '/')
        if [ -f "$f" ]; then
            cp "$bak" "$f"
            log "восстановлен чужой файл $f из бэкапа"
        fi
    done
    rm -rf "$FOREIGN_DIR"
}

# ==================== nft-страховка TTL/MSS ==================================
# Семейство "ip" (не inet): установка TCP-опций (maxseg) в inet-таблице
# не поддерживается ядром (регистрация на v4+v6), в ip-таблице работает.
# Ключевое слово "size" обязательно: "tcp option maxseg size set N".
write_nft_files() { # $1=exit ip $2=ttl $3=mss_strict(0/1) $4=ipid(0/1) $5=stealth(0/1)
    local ip="$1" ttl="$2" strict="${3:-0}" ipid="${4:-0}" stealth="${5:-0}"
    local off=$(( (RANDOM * 32768 + RANDOM) % 58000 + 2000 ))
    local hdr="TTL=$ttl"
    [ "$strict" = "1" ]  && hdr="$hdr + MSS 1460"
    [ "$ipid" = "1" ]    && hdr="$hdr + IP ID-счётчик"
    [ "$stealth" = "1" ] && hdr="$hdr + stealth"
    {
        echo "# tcp-fingerprint: $hdr для выходящего IP $ip"
        echo "# Загрузка: systemctl restart tcp-fingerprint-nft (unit сам удаляет таблицу перед применением)"
        echo "table ip tcp_fingerprint {"
        echo "    chain out {"
        echo "        type filter hook postrouting priority mangle; policy accept;"
        echo "        ip saddr $ip ip ttl set $ttl"
        [ "$strict" = "1" ] && echo '        tcp flags & (syn | rst) == syn tcp option maxseg size set 1460'
        echo "    }"
        if [ "$ipid" = "1" ]; then
            echo "    chain ipid {"
            echo "        type filter hook output priority filter + 10; policy accept;"
            echo "        ip saddr $ip ip id set numgen inc mod 65535 offset $off << 16 counter"
            echo "    }"
        fi
        if [ "$stealth" = "1" ]; then
            echo "    chain in {"
            echo "        type filter hook input priority filter; policy accept;"
            echo "        ip daddr $ip tcp flags & (fin | syn | rst | ack) == syn drop"
            echo "        ip daddr $ip ct state new meta l4proto udp drop"
            echo "        ip daddr $ip icmp type echo-request drop"
            echo "    }"
        fi
        echo "}"
    } > "$NFT_FILE"
    cat > "$UNIT_FILE" <<EOF
[Unit]
Description=tcp-fingerprint: TTL/MSS insurance + IP ID + stealth nft table
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c '/usr/sbin/nft delete table ip tcp_fingerprint 2>/dev/null; /usr/sbin/nft -f $NFT_FILE'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now tcp-fingerprint-nft.service >/dev/null 2>&1
}

remove_nft_files() {
    nft delete table ip tcp_fingerprint 2>/dev/null || true
    nft delete table inet tcp_fingerprint 2>/dev/null || true
    if [ -f "$UNIT_FILE" ]; then
        systemctl disable --now tcp-fingerprint-nft.service >/dev/null 2>&1 || true
        rm -f "$UNIT_FILE"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    rm -f "$NFT_FILE"
}

# ==================== generation sysctl-файла ===============================
write_sysctl_file() { # $1=preset $2=rmem1 $3=rmem2 $4=rmem_max $5=ttl $6=ts
    local preset="$1" rmem1="$2" rmem2="$3" rmax="$4" ttl="$5" ts="$6"
    local rmem="4096 $rmem1 $rmem2"
    if [ "$preset" = "off" ]; then
        # восстановить оригиналы
        cp "$ORIG_FILE" "$SYSCTL_FILE.tmp"
        grep -v '^#' "$SYSCTL_FILE.tmp" > "$SYSCTL_FILE"
        rm -f "$SYSCTL_FILE.tmp"
    else
        cat > "$SYSCTL_FILE" <<EOF
# tcp-fingerprint v$VERSION — пресет: $preset (применено $(date '+%F %T'))
# Управляется скриптом tcp-fingerprint. Ручные правки будут перезаписаны.
# НЕ поднимайте tcp_rmem[2] и net.core.rmem_max выше значений ниже —
# это изменит window scale и сломает отпечаток.
net.ipv4.ip_default_ttl = $ttl
net.ipv4.tcp_timestamps = $ts
net.ipv4.tcp_ecn = 2
net.ipv4.tcp_sack = 1
net.ipv4.tcp_rmem = $rmem
net.ipv4.ip_local_port_range = $(get_preset_field "$preset" 7) $(get_preset_field "$preset" 8)
net.core.rmem_max = $rmax
EOF
    fi
}

# ==================== команды ===============================================
cmd_apply() {
    local preset="${1:-}" exit_ip="" assume=0 mss_strict=0 stealth=""
    shift || true
    while [ $# -gt 0 ]; do
        case "$1" in
            --exit-ip)    exit_ip="$2"; shift 2 ;;
            --mss-strict) mss_strict=1; shift ;;
            --stealth)    stealth=1; shift ;;
            --no-stealth) stealth=0; shift ;;
            -y|--yes)     assume=1; shift ;;
            *) die "неизвестный аргумент: $1" ;;
        esac
    done
    need_root; ensure_tools
    ASSUME_YES=$assume
    local p_ttl p_ts p_win p_ws p_strict p_plo p_phi p_synopts
    case "$preset" in
        windows|android|iphone|off) ;;
        *) die "пресет должен быть: windows | android | iphone | off (см. help)" ;;
    esac
    if [ -n "$exit_ip" ] && ! ip_on_machine "$exit_ip"; then
        die "exit-ip $exit_ip не принадлежит этому серверу (проверьте адрес: ip -4 addr)"
    fi
    p_ttl=$(get_preset_field "$preset" 2); p_ts=$(get_preset_field "$preset" 3)
    p_win=$(get_preset_field "$preset" 4); p_ws=$(get_preset_field "$preset" 5)
    p_strict=$(get_preset_field "$preset" 6)
    p_plo=$(get_preset_field "$preset" 7); p_phi=$(get_preset_field "$preset" 8)
    p_synopts=$(get_preset_field "$preset" 9)

    save_orig
    migrate_manual_files
    mkdir -p "$STATE_DIR"

    if [ "$preset" = "off" ]; then
        log "восстанавливаю оригинальные значения сервера"
        write_sysctl_file off "" "" "" "" ""
        restore_foreign_sysctls
        apply_sysctl
        remove_nft_files
        echo "off" > "$PRESET_FILE"
        [ -n "$exit_ip" ] && echo "$exit_ip" > "$EXITIP_FILE"
        rm -f "$MSSSTRICT_FILE" "$STEALTH_FILE"
        log "готово: отпечаток отключён, настройки из $ORIG_FILE восстановлены"
        return 0
    fi

    # MTU: пресеты рассчитаны на MSS 1460 (MTU 1500)
    local mtu; mtu=$(detect_mtu "${exit_ip:-$(cat "$EXITIP_FILE" 2>/dev/null)}")
    if [ -n "$mtu" ] && [ "$mtu" != "1500" ]; then
        if [ "$mss_strict" = "1" ] && [ -n "${exit_ip}${EXITIP_FILE:+$(cat "$EXITIP_FILE" 2>/dev/null)}" ]; then
            warn "MTU $mtu (нужно 1500): включён --mss-strict, SYN будет рекламировать MSS 1460 принудительно"
        else
            warn "MTU $mtu вместо 1500 — SYN рекламирует MSS $((mtu-40)), отпечаток неполный."
            warn "добавьте --exit-ip IP --mss-strict, чтобы форсировать MSS 1460 через nft"
        fi
    fi

    # wscale -> размер пространства: 2^(ws+15) (формула ilog2(space)-15, ядро 6.x)
    local space=$(( 1 << (p_ws + 15) ))

    # чужие sysctl-файлы не должны перебивать наш при загрузке
    neutralize_foreign_sysctls
    echo "$preset" > "$PRESET_FILE"
    [ "$mss_strict" = "1" ] && echo 1 > "$MSSSTRICT_FILE" || rm -f "$MSSSTRICT_FILE"

    # stealth: явный флаг > сохранённый выбор > дефолт ВКЛ (тишина = как у ~99%
    # реальных Windows за роутером). На IP со слушающими сервисами не включается.
    local stealth_eff
    if [ -n "$stealth" ]; then
        stealth_eff=$stealth
    elif [ -f "$STEALTH_FILE" ]; then
        stealth_eff=$(cat "$STEALTH_FILE")
    else
        stealth_eff=1
    fi
    echo "$stealth_eff" > "$STEALTH_FILE"

    # заготовка sysctl-файла с предварительными значениями
    write_sysctl_file "$preset" $(( p_win * 2 > space ? space : p_win * 2 )) "$space" "$space" "$p_ttl" "$p_ts"
    sysctl -w "net.core.rmem_max=$space" >/dev/null
    apply_sysctl

    # калибровка окна по фактическому SYN
    local src=""
    [ -n "$exit_ip" ] && src="$exit_ip"
    [ -z "$src" ] && [ -f "$EXITIP_FILE" ] && src="$(cat "$EXITIP_FILE")"
    ensure_tcpdump
    log "калибрую окно под $p_win байт (wscale $p_ws)${src:+, источник $src}..."
    local rmem1 rmem2
    rmem2=$space
    rmem1=$(calibrate_window "$p_win" "$rmem2" "$src" "${TCPF_DST:-1.1.1.1}")

    # финальная запись и применение
    write_sysctl_file "$preset" "$rmem1" "$rmem2" "$rmem2" "$p_ttl" "$p_ts"
    apply_sysctl

    # сверка: ключи реально применились (в LXC/OpenVZ запись может резаться)
    local rb_ttl rb_ecn
    rb_ttl=$(sysctl_get net.ipv4.ip_default_ttl); rb_ecn=$(sysctl_get net.ipv4.tcp_ecn)
    [ "$rb_ttl" = "$p_ttl" ] || warn "TTL не применился (получено '$rb_ttl' вместо '$p_ttl') — LXC/OpenVZ read-only?"
    [ "$rb_ecn" = "2" ] || warn "tcp_ecn не применился (получено '$rb_ecn' вместо '2') — LXC/OpenVZ read-only?"

    # nft-страховка: TTL/MSS + IP ID (windows) + stealth — по выходящему IP.
    # Явный exit-ip (--exit-ip или сохранённый) vs автоопределение: stealth
    # требует именно явного — пользователь должен осознанно назвать «тёмный» IP
    local nft_ip="" ip_explicit=0
    [ -n "$exit_ip" ] && { nft_ip="$exit_ip"; ip_explicit=1; }
    [ -z "$nft_ip" ] && [ -f "$EXITIP_FILE" ] && { nft_ip="$(cat "$EXITIP_FILE")"; ip_explicit=1; }
    [ -z "$nft_ip" ] && nft_ip="$(detect_src)"
    local ipid_flag=0
    [ "$preset" = "windows" ] && ipid_flag=1
    if [ -n "$exit_ip" ] || [ -f "$EXITIP_FILE" ] || [ "$ipid_flag" = "1" ] || [ "$stealth_eff" = "1" ]; then
        ensure_nft
    fi
    if [ -n "$nft_ip" ]; then
        [ -n "$exit_ip" ] && echo "$exit_ip" > "$EXITIP_FILE"
        local strict_eff="$mss_strict"
        [ "$strict_eff" != "1" ] && [ -f "$MSSSTRICT_FILE" ] && strict_eff=1
        # stealth v1.5: только явный exit-ip + 2+ публичных IP + «тёмный» exit-ip.
        # Отказ не ошибка apply: остальной пресет применяется как обычно.
        if [ "$stealth_eff" = "1" ]; then
            local sreason
            if [ "$ip_explicit" != "1" ]; then
                sreason="exit-ip не указан явно (--exit-ip IP)"
            else
                sreason=$(stealth_block_reason "$nft_ip")
            fi
            if [ -n "$sreason" ]; then
                warn "stealth НЕ включён: $sreason"
                warn "аудит портов и вердикт: tcp-fingerprint ports"
                stealth_eff=0
            fi
        fi
        write_nft_files "$nft_ip" "$p_ttl" "$strict_eff" "$ipid_flag" "$stealth_eff"
        # самопроверка: новые правила не должны ломать исходящую связь
        if ! outbound_ok "${src:-}"; then
            warn "nft-правила v2 сломали исходящую связь — откатываю IP ID/stealth, оставляю TTL/MSS"
            write_nft_files "$nft_ip" "$p_ttl" "$strict_eff" 0 0
        fi
        local extras=""
        [ "$ipid_flag" = "1" ]   && extras="$extras, IP ID"
        [ "$stealth_eff" = "1" ] && extras="$extras, stealth"
        log "nft-страховка установлена для $nft_ip (unit: tcp-fingerprint-nft)$extras"
    else
        warn "не удалось определить исходящий IP — nft-страховка/IP ID/stealth пропущены"
    fi

    log "пресет '$preset' применён и сохранён ($SYSCTL_FILE)"
    if [ "$stealth_eff" = "1" ]; then
        log "STEALTH ВКЛ: $nft_ip полностью закрыт для входящих (ping/пробы портов молчи); отключить: apply <preset> --no-stealth"
    fi
    echo -e "${C_G}──────────────────────────────────────────────────────────────${C_0}"
    echo -e "${C_G}  Настройки применены и уже действуют.${C_0}"
    echo -e "${C_Y}  Рекомендуется перезагрузить сервер (${C_0}${C_G}reboot${C_0}${C_Y}), чтобы убедиться,${C_0}"
    echo -e "${C_Y}  что они вступили в силу с чистой загрузки.${C_0}"
    echo -e "${C_G}──────────────────────────────────────────────────────────────${C_0}"
    log "проверка: tcp-fingerprint.sh verify"
}

cmd_status() {
    echo -e "${C_C}=== tcp-fingerprint v$VERSION ===${C_0}"
    if [ -f "$PRESET_FILE" ]; then
        echo "пресет: $(cat "$PRESET_FILE")"
    else
        echo "пресет: не установлен (скрипт не применялся)"
    fi
    echo "файл:   ${SYSCTL_FILE} $([ -f "$SYSCTL_FILE" ] && echo '[есть]' || echo '[нет]')"
    [ -f "$EXITIP_FILE" ] && echo "exit-ip: $(cat "$EXITIP_FILE")"
    [ -f "$MSSSTRICT_FILE" ] && echo "mss-strict: вкл (MSS 1460 форсируется nft)"
    echo "stealth: $(stealth_display)"
    [ -f "$UNIT_FILE" ] && echo "nft-unit: $(systemctl is-active tcp-fingerprint-nft.service 2>/dev/null)"
    echo "--- текущие значения ядра ---"
    echo "net.ipv4.ip_default_ttl = $(sysctl_get net.ipv4.ip_default_ttl)"
    echo "net.ipv4.tcp_timestamps = $(sysctl_get net.ipv4.tcp_timestamps)"
    echo "net.ipv4.tcp_ecn        = $(sysctl_get net.ipv4.tcp_ecn)"
    echo "net.ipv4.tcp_sack       = $(sysctl_get net.ipv4.tcp_sack)"
    echo "net.ipv4.tcp_rmem       = $(sysctl_get net.ipv4.tcp_rmem | tr '\t' ' ')"
    echo "net.ipv4.ip_local_port_range = $(sysctl_get net.ipv4.ip_local_port_range | tr '\t' ' ')"
    echo "net.core.rmem_max       = $(sysctl_get net.core.rmem_max)"
    echo "MTU (default route)     = $(detect_mtu)"
    if [ -f "$ORIG_FILE" ]; then
        echo "--- оригиналы (для off) ---"
        grep -v '^#' "$ORIG_FILE" | grep -v '^$'
    fi
}

cmd_verify() {
    local ip="" dst="${TCPF_DST:-1.1.1.1}"
    while [ $# -gt 0 ]; do
        case "$1" in
            --ip) ip="$2"; shift 2 ;;
            --dst) dst="$2"; shift 2 ;;
            *) die "неизвестный аргумент: $1" ;;
        esac
    done
    need_root; ensure_tools; ensure_tcpdump
    local preset="none"
    [ -f "$PRESET_FILE" ] && preset="$(cat "$PRESET_FILE")"
    [ "$preset" = "none" ] && die "пресет не применён (сначала apply)"
    [ -z "$ip" ] && [ -f "$EXITIP_FILE" ] && ip="$(cat "$EXITIP_FILE")"

    local meas ttl win mss ws ts ece id kinds sport
    meas=$(measure_syn_full "$ip" "$dst") || die "SYN не пойман — проверьте связность с $dst"
    IFS='|' read -r ttl win mss ws ts ece id kinds sport <<< "$meas"

    local e_ttl e_ts e_win e_ws e_mss sack e_synopts="" e_plo="" e_phi=""
    if [ "$preset" = "off" ]; then
        e_ttl=$(trim_noncomments "$ORIG_FILE" | awk '/ip_default_ttl/{print $3}')
        e_ts=$(trim_noncomments "$ORIG_FILE" | awk '/tcp_timestamps/{print $3}')
        e_win=""; e_ws=""
    else
        e_ttl=$(get_preset_field "$preset" 2)
        e_ts=$(get_preset_field "$preset" 3)
        e_win=$(get_preset_field "$preset" 4)
        e_ws=$(get_preset_field "$preset" 5)
        e_synopts=$(get_preset_field "$preset" 9)
        e_plo=$(get_preset_field "$preset" 7); e_phi=$(get_preset_field "$preset" 8)
    fi
    ece_exp=0   # все пресеты: не просим ECN в SYN (как Windows/Android/iOS)
    sack=$(sysctl_get net.ipv4.tcp_sack)
    # ожидаемый MSS: 1460 при mss-strict или MTU 1500, иначе MTU-40
    if [ -f "$MSSSTRICT_FILE" ]; then
        e_mss=1460
    else
        local mtu; mtu=$(detect_mtu "$ip")
        [ -n "$mtu" ] && [ "$mtu" != "1500" ] && e_mss=$((mtu-40)) || e_mss=1460
    fi

    # IP ID (только windows): цепочка nft существует и юнит активен
    local ipid_ok="" ipid_fact="native"
    if [ "$preset" = "windows" ]; then
        if [ -f "$NFT_FILE" ] && grep -q 'chain ipid' "$NFT_FILE" 2>/dev/null \
           && systemctl is-active -q tcp-fingerprint-nft.service 2>/dev/null \
           && nft list table ip tcp_fingerprint 2>/dev/null | grep -q 'chain ipid'; then
            ipid_ok=1
            local ipid_pkts
            ipid_pkts=$(nft list table ip tcp_fingerprint 2>/dev/null | grep -A2 'chain ipid' | grep -oE 'packets [0-9]+' | head -1 | grep -oE '[0-9]+')
            ipid_fact="nft: ${ipid_pkts:-0} пак.; id SYN ${id:-?}"
        else
            ipid_ok=0
            ipid_fact="не найдена"
        fi
    fi

    echo -e "${C_C}=== verify (пресет: $preset, src: ${ip:-default}, MTU: $(detect_mtu "$ip")) ===${C_0}"
    local function_row; function_row() { # $1=имя $2=факт $3=ожид $4=ok?
        if [ "$4" = "1" ]; then
            printf "%-12s факт %-24s ожид %-10s ${C_G}PASS${C_0}\n" "$1" "$2" "$3"
        else
            printf "%-12s факт %-24s ожид %-10s ${C_R}FAIL${C_0}\n" "$1" "$2" "$3"
        fi
    }
    function_row "TTL" "$ttl" "${e_ttl:-*}" "$([ "$ttl" = "${e_ttl:-}" ] && echo 1 || echo 0)"
    [ -n "$e_win" ] && function_row "окно" "$win" "$e_win" "$([ "$win" = "$e_win" ] && echo 1 || echo 0)"
    [ -n "$e_ws" ] && function_row "wscale" "$ws" "$e_ws" "$([ "$ws" = "$e_ws" ] && echo 1 || echo 0)"
    function_row "timestamps" "$ts" "${e_ts:-*}" "$([ "$ts" = "${e_ts:-}" ] && echo 1 || echo 0)"
    function_row "ECN(ECE)" "$ece" "$ece_exp" "$([ "$ece" = "$ece_exp" ] && echo 1 || echo 0)"
    function_row "sack" "$sack" "1" "$([ "$sack" = "1" ] && echo 1 || echo 0)"
    function_row "mss" "$mss" "$e_mss" "$([ "$mss" = "$e_mss" ] && echo 1 || echo 0)"
    local opts_ok=0 ports_ok=0
    if [ "$preset" != "off" ]; then
        [ "$kinds" = "$e_synopts" ] && opts_ok=1
        case "$sport" in ''|"?"*) ports_ok=0 ;; *)
            [ "$sport" -ge "$e_plo" ] 2>/dev/null && [ "$sport" -le "$e_phi" ] 2>/dev/null && ports_ok=1 ;;
        esac
        function_row "опцииSYN" "${kinds:-?}" "$e_synopts" "$opts_ok"
        function_row "порты" "${sport:-?}" "$e_plo-$e_phi" "$ports_ok"
    fi
    [ "$preset" = "windows" ] && function_row "ip-id" "$ipid_fact" "активна" "$ipid_ok"
    echo -e "${C_D}живая проверка JA4T: https://browserleaks.com/ip (TCP/IP Fingerprint)${C_0}"
    # код возврата: 0 если всё сошлось (return, не exit — чтобы не убивать меню)
    local rc=0
    [ "$ttl" = "${e_ttl:-}" ] || rc=1
    [ "$ts" = "${e_ts:-}" ] || rc=1
    [ -n "$e_ws" ] && [ "$ws" != "$e_ws" ] && rc=1
    [ "$ece" = "0" ] || rc=1
    [ "$sack" = "1" ] || rc=1
    [ "$mss" = "$e_mss" ] || rc=1
    if [ "$preset" != "off" ]; then
        [ "$opts_ok" = "1" ]  || rc=1
        [ "$ports_ok" = "1" ] || rc=1
    fi
    if [ "$preset" = "windows" ]; then
        [ "$ipid_ok" = "1" ] || rc=1
    fi
    return $rc
}

# ==================== аудит портов ===========================================
# Полный список слушающих TCP/UDP с процессами, предупреждения о портах,
# «выдающих сервер», и вердикт: возможен ли stealth на exit-ip.
cmd_ports() {
    local exitip=""
    [ -f "$EXITIP_FILE" ] && exitip="$(cat "$EXITIP_FILE")"
    while [ $# -gt 0 ]; do
        case "$1" in
            --exit-ip) exitip="$2"; shift 2 ;;
            *) die "неизвестный аргумент: $1" ;;
        esac
    done
    need_root; ensure_tools

    local pub_list pub_sp n_pub
    pub_list=$(public_ipv4_list)
    pub_sp=$(echo "$pub_list" | tr '\n' ' ')
    n_pub=$(count_public_ipv4)
    echo -e "${C_C}=== tcp-fingerprint ports — аудит слушающих портов ===${C_0}"
    echo "публичные IPv4 (${n_pub:-0}): $(echo "$pub_list" | paste -sd, -)"
    echo ""
    printf "%-6s %-6s %-24s %s\n" "ПРОТО" "ПОРТ" "АДРЕС" "ПРОЦЕСС"
    listeners_raw | sort -t$'\t' -k3,3n | while IFS=$'\t' read -r pr a pt proc; do
        printf "%-6s %-6s %-24s %s\n" "$pr" "$pt" "$a" "${proc:--}"
    done

    # предупреждения: внешне видимые порты из таблицы «выдающих сервер»
    local warns="" pr a pt proc d ispub i
    while IFS=$'\t' read -r pr a pt proc; do
        case "$a" in
            127.*|::1|[::1]) continue ;;   # localhost снаружи не виден
        esac
        ispub=0
        case "$a" in "*"|"0.0.0.0"|"[::]") ispub=1 ;; esac
        if [ "$ispub" != "1" ]; then
            for i in $pub_sp; do [ "$a" = "$i" ] && { ispub=1; break; }; done
        fi
        [ "$ispub" = "1" ] || continue
        d=$(known_port_desc "$pt")
        if [ -n "$d" ]; then
            warns="${warns}  $pt/$pr ${proc:+($proc)} — $d\n"
        else
            # нестандартный порт на wildcard: отвечает на всех адресах, включая выходной
            case "$a" in
                "*"|"0.0.0.0"|"[::]")
                    warns="${warns}  $pt/$pr ${proc:+($proc)} — слушает на всех адресах (0.0.0.0/*), отвечает и на выходном IP\n" ;;
            esac
        fi
    done < <(listeners_raw | sort -t$'\t' -k3,3n)
    echo ""
    if [ -n "$warns" ]; then
        echo -e "${C_Y}⚠ Порты, выдающие сервер (внешне видимые):${C_0}"
        echo -e "$warns"
        echo -e "${C_D}  совет: привязывайте сервисы к основному IP вместо 0.0.0.0/* —${C_0}"
        echo -e "${C_D}  выходной адрес должен молчать${C_0}"
    else
        echo -e "${C_G}внешне видимых «серверных» портов не найдено${C_0}"
    fi

    # вердикт по exit-ip: та же логика, что в apply (stealth_block_reason)
    echo ""
    if [ -n "$exitip" ]; then
        if ! ip_on_machine "$exitip"; then
            echo -e "Вердикт для exit-ip ${C_Y}$exitip${C_0}: ${C_R}адрес не принадлежит серверу${C_0}"
        else
            local rs; rs=$(stealth_block_reason "$exitip")
            if [ -n "$rs" ]; then
                echo -e "Вердикт для exit-ip ${C_Y}$exitip${C_0}: ${C_R}stealth НЕВОЗМОЖЕН${C_0}"
                echo "  причина: $rs"
            else
                echo -e "Вердикт для exit-ip ${C_G}$exitip${C_0}: ${C_G}тёмный (не слушает ничего) — stealth возможен${C_0}"
            fi
        fi
    else
        echo "exit-ip не задан — вердикт недоступен (задайте: tcp-fingerprint ports --exit-ip IP или п.8 меню)"
    fi
}

cmd_uninstall() {
    local assume=0
    [ "${1:-}" = "-y" ] || [ "${1:-}" = "--yes" ] && assume=1
    need_root; ensure_tools
    if [ "$assume" != "1" ] && [ "${ASSUME_YES:-0}" != "1" ]; then
        if ! confirm_yn "Удалить tcp-fingerprint и восстановить оригинальные настройки?" n; then
            log "отменено"; return 0
        fi
    fi
    if [ -f "$ORIG_FILE" ]; then
        cp "$ORIG_FILE" "$SYSCTL_FILE"
        apply_sysctl
    else
        warn "оригиналов не сохранено ($ORIG_FILE) — просто удаляю наш sysctl-файл"
    fi
    restore_foreign_sysctls
    rm -f "$SYSCTL_FILE"
    remove_nft_files
    rm -rf "$STATE_DIR"
    log "готово: sysctl-файл, nft-таблица, unit и state удалены, оригиналы восстановлены"

    # удалить и сам скрипт («UNINSTALL — удалить всё»): установленную копию — всегда;
    # на Linux rm запущенного скрипта безопасен (bash продолжает из открытого дескриптора)
    local self="${BASH_SOURCE[0]:-}" installed="/usr/local/sbin/tcp-fingerprint"
    if [ -f "$installed" ]; then
        rm -f "$installed"
        log "удалён $installed"
    fi
    if [ -n "$self" ] && [ -f "$self" ] && [ "$self" != "$installed" ]; then
        log "локальная копия $self оставлена (это не установленная версия)"
    fi
}

cmd_install() {
    local dest="/usr/local/sbin/tcp-fingerprint"
    need_root
    local self="${BASH_SOURCE[0]:-}"
    # запущен из файла (не из pipа) и это точно наш скрипт — просто копируем
    if [ -n "$self" ] && [ "$self" != "$dest" ] && [ -f "$self" ] \
       && grep -q "tcp-fingerprint" "$self" 2>/dev/null; then
        cp "$self" "$dest" && chmod 755 "$dest"
        log "установлено: $dest — теперь доступна команда: tcp-fingerprint"
        return 0
    fi
    # pip-режим или самообновление — скачиваем свежую версию во временный файл,
    # заменяем установленную копию ТОЛЬКО при успехе (чтобы не сломать рабочую)
    local tmp; tmp=$(mktemp)
    log "скачиваю: $RAW_URL"
    if command -v wget >/dev/null 2>&1; then
        # таймауты обязательны: без них wget вечно висит на заглохшем соединении CDN
        wget -qO "$tmp" --timeout=15 --tries=2 "$RAW_URL" 2>/dev/null
    elif command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$tmp" "$RAW_URL" 2>/dev/null
    else
        rm -f "$tmp"
        die "нет ни wget, ни curl. Установите: sudo apt-get install -y wget"
    fi
    if [ -f "$tmp" ] && grep -q "tcp-fingerprint" "$tmp"; then
        mv "$tmp" "$dest" && chmod 755 "$dest"
        log "установлено/обновлено: $dest — команда: tcp-fingerprint"
    else
        rm -f "$tmp"
        if [ -f "$dest" ]; then
            warn "скачивание не удалось (проверьте сеть и доступность репозитория) — установленная копия $dest не тронута"
        else
            die "скачивание не удалось — проверьте сеть и доступность $RAW_URL"
        fi
    fi
}

cmd_help() {
    cat <<EOF
tcp-fingerprint v$VERSION — TCP/IP-отпечаток сервера под выбранную ОС
Debian 12/13, работает из pipа или после установки в /usr/local/sbin.
Запуск без аргументов в терминале показывает интерактивное меню.

Команды:
  apply <windows|android|iphone|off> [--exit-ip IP] [--mss-strict]
        [--stealth|--no-stealth] [-y]
        Применить пресет. --exit-ip — выходящий IP ноды: включает nft-страховку
        TTL/IP ID/stealth именно для него и калибровку окна с этого источника
        (без него берётся source default-маршрута).
        --mss-strict — форсировать MSS 1460 через nft, полезно при MTU != 1500.
        stealth — по умолчанию ВКЛ: входящие SYN/новый UDP/ping на exit IP
        молча дропаются, как это выглядит у Windows за роутером (~99% машин).
        Требования: 2+ публичных IPv4 на сервере, exit-ip указан явно и на нём
        не слушает ни один сервис (TCP и UDP, включая wildcard 0.0.0.0/*).
        Если условие не выполнено, stealth не включится (остальной пресет
        применяется как обычно), а в выводе будет конкретная причина.
        --no-stealth отключает. stealth НЕ трогает исходящий трафик.
  verify [--ip X.X.X.X] [--dst HOST]
        Захватить живой SYN и сверить TTL/окно/wscale/timestamps/ECN/SACK/MSS,
        порядок опций SYN, исходящий порт (диапазон пресета) и IP ID (windows).
  ports [--exit-ip IP]
        Аудит слушающих портов: TCP/UDP, адрес привязки (0.0.0.0/* или конкретный
        IP), процесс. Предупреждения о портах, «выдающих сервер» (SSH, HTTP/HTTPS,
        панели, БД...), и вердикт: возможен ли stealth на exit-ip. Отказ stealth
        при apply всегда сопровождается конкретным списком слушателей.
  status            Текущее состояние, значения ядра, оригиналы.
  install           Скопировать скрипт в /usr/local/sbin (появится команда tcp-fingerprint).
  uninstall [-y]    Вернуть оригинальные настройки и удалить ВСЁ, включая установленную
                    копию /usr/local/sbin/tcp-fingerprint.
  help              Эта справка.

Зависимости: ядро-утилиты (sysctl/ip/ss/awk/grep) есть в любой Debian; nft нужен
для --exit-ip, IP ID и stealth; tcpdump — для калибровки и verify. Меню использует
whiptail — он входит в Debian 12/13 по умолчанию; если его нет, используется
простое bash-меню со стрелками. В меню отсутствующие пакеты предлагается
установить прямо из скрипта; в CLI печатается команда установки.

Пресеты (JA4T-совместимость):
  windows  TTL 128, без TS, окно 64240, wscale 8, порты 49152-65535,
           IP ID — глобальный счётчик +1/пакет [full: клон Win10/11]
  android  TTL 64, TS, окно 65535, wscale 9, порты 32768-60999 (дефолт Linux),
           IP ID нативный [full: стек Linux = Android]
  iphone   TTL 64, TS, окно 65535, wscale 4 (⚠ режет скорость), порты
           49152-65535 (как у iOS/BSD), IP ID нативный
           [partial: порядок TCP-опций iOS невоспроизводим sysctl]
  off      восстановить оригинальные настройки сервера

Важно:
  * stealth — это «тёмный» выходной IP: без входящих ответов (ping/пробы).
    Он требует выделенный выходной адрес, на котором не слушает ничего:
    порт 22 «слушает на 0.0.0.0» закрывает stealth для всех адресов сразу.
    Сервисы привязывайте к основному IP, а не к выходному и не к 0.0.0.0;
    stealth не прячет уже открытые порты, он делает тише закрытые.
    Диагностика: ping на exit-ip и пробы портов будут молчать — это норма;
    отключить: apply <preset> --no-stealth; аудит: tcp-fingerprint ports;
  * не поднимайте tcp_rmem[2]/net.core.rmem_max выше значений пресета —
    сломается window scale (tcp_wmem скрипт сознательно не трогает);
  * wscale 4 (iphone) ограничивает окно 1MB -> скорость одного соединения
    ~окно/RTT: при 100мс ≈ 84 Мбит/с; если скорость важнее — windows/android;
  * в LXC/OpenVZ часть sysctl может быть read-only: скрипт проверяет,
    что ключи реально применились, и предупреждает, если нет.
EOF
}

# ==================== интерактивное меню ====================================
# быстрая перегенерация только nft-файла из сохранённого состояния (тумблер stealth)
regen_nft_current() {
    local preset ip ttl strict=0 ipid=0 stealth=1
    preset=$(cat "$PRESET_FILE" 2>/dev/null) || return 1
    case "$preset" in windows|android|iphone) ;; *) return 1 ;; esac
    ip=""; [ -f "$EXITIP_FILE" ] && ip="$(cat "$EXITIP_FILE")"
    [ -z "$ip" ] && ip="$(detect_src)"
    [ -z "$ip" ] && { warn "не удалось определить exit IP — нечего перегенерировать"; return 1; }
    ttl=$(get_preset_field "$preset" 2)
    [ -f "$MSSSTRICT_FILE" ] && strict=1
    [ "$preset" = "windows" ] && ipid=1
    [ -f "$STEALTH_FILE" ] && stealth="$(cat "$STEALTH_FILE")"
    if [ "$stealth" = "1" ]; then
        local rs; rs=$(stealth_block_reason "$ip")
        [ -n "$rs" ] && { warn "stealth применить нельзя: $rs"; return 1; }
    fi
    ensure_nft
    write_nft_files "$ip" "$ttl" "$strict" "$ipid" "$stealth"
    if ! outbound_ok "$([ -f "$EXITIP_FILE" ] && cat "$EXITIP_FILE" || echo "")"; then
        warn "связь сломалась — откатываю stealth"; write_nft_files "$ip" "$ttl" "$strict" "$ipid" 0
    fi
    log "nft перегенерирована для $ip (stealth: $([ "$stealth" = "1" ] && echo ВКЛ || echo ВЫКЛ))"
}

# ==================== переключатель stealth (меню) ===========================
# Глобальная STEALTH_MSG: причина отказа или пусто. Включение — ТОЛЬКО если
# условия выполнены (иначе состояние не меняется, никаких циклов «вкл/выкл»);
# выключение — всегда возможно.
STEALTH_MSG=""
stealth_toggle() {
    STEALTH_MSG=""
    local cur=0
    [ -f "$STEALTH_FILE" ] && cur="$(cat "$STEALTH_FILE")"
    local eip="не задан"; [ -f "$EXITIP_FILE" ] && eip="$(cat "$EXITIP_FILE")"
    local preset; preset="$(cat "$PRESET_FILE" 2>/dev/null || echo none)"
    if [ "$cur" = "0" ]; then
        # хотят ВКЛЮЧИТЬ — сначала проверяем условия
        local rs=""
        [ "$eip" = "не задан" ] && rs="exit-ip не указан (--exit-ip IP или пункт «Выходящий IP»)"
        [ -z "$rs" ] && rs=$(stealth_block_reason "$eip")
        if [ -n "$rs" ]; then
            STEALTH_MSG="$rs"
            return 0
        fi
        echo 1 > "$STEALTH_FILE"
    else
        echo 0 > "$STEALTH_FILE"
    fi
    local new; new="$(cat "$STEALTH_FILE")"
    case "$preset" in
        windows|android|iphone)
            if [ -f "$NFT_FILE" ]; then
                ( regen_nft_current )
            else
                local newflag="--no-stealth"
                [ "$new" = "1" ] && newflag="--stealth"
                local extra="$newflag"
                [ "$eip" != "не задан" ] && extra="--exit-ip $eip $newflag"
                log "переприменяю пресет $preset со stealth=$new..."
                ( ASSUME_YES=1 cmd_apply "$preset" $extra )
            fi
            ;;
        *) log "stealth = $new (применится при следующем apply)" ;;
    esac
}

# ==================== состояния для меню (честные и однозначные) =============
# Пресет одной строкой: сохранённое имя + сверка с живым ядром (по TTL).
# При первом запуске файла состояния нет — «не установлен».
preset_display() {
    local p="не установлен"
    [ -f "$PRESET_FILE" ] && p="$(cat "$PRESET_FILE")"
    case "$p" in
        windows|android|iphone)
            local want live
            want=$(get_preset_field "$p" 2)
            live=$(sysctl_get net.ipv4.ip_default_ttl)
            if [ "$want" = "$live" ]; then
                echo "$p (активен)"
            else
                echo "$p (⚠ ядро не совпадает — перепримените)"
            fi ;;
        off) echo "off (отпечаток отключён)" ;;
        *) echo "$p" ;;
    esac
}

# Состояние stealth одним словом + причина. Три состояния:
#   работает  — nft-цепочка стоит, входящие на exit-ip дропаются
#   ожидает   — включено, но условие не выполнено (причина: ...)
#   выключен  — осознанно отключено (--no-stealth)
# $1 = "short" — без причины (для шапки меню)
stealth_display() {
    if [ -f "$NFT_FILE" ] && grep -q 'echo-request' "$NFT_FILE" 2>/dev/null; then
        echo "работает"
        return
    fi
    local pref=""
    [ -f "$STEALTH_FILE" ] && pref="$(cat "$STEALTH_FILE")"
    if [ "$pref" = "0" ]; then
        echo "выключен (--no-stealth)"
        return
    fi
    if [ "$pref" = "1" ]; then
        local sip=""; [ -f "$EXITIP_FILE" ] && sip="$(cat "$EXITIP_FILE")"
        local rs; rs=$(stealth_block_reason "$sip")
        if [ -n "$rs" ]; then
            if [ "${1:-}" = "short" ]; then echo "ожидает"; else echo "ожидает: $rs"; fi
        else
            echo "включён, применится при apply"
        fi
        return
    fi
    echo "не задано (по умолчанию вкл при apply)"
}

# wscale из rmem_max: ilog2(x)-15 (та же формула, что у пресетов)
wscale_from_rmax() {
    local x="${1:-0}" w=0
    while [ "$x" -gt 1 ] 2>/dev/null; do x=$(( x / 2 )); w=$((w + 1)); done
    echo $(( w > 15 ? w - 15 : 0 ))
}

# человекочитаемый размер: 8388608 -> "8 МБ"
humansize() {
    local x="${1:-0}"
    if [ "$x" -ge 1048576 ] 2>/dev/null; then echo "$(( x / 1048576 )) МБ"
    elif [ "$x" -ge 1024 ] 2>/dev/null; then echo "$(( x / 1024 )) КБ"
    else echo "${x} Б"; fi
}

# действие по индексу выбранного пункта (общее для стрелок и цифрового ввода)
run_menu_action() { # $1 = индекс 0..10
    local idx="$1"
    local sflag="--stealth"
    [ -f "$STEALTH_FILE" ] && [ "$(cat "$STEALTH_FILE")" = "0" ] && sflag="--no-stealth"
    local eip="не задан"; [ -f "$EXITIP_FILE" ] && eip="$(cat "$EXITIP_FILE")"
    case "$idx" in
        0|1|2)
            local p=""; [ "$idx" = "0" ] && p=windows; [ "$idx" = "1" ] && p=android; [ "$idx" = "2" ] && p=iphone
            local extra="$sflag"
            [ "$eip" != "не задан" ] && extra="--exit-ip $eip $sflag"
            # под-оболочка: любой die внутри не выкидывает из меню
            ( ASSUME_YES=1 cmd_apply "$p" $extra )
            ;;
        3) ( ASSUME_YES=1 cmd_apply off ) ;;
        4) ( cmd_status ) ;;
        5) ( ASSUME_YES=1 cmd_verify ) ;;
        6) ( cmd_ports ) ;;
        7)
            local newip preset
            printf "Выходящий IP (Enter — оставить): "
            read -r newip
            if [ -n "$newip" ]; then
                echo "$newip" > "$EXITIP_FILE"
                preset="$(cat "$PRESET_FILE" 2>/dev/null || echo none)"
                case "$preset" in
                    windows|android|iphone)
                        log "переприменяю пресет $preset с новым exit-ip..."
                        ( ASSUME_YES=1 cmd_apply "$preset" --exit-ip "$newip" "$sflag" )
                        ;;
                esac
            fi
            ;;
        8)
            stealth_toggle
            [ -n "$STEALTH_MSG" ] && warn "stealth включить нельзя: $STEALTH_MSG"
            ;;
        9) ( cmd_install ) ;;
        10) ( cmd_uninstall ) ;;
    esac
}

# ==================== интерактивное меню =====================================
# Основное — whiptail (входит в Debian 12/13 по умолчанию, Priority: important):
# TUI-окна с рамками, стрелки + Enter, вывод действий в прокручиваемых окнах.
# Нюанс: newt (движок whiptail) читает клавиатуру из /dev/tty, а не из stdin —
# поэтому whiptail используется только при живом терминале; в пайпах и скриптах
# (TTY нет) — fallback на bash-меню со стрелками/цифрами, которое читает stdin.
menu() {
    MENU_MODE=1
    if command -v whiptail >/dev/null 2>&1 && [ -t 0 ] && [ -t 1 ]; then
        menu_whiptail
    else
        menu_bash
    fi
}

# снять ANSI-управляющие последовательности из файла (newt в textbox рисует их
# как мусор вида ^[[1;32m — цвета включаются на старте, когда stdout — TTY)
strip_ansi() { sed -i -r "s/\x1B\[[0-9;?]*[A-Za-z]//g" "$1"; }

# прогнать команду и показать её вывод в окне с прокруткой
wt_box() { # $1 = заголовок окна, остальные = команда с аргументами
    local title="$1"; shift
    local f
    f=$(mktemp /tmp/tcpf-box.XXXXXX)
    ( "$@" ) > "$f" 2>&1 </dev/null
    strip_ansi "$f"
    whiptail --title "$title" --scrolltext --textbox "$f" 26 84 >/dev/tty 2>&1 || true
    rm -f "$f"
}

menu_whiptail() {
    local ttl ts ecn sack rmax pr mtu eip
    while true; do
        # --- состояния для инфо-шапки и пунктов ---
        ttl=$(sysctl_get net.ipv4.ip_default_ttl); ts=$(sysctl_get net.ipv4.tcp_timestamps)
        ecn=$(sysctl_get net.ipv4.tcp_ecn); sack=$(sysctl_get net.ipv4.tcp_sack)
        rmax=$(sysctl_get net.core.rmem_max)
        pr=$(sysctl_get net.ipv4.ip_local_port_range | tr '\t' '-')
        mtu=$(detect_mtu); eip="не задан"
        [ -f "$EXITIP_FILE" ] && eip="$(cat "$EXITIP_FILE")"
        local sfull sshort
        sfull=$(stealth_display); sshort=$(stealth_display short)
        local info="пресет: $(preset_display)
TTL $ttl · timestamps $([ "$ts" = "0" ] && echo выкл || echo вкл) · ECN $([ "$ecn" = "2" ] && echo выкл || echo вкл) · SACK $([ "$sack" = "1" ] && echo вкл || echo выкл) · MTU ${mtu:-?}
wscale $(wscale_from_rmax "$rmax") (буфер rmem_max $(humansize "$rmax")) · исходящие порты $pr
exit-ip $eip · stealth: $sshort"
        [ "$sshort" = "ожидает" ] && info+=" — ${sfull#ожидает: }"

        local choice rc
        choice=$(whiptail --title "tcp-fingerprint v$VERSION" --menu "$info" 26 84 12 \
            "1"  "Применить WINDOWS — полный клон Win10/11 (JA4T full)" \
            "2"  "Применить ANDROID — стек Linux как у Android (full)" \
            "3"  "Применить IPHONE — параметры iOS (partial ⚠ скорость)" \
            "4"  "Отключить отпечаток (OFF)" \
            "5"  "Статус" \
            "6"  "Verify — живая проверка SYN (10 полей)" \
            "7"  "Аудит портов — слушающие TCP/UDP + вердикт" \
            "8"  "Выходящий IP: $eip" \
            "9"  "Stealth: [$sshort]" \
            "10" "Установить в /usr/local/sbin" \
            "11" "Удалить всё (uninstall)" \
            3>&1 1>&2 2>&3)
        rc=$?
        [ "$rc" != "0" ] && { echo "Выход."; return 0; }

        local sflag="--stealth"
        [ -f "$STEALTH_FILE" ] && [ "$(cat "$STEALTH_FILE")" = "0" ] && sflag="--no-stealth"
        case "$choice" in
            1|2|3)
                local p=windows
                [ "$choice" = "2" ] && p=android
                [ "$choice" = "3" ] && p=iphone
                local extra="$sflag"
                [ "$eip" != "не задан" ] && extra="--exit-ip $eip $sflag"
                # под-оболочка: die внутри не выкидывает из меню
                wt_box "Применение: $p" cmd_apply "$p" $extra
                ;;
            4) wt_box "OFF" cmd_apply off ;;
            5) wt_box "Статус" cmd_status ;;
            6) wt_box "Verify" cmd_verify ;;
            7) wt_box "Аудит портов" cmd_ports ;;
            8)
                local newip preset pref="${eip/не задан/}"
                while true; do
                    newip=$(whiptail --title "Выходящий IP" --inputbox \
"IP, с которого уходит трафик: к нему привязаны nft-страховка TTL/MSS, счётчик IP ID и stealth.
Пусто и OK — оставить как есть." 13 68 "$pref" 3>&1 1>&2 2>&3) || break
                    [ -z "$newip" ] && break
                    if ip_on_machine "$newip"; then
                        echo "$newip" > "$EXITIP_FILE"
                        preset="$(cat "$PRESET_FILE" 2>/dev/null || echo none)"
                        case "$preset" in
                            windows|android|iphone)
                                wt_box "Смена exit-ip" cmd_apply "$preset" --exit-ip "$newip" "$sflag" ;;
                        esac
                        break
                    fi
                    whiptail --title "Ошибка" --msgbox \
"$newip не принадлежит этому серверу.
Проверьте адрес: ip -4 addr" 10 60
                    pref="$newip"  # не терять введённое — поправить и повторить
                done
                ;;
            9)
                local outf
                outf=$(mktemp /tmp/tcpf-st.XXXXXX)
                stealth_toggle > "$outf" 2>&1
                if [ -n "$STEALTH_MSG" ]; then
                    whiptail --title "Stealth недоступен" --msgbox \
"Stealth включить нельзя: $STEALTH_MSG

Требования stealth:
· на сервере 2+ публичных IPv4
· exit-ip указан явно (пункт «Выходящий IP»)
· на exit-ip не слушает ни один сервис (TCP и UDP, включая 0.0.0.0/*)

Подробный аудит: пункт «Аудит портов»." 17 72
                else
                    whiptail --title "Stealth" --msgbox "Stealth: $(stealth_display short)." 9 50
                fi
                [ -s "$outf" ] && { strip_ansi "$outf"; whiptail --title "Stealth — вывод" --scrolltext --textbox "$outf" 22 82 >/dev/tty 2>&1; }
                rm -f "$outf"
                ;;
            10) wt_box "Установка" cmd_install ;;
            11)
                if whiptail --title "Удаление" --yesno \
"Удалить tcp-fingerprint и вернуть оригинальные настройки сервера?" 10 62
                then
                    wt_box "Uninstall" cmd_uninstall -y
                fi ;;
        esac
    done
}

# ---- fallback: bash-меню (если whiptail отсутствует) ------------------------
# Полноэкранное стрелочное меню (чистый bash): ↑/↓ + Enter, цифры как быстрый
# ввод. Экран перерисовывается, выбранный пункт подсвечен, снизу — подсказка.
menu_bash() {
    MENU_MODE=1
    local sel=0 i n key k
    local -a rto=()
    # живой TTY: ждать клавишу сколько угодно (закрытие окна убьёт процесс по
    # SIGHUP — таймер не нужен); пайп/скрипт: 60 секунд, чтобы не висеть вечно
    [ -t 0 ] || rto=(-t 60)
    local -a items hints
    while true; do
        # --- состояния для шапки и пунктов ---
        local ttl ts ecn sack rmax pr mtu eip
        ttl=$(sysctl_get net.ipv4.ip_default_ttl); ts=$(sysctl_get net.ipv4.tcp_timestamps)
        ecn=$(sysctl_get net.ipv4.tcp_ecn); sack=$(sysctl_get net.ipv4.tcp_sack)
        rmax=$(sysctl_get net.core.rmem_max)
        pr=$(sysctl_get net.ipv4.ip_local_port_range | tr '\t' '-')
        mtu=$(detect_mtu); eip="не задан"
        [ -f "$EXITIP_FILE" ] && eip="$(cat "$EXITIP_FILE")"
        local sfull sshort scolor
        sfull=$(stealth_display); sshort=$(stealth_display short)
        case "$sshort" in
            работает) scolor="$C_G" ;;
            ожидает)  scolor="$C_Y" ;;
            *)        scolor="$C_D" ;;
        esac

        items=(
            "Применить: WINDOWS — полный клон Win10/11"
            "Применить: ANDROID — стек Linux как у Android"
            "Применить: IPHONE — параметры iOS (partial ⚠)"
            "Отключить отпечаток (OFF)"
            "Статус"
            "Verify — живая проверка SYN"
            "Аудит портов"
            "Выходящий IP: $eip"
            "Stealth: ${scolor}${sshort}${C_0}"
            "Установить в /usr/local/sbin"
            "Удалить всё (uninstall)"
            "Выход"
        )
        hints=(
            "JA4T Win10/11 full: 64240_2-1-1-4-1-3_1460_8 + порты 49152-65535 + счётчик IP ID как в Windows"
            "full: 64/TS/65535/ws9, порты 32768-60999 — ядро Linux и так совпадает со стеком Android"
            "partial: порядок опций iOS невоспроизводим; ⚠ wscale 4 режет скорость одного потока (~окно/RTT)"
            "вернуть исходные значения сервера, оставаясь под управлением скрипта"
            "текущие значения ядра, состояние stealth и оригиналы для отката"
            "захватить живой SYN и сверить 10 полей: TTL/окно/wscale/TS/ECN/SACK/MSS/опции/порты/IP ID"
            "все слушающие TCP/UDP с процессами, «выдающие сервер» порты, вердикт по exit-ip"
            "к нему привязаны nft-страховка TTL/MSS и счётчик IP ID; stealth требует явного exit-ip"
            "тишина входящих на exit-ip, как у Windows за роутером; требует 2+ публичных IP и тёмый exit-ip"
            "команда tcp-fingerprint станет доступна из любого места"
            "вернуть оригиналы и удалить все файлы скрипта, включая установленную копию"
            "—"
        )
        n=${#items[@]}
        [ "$sel" -ge "$n" ] 2>/dev/null && sel=$(( n - 1 ))

        # --- отрисовка (перерисовка экрана, без скролла) ---
        printf '\033[H\033[2J'
        printf "${C_G}──═${C_0} ${C_C}tcp-fingerprint ${C_D}v$VERSION${C_0}  ${C_Y}%s${C_0}\n" "$(preset_display)"
        printf "${C_G}║${C_0} ${C_D}TTL %s · timestamps %s · ECN %s · SACK %s · MTU %s${C_0}\n" \
            "$ttl" "$([ "$ts" = "0" ] && echo выкл || echo вкл)" \
            "$([ "$ecn" = "2" ] && echo выкл || echo вкл)" \
            "$([ "$sack" = "1" ] && echo вкл || echo выкл)" "${mtu:-?}"
        printf "${C_G}║${C_0} ${C_D}wscale %s (буфер rmem_max %s) · исходящие порты %s${C_0}\n" \
            "$(wscale_from_rmax "$rmax")" "$(humansize "$rmax")" "$pr"
        printf "${C_G}║${C_0} ${C_D}exit-ip %s · stealth: %b%b${C_0}\n" "$eip" "$scolor" "$sshort"
        printf "\n"
        for ((i = 0; i < n; i++)); do
            if [ "$i" = "$sel" ]; then
                printf "  ${C_C}▶ %b${C_0}\n" "${items[$i]}"
            else
                printf "    %b\n" "${items[$i]}"
            fi
        done
        printf "\n  ${C_D}%b${C_0}\n" "${hints[$sel]}"
        printf "\n  ${C_D}↑/↓ — выбор · Enter — действие · 1-9 — быстрый выбор · q — выход${C_0}"

        # --- ввод ---
        # таймаут 10 мин: если ввод кончился (пайп/обрыв сессии без SIGHUP) —
        # выходим, а не висим в read вечно; живой пользователь за 10 мин нажмёт что-то
        key=""
        IFS= read -rsn1 "${rto[@]}" key || {
            printf '\n%s\n' "Ввод не поступает — выход из меню."
            return 0
        }
        if [ "$key" = $'\x1b' ]; then
            k=""
            read -rsn2 -t 0.05 k || true
            case "$k" in
                '[A') sel=$(( (sel + n - 1) % n )) ;;
                '[B') sel=$(( (sel + 1) % n )) ;;
            esac
            continue
        fi
        case "$key" in
            "")  # Enter — выполнить выбранный
                printf '\033[H\033[2J'
                if [ "$sel" -eq "$(( n - 1 ))" ]; then
                    echo "Выход."; return 0
                fi
                run_menu_action "$sel"
                printf "\n%s" "Нажмите Enter..."
                # любое посимвольное чтение (не строчный read -r): смешение
                # raw/canonical режимов tty при pty-вводе теряет символы
                IFS= read -rsn1 "${rto[@]}" || true
                ;;
            [1-9])
                printf '\033[H\033[2J'
                local idx=$(( key - 1 ))
                # «10» = две клавиши: '1' и быстро '0' → Установить
                if [ "$key" = "1" ]; then
                    k=""
                    read -rsn1 -t 0.05 k || true
                    [ "$k" = "0" ] && idx=9
                fi
                if [ "$idx" -eq 10 ]; then echo "Выход."; return 0; fi
                run_menu_action "$idx"
                printf "\n%s" "Нажмите Enter..."
                IFS= read -rsn1 "${rto[@]}" || true
                ;;
            u|U|у|У)
                printf '\033[H\033[2J'
                ( cmd_uninstall )
                printf "\n%s" "Нажмите Enter..."
                IFS= read -rsn1 "${rto[@]}" || true ;;
            0|q|Q|й|Й)
                echo ""; echo "Выход."; return 0 ;;
        esac
    done
}

# ==================== main ===================================================
main() {
    local cmd="${1:-}"
    if [ -z "$cmd" ]; then
        if [ -t 0 ] && [ -t 1 ]; then
            need_root; ensure_tools
            menu
        else
            cmd_help
        fi
        return
    fi
    shift
    case "$cmd" in
        apply)      need_root; ensure_tools; cmd_apply "$@" ;;
        status)     need_root; ensure_tools; cmd_status ;;
        verify)     ASSUME_YES=${ASSUME_YES:-0}; need_root; ensure_tools; cmd_verify "$@" ;;
        ports)      need_root; ensure_tools; cmd_ports "$@" ;;
        off)        need_root; ensure_tools; cmd_apply off "$@" ;;
        uninstall)  cmd_uninstall "$@" ;;
        install)    cmd_install ;;
        help|--help|-h) cmd_help ;;
        --version|-v) echo "$NAME v$VERSION" ;;
        menu)       need_root; ensure_tools; menu ;;
        *) die "неизвестная команда '$cmd' (см. tcp-fingerprint.sh help)" ;;
    esac
}

# автоочистка: запущено из /tmp (меню-однострочник) — убрать файл за собой при выходе.
# Чужие файлы и установленные копии не трогаются — только наш путь.
case "${BASH_SOURCE[0]:-}" in
    /tmp/tcp-fingerprint.sh) trap 'rm -f /tmp/tcp-fingerprint.sh' EXIT ;;
esac

main "$@"
