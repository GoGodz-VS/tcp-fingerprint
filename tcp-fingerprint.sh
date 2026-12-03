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
#
# Не трогает: sshd, fail2ban, docker, tcp_wmem, nft-таблицы других сервисов
# (управляет только своей таблицей tcp_fingerprint). Все изменения обратимы:
# `uninstall` возвращает оригиналы.
#
# Запуск без аргументов в интерактивном терминале показывает меню.
#
# Использование:
#   tcp-fingerprint.sh apply <windows|android|iphone|off> [--exit-ip IP] [--mss-strict] [-y]
#   tcp-fingerprint.sh status
#   tcp-fingerprint.sh verify [--ip X.X.X.X]
#   tcp-fingerprint.sh uninstall [-y]
#   tcp-fingerprint.sh help
#
# Работает и из pipа: curl ... | bash -s -- apply windows
# ============================================================================
set -u

VERSION="1.3.6"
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
FOREIGN_DIR="$STATE_DIR/foreign"          # бэкапы чужих sysctl-файлов (для off/uninstall)

# --- пресеты: preset|ttl|timestamps|window|wscale|strict ---------------------
# strict: 1 = жёстко подгонять wscale (для iphone требует rmem_max=512KB);
#         0 = не жертвовать пропускной способностью, wscale останется системным.
# Порядок опций SYN (меняется только ядром, не sysctl):
#   windows: mss,nop,nop,sackOK,nop,ws   — совпадает с Win10/11  (full)
#   android: mss,sack,ts,nop,ws          — совпадает с Android   (full)
#   iphone : совпадает только TTL/окно/TS/wscale, порядок опций iOS
#            (mss,nop,ws,nop,nop,ts,sok,eol) невоспроизводим sysctl (partial)
PRESET_TABLE="
windows|128|0|64240|8|1
android|64|1|65535|9|1
iphone|64|1|65535|4|1
off|-|-|-|-|-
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

get_preset_field() { # $1=preset $2=номер поля (1..6)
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

# ============================ зависимости ===================================
# Ядро (есть в любой Debian 12/13): sysctl, ip, awk, grep — отсутствие
# означает нестандартную систему; die с подсказкой.
ensure_tools() {
    for c in sysctl ip awk grep; do
        command -v "$c" >/dev/null || die "нет утилиты '$c' — установите: apt-get install -y iproute2 gawk procps"
    done
}

# nft — нужен только для nft-страховки (apply --exit-ip / переключения пресетов с ней).
# В меню предлагается установка, в CLI — подсказка.
ensure_nft() {
    command -v nft >/dev/null 2>&1 && return 0
    if apt_get_offer_install nftables "nftables (нужен для TTL/MSS-страховки на exit IP)"; then
        return 0
    fi
    die "нет nft. Установите: sudo apt-get install -y nftables  (или запустите без --exit-ip)"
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
# measure_syn_full <src-ip|""> <dst-ip> -> "ttl|win|mss|wscale|ts|ece"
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
    echo "${ttl:-?}|${win:-?}|${mss:-?}|${ws:-?}|$ts|$ece"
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
            echo "net.core.rmem_max = $(sysctl_get net.core.rmem_max)"
        } > "$ORIG_FILE"
        log "оригинальные значения сохранены в $ORIG_FILE"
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
        grep -Eq "^[[:space:]]*(net\.ipv4\.(ip_default_ttl|tcp_timestamps|tcp_rmem|tcp_ecn|tcp_sack)|net\.core\.rmem_max)[[:space:]]*=" "$f" || continue
        bak="$FOREIGN_DIR/$(echo "$f" | tr '/' '_')"
        [ -f "$bak" ] || cp "$f" "$bak"
        if sed -Ei "s@^([[:space:]]*)((net\.ipv4\.(ip_default_ttl|tcp_timestamps|tcp_rmem|tcp_ecn|tcp_sack))|(net\.core\.rmem_max))[[:space:]]*=.*\$@\1# tcp-fingerprint: отключено (бэкап $bak): \2@" "$f"; then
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
write_nft_files() { # $1 = exit ip, $2 = ttl (число), $3 = mss_strict (0/1)
    local ip="$1" ttl="$2" strict="${3:-0}"
    local mss_rule=""
    if [ "$strict" = "1" ]; then
        mss_rule='        tcp flags & (syn | rst) == syn tcp option maxseg size set 1460'
    fi
    cat > "$NFT_FILE" <<EOF
# tcp-fingerprint: страховка TTL=$ttl${strict:+ + MSS 1460} для трафика с выходящего IP $ip
# Загрузка: systemctl restart tcp-fingerprint-nft (unit сам удаляет таблицу перед применением)
table ip tcp_fingerprint {
    chain out {
        type filter hook postrouting priority mangle; policy accept;
        ip saddr $ip ip ttl set $ttl
$mss_rule
    }
}
EOF
    # если mss_rule пустая — убрать пустую строку, чтобы файл оставался валидным
    if [ "$strict" != "1" ]; then
        sed -i '/^$/d' "$NFT_FILE"
    fi
    cat > "$UNIT_FILE" <<EOF
[Unit]
Description=tcp-fingerprint: TTL insurance nft table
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
net.core.rmem_max = $rmax
EOF
    fi
}

# ==================== команды ===============================================
cmd_apply() {
    local preset="${1:-}" exit_ip="" assume=0 mss_strict=0
    shift || true
    while [ $# -gt 0 ]; do
        case "$1" in
            --exit-ip)   exit_ip="$2"; shift 2 ;;
            --mss-strict) mss_strict=1; shift ;;
            -y|--yes)    assume=1; shift ;;
            *) die "неизвестный аргумент: $1" ;;
        esac
    done
    need_root; ensure_tools
    ASSUME_YES=$assume
    local p_ttl p_ts p_win p_ws p_strict
    case "$preset" in
        windows|android|iphone|off) ;;
        *) die "пресет должен быть: windows | android | iphone | off (см. help)" ;;
    esac
    p_ttl=$(get_preset_field "$preset" 2); p_ts=$(get_preset_field "$preset" 3)
    p_win=$(get_preset_field "$preset" 4); p_ws=$(get_preset_field "$preset" 5)
    p_strict=$(get_preset_field "$preset" 6)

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
        rm -f "$MSSSTRICT_FILE"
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

    # TTL/MSS-страховка через nft (по выходящему IP)
    if [ -n "$exit_ip" ] || [ -f "$EXITIP_FILE" ]; then
        ensure_nft
    fi
    if [ -n "$exit_ip" ]; then
        echo "$exit_ip" > "$EXITIP_FILE"
        write_nft_files "$exit_ip" "$p_ttl" "$mss_strict"
        log "nft-страховка установлена для $exit_ip (unit: tcp-fingerprint-nft)"
    elif [ -f "$EXITIP_FILE" ]; then
        write_nft_files "$(cat "$EXITIP_FILE")" "$p_ttl" "$([ -f "$MSSSTRICT_FILE" ] && echo 1 || echo 0)"
        log "nft-страховка обновлена для $(cat "$EXITIP_FILE")"
    fi

    log "пресет '$preset' применён и сохранён ($SYSCTL_FILE)"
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
    [ -f "$UNIT_FILE" ] && echo "nft-unit: $(systemctl is-active tcp-fingerprint-nft.service 2>/dev/null)"
    echo "--- текущие значения ядра ---"
    echo "net.ipv4.ip_default_ttl = $(sysctl_get net.ipv4.ip_default_ttl)"
    echo "net.ipv4.tcp_timestamps = $(sysctl_get net.ipv4.tcp_timestamps)"
    echo "net.ipv4.tcp_ecn        = $(sysctl_get net.ipv4.tcp_ecn)"
    echo "net.ipv4.tcp_sack       = $(sysctl_get net.ipv4.tcp_sack)"
    echo "net.ipv4.tcp_rmem       = $(sysctl_get net.ipv4.tcp_rmem | tr '\t' ' ')"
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

    local meas ttl win mss ws ts ece
    meas=$(measure_syn_full "$ip" "$dst") || die "SYN не пойман — проверьте связность с $dst"
    IFS='|' read -r ttl win mss ws ts ece <<< "$meas"

    local e_ttl e_ts e_win e_ws e_mss sack
    if [ "$preset" = "off" ]; then
        e_ttl=$(trim_noncomments "$ORIG_FILE" | awk '/ip_default_ttl/{print $3}')
        e_ts=$(trim_noncomments "$ORIG_FILE" | awk '/tcp_timestamps/{print $3}')
        e_win=""; e_ws=""
    else
        e_ttl=$(get_preset_field "$preset" 2)
        e_ts=$(get_preset_field "$preset" 3)
        e_win=$(get_preset_field "$preset" 4)
        e_ws=$(get_preset_field "$preset" 5)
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

    echo -e "${C_C}=== verify (пресет: $preset, src: ${ip:-default}, MTU: $(detect_mtu "$ip")) ===${C_0}"
    local function_row; function_row() { # $1=имя $2=факт $3=ожид $4=ok?
        if [ "$4" = "1" ]; then
            printf "%-12s факт %-10s ожид %-10s ${C_G}PASS${C_0}\n" "$1" "$2" "$3"
        else
            printf "%-12s факт %-10s ожид %-10s ${C_R}FAIL${C_0}\n" "$1" "$2" "$3"
        fi
    }
    function_row "TTL" "$ttl" "${e_ttl:-*}" "$([ "$ttl" = "${e_ttl:-}" ] && echo 1 || echo 0)"
    [ -n "$e_win" ] && function_row "окно" "$win" "$e_win" "$([ "$win" = "$e_win" ] && echo 1 || echo 0)"
    [ -n "$e_ws" ] && function_row "wscale" "$ws" "$e_ws" "$([ "$ws" = "$e_ws" ] && echo 1 || echo 0)"
    function_row "timestamps" "$ts" "${e_ts:-*}" "$([ "$ts" = "${e_ts:-}" ] && echo 1 || echo 0)"
    function_row "ECN(ECE)" "$ece" "$ece_exp" "$([ "$ece" = "$ece_exp" ] && echo 1 || echo 0)"
    function_row "sack" "$sack" "1" "$([ "$sack" = "1" ] && echo 1 || echo 0)"
    function_row "mss" "$mss" "$e_mss" "$([ "$mss" = "$e_mss" ] && echo 1 || echo 0)"
    echo -e "${C_D}живая проверка JA4T: https://browserleaks.com/ip (TCP/IP Fingerprint)${C_0}"
    # код возврата: 0 если всё сошлось (return, не exit — чтобы не убивать меню)
    local rc=0
    [ "$ttl" = "${e_ttl:-}" ] || rc=1
    [ "$ts" = "${e_ts:-}" ] || rc=1
    [ -n "$e_ws" ] && [ "$ws" != "$e_ws" ] && rc=1
    [ "$ece" = "0" ] || rc=1
    [ "$sack" = "1" ] || rc=1
    [ "$mss" = "$e_mss" ] || rc=1
    return $rc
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
  apply <windows|android|iphone|off> [--exit-ip IP] [--mss-strict] [-y]
        Применить пресет. --exit-ip — выходящий IP ноды: включает nft-страховку
        TTL именно для него и калибровку окна с этого источника.
        --mss-strict — форсировать MSS 1460 через nft (нужен --exit-ip),
        полезно при MTU интерфейса != 1500.
  verify [--ip X.X.X.X] [--dst HOST]
        Захватить живой SYN и сверить TTL/окно/wscale/timestamps/ECN/SACK/MSS.
  status            Текущее состояние, значения ядра, оригиналы.
  install           Скопировать скрипт в /usr/local/sbin (появится команда tcp-fingerprint).
  uninstall [-y]    Вернуть оригинальные настройки и удалить ВСЁ, включая установленную
                    копию /usr/local/sbin/tcp-fingerprint.
  help              Эта справка.

Зависимости: ядро-утилиты (sysctl/ip/awk/grep) есть в любой Debian; nft нужен только
для --exit-ip; tcpdump — для калибровки и verify. В меню отсутствующие пакеты
предлагается установить прямо из скрипта; в CLI печатается команда установки.

Пресеты (JA4T-совместимость):
  windows  TTL 128, без TS, окно 64240, wscale 8 — полный клон Win10/11 [full]
  android  TTL 64, TS, окно 65535, wscale 9 — стек Linux ≈ Android [full]
  iphone   TTL 64, TS, окно 65535, wscale 4 — параметры совпадают,
           порядок TCP-опций iOS невоспроизводим sysctl [partial]
  off      восстановить оригинальные настройки сервера

Важно:
  * не поднимайте tcp_rmem[2]/net.core.rmem_max выше значений пресета —
    сломается window scale (tcp_wmem скрипт сознательно не трогает);
  * wscale 4 (iphone) ограничивает окно 1MB -> скорость одного соединения
    ~окно/RTT: при 100мс ≈ 84 Мбит/с; если скорость важнее — windows/android;
  * в LXC/OpenVZ часть sysctl может быть read-only: скрипт проверяет,
    что ключи реально применились, и предупреждает, если нет.
EOF
}

# ==================== интерактивное меню ====================================
menu() {
    local ans preset
    MENU_MODE=1
    while true; do
        preset="не установлен"
        [ -f "$PRESET_FILE" ] && preset="$(cat "$PRESET_FILE")"
        local ttl ts ecn sack rmem rmax mtu eip
        ttl=$(sysctl_get net.ipv4.ip_default_ttl); ts=$(sysctl_get net.ipv4.tcp_timestamps)
        ecn=$(sysctl_get net.ipv4.tcp_ecn); sack=$(sysctl_get net.ipv4.tcp_sack)
        rmem=$(sysctl_get net.ipv4.tcp_rmem | tr '\t' ' '); rmax=$(sysctl_get net.core.rmem_max)
        mtu=$(detect_mtu); eip="-"
        [ -f "$EXITIP_FILE" ] && eip="$(cat "$EXITIP_FILE")"
        echo ""
        echo -e "${C_G}╔══════════════════════════════════════════════════════════╗${C_0}"
        echo -e "${C_G}║${C_C} tcp-fingerprint v$VERSION${C_0}  пресет: ${C_Y}$preset${C_0}"
        echo -e "${C_G}╚══════════════════════════════════════════════════════════╝${C_0}"
        echo -e " ${C_D}TTL=$ttl | TS=$ts | ECN=$ecn | SACK=$sack | MTU=${mtu:-?}${C_0}"
        echo -e " ${C_D}rmem=$rmax | exit-ip=$eip${C_0}"
        echo ""
        echo -e "  ${C_C}1${C_0}) Применить ${C_G}WINDOWS${C_0}  (TTL 128, без TS, окно 64240, ws 8)"
        echo -e "  ${C_C}2${C_0}) Применить ${C_G}ANDROID${C_0}  (TTL 64, TS, окно 65535, ws 9)"
        echo -e "  ${C_C}3${C_0}) Применить ${C_Y}IPHONE${C_0}   (TTL 64, TS, окно 65535, ws 4 — режет скорость)"
        echo -e "  ${C_C}4${C_0}) ${C_Y}OFF${C_0} — отключить отпечаток (вернуть оригиналы)"
        echo -e "  ${C_C}5${C_0}) Статус"
        echo -e "  ${C_C}6${C_0}) Проверка (verify — захват живого SYN)"
        echo -e "  ${C_C}7${C_0}) Задать выходящий IP (сейчас: $eip)"
        echo -e "  ${C_C}8${C_0}) ${C_R}UNINSTALL${C_0} — удалить всё и вернуть оригиналы"
        echo -e "  ${C_C}9${C_0}) Установить/обновить в /usr/local/sbin (команда tcp-fingerprint)"
        echo -e "  ${C_C}0${C_0}) Выход"
        printf "Выбор: "
        read -r ans
        case "$ans" in
            1|2|3)
                local p; [ "$ans" = "1" ] && p=windows; [ "$ans" = "2" ] && p=android; [ "$ans" = "3" ] && p=iphone
                local extra=""
                [ "$eip" != "-" ] && extra="--exit-ip $eip"
                # под-оболочка: любой die внутри не выкидывает из меню
                ( ASSUME_YES=1 cmd_apply "$p" $extra )
                ;;
            4) ( ASSUME_YES=1 cmd_apply off ) ;;
            5) ( cmd_status ) ;;
            6) ( ASSUME_YES=1 cmd_verify ) ;;
            7)
                printf "Выходящий IP (Enter — оставить): "
                read -r newip
                if [ -n "$newip" ]; then
                    echo "$newip" > "$EXITIP_FILE"
                    preset="$(cat "$PRESET_FILE" 2>/dev/null || echo none)"
                    case "$preset" in
                        windows|android|iphone)
                            log "переприменяю пресет $preset с новым exit-ip..."
                            ( ASSUME_YES=1 cmd_apply "$preset" --exit-ip "$newip" )
                            ;;
                    esac
                fi
                ;;
            8) ( cmd_uninstall ) ;;
            9) ( cmd_install ) ;;
            0|q|Q) echo "Выход."; return 0 ;;
            *) echo -e "${C_R}нет такого пункта${C_0}" ;;
        esac
        printf "%s" "Нажмите Enter..."
        read -r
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
