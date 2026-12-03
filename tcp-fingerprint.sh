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
#   net.ipv4.tcp_rmem[1]         — рекламируемое окно в SYN (калибруется)
#   max(tcp_rmem[2], rmem_max)   — window scale: ilog2(space)-15
#                                  ws=8 -> 8MB, ws=9 -> 16MB, ws=4 -> 512KB
#
# Не трогает: sshd, firewall-таблицы других сервисов (sniwatch, nodeguard),
# fail2ban, docker. Все изменения обратимы: `uninstall` возвращает оригиналы.
#
# Использование:
#   tcp-fingerprint.sh apply <windows|android|iphone|off> [--exit-ip IP] [-y]
#   tcp-fingerprint.sh status
#   tcp-fingerprint.sh verify [--ip X.X.X.X]
#   tcp-fingerprint.sh uninstall [-y]
#   tcp-fingerprint.sh help
#
# Работает и из pipа: curl ... | bash -s -- apply windows
# ============================================================================
set -u

VERSION="1.1.0"
NAME="tcp-fingerprint"

# --- управляемые файлы ------------------------------------------------------
# 99-zz-* грузится systemd-sysctl ПОСЛЕДНИМ — перебивает чужие sysctl.d-файлы
SYSCTL_FILE="/etc/sysctl.d/99-zz-tcp-fingerprint.conf"
NFT_FILE="/etc/tcp-fingerprint.nft"
UNIT_FILE="/etc/systemd/system/tcp-fingerprint-nft.service"
STATE_DIR="/var/lib/tcp-fingerprint"
ORIG_FILE="$STATE_DIR/orig.conf"          # оригинальные значения до первого apply
PRESET_FILE="$STATE_DIR/preset"           # имя текущего пресета
EXITIP_FILE="$STATE_DIR/exit_ip"          # выходящий IP (если задан)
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

# ============================ утилиты =======================================
log()  { printf '[%s] %s\n' "$NAME" "$*"; }
warn() { printf '[%s] ВНИМАНИЕ: %s\n' "$NAME" "$*" >&2; }
die()  { printf '[%s] ОШИБКА: %s\n' "$NAME" "$*" >&2; exit 1; }

need_root() {
    [ "$(id -u)" = "0" ] || die "запустите от root (sudo)"
}

get_preset_field() { # $1=preset $2=номер поля (1..5)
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

# ============================ зависимости ===================================
ensure_tools() {
    for c in sysctl ip nft awk grep; do
        command -v "$c" >/dev/null || die "нет утилиты: $c"
    done
}

ensure_tcpdump() { # $1 = авто-установка без вопросов (1/0)
    if command -v tcpdump >/dev/null 2>&1; then return 0; fi
    if [ "${1:-0}" = "1" ] || [ "${ASSUME_YES:-0}" = "1" ]; then
        log "устанавливаю tcpdump..."
        DEBIAN_FRONTEND=noninteractive apt-get install -y tcpdump >/dev/null 2>&1 \
            || die "не удалось установить tcpdump (apt-get install tcpdump)"
    else
        die "для verify нужен tcpdump: apt-get install tcpdump (или повторите с -y)"
    fi
}

# ==================== замер SYN (для калибровки/verify) ======================
# measure_syn_full <src-ip|""> <dst-ip> -> "ttl|win|mss|wscale|ts"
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
    local ttl win mss ws ts
    ttl=$(echo "$line1"   | grep -oE 'ttl [0-9]+' | grep -oE '[0-9]+')
    win=$(echo "$line2"   | grep -oE 'win [0-9]+' | grep -oE '[0-9]+')
    mss=$(echo "$line2"   | grep -oE 'mss [0-9]+' | grep -oE '[0-9]+')
    ws=$(echo "$line2"    | grep -oE 'wscale [0-9]+' | grep -oE '[0-9]+')
    ts=0; echo "$line2" | grep -qiE 'ts val' && ts=1
    echo "${ttl:-?}|${win:-?}|${mss:-?}|${ws:-?}|$ts"
}

# ==================== калибровка окна ========================================
# Подбирает tcp_rmem[1] так, чтобы SYN рекламировал точно $target байт окна.
# Коэффициент окна от буфера (~0.485 на ядрах 6.x) выясняется на месте.
calibrate_window() { # $1=target_window $2=rmem2 $3=src-ip|"" $4=dst
    local target="$1" rmem2="$2" src="$3" dst="${4:-1.1.1.1}"
    local rmem1 meas k i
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
        grep -Eq "^[[:space:]]*(net\.ipv4\.(ip_default_ttl|tcp_timestamps|tcp_rmem)|net\.core\.rmem_max)[[:space:]]*=" "$f" || continue
        bak="$FOREIGN_DIR/$(echo "$f" | tr '/' '_')"
        [ -f "$bak" ] || cp "$f" "$bak"
        if sed -Ei "s@^([[:space:]]*)((net\.ipv4\.(ip_default_ttl|tcp_timestamps|tcp_rmem))|(net\.core\.rmem_max))[[:space:]]*=.*\$@\1# tcp-fingerprint: отключено (бэкап $bak): \2@" "$f"; then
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

# ==================== nft-страховка TTL =====================================
write_nft_files() { # $1 = exit ip, $2 = ttl (число)
    local ip="$1" ttl="$2"
    cat > "$NFT_FILE" <<EOF
# tcp-fingerprint: страховка TTL=$ttl для трафика с выходящего IP $ip
# Загрузка: systemctl restart tcp-fingerprint-nft (unit сам удаляет таблицу перед применением)
table inet tcp_fingerprint {
    chain out {
        type filter hook postrouting priority mangle; policy accept;
        ip saddr $ip ip ttl set $ttl
    }
}
EOF
    cat > "$UNIT_FILE" <<EOF
[Unit]
Description=tcp-fingerprint: TTL insurance nft table
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c '/usr/sbin/nft delete table inet tcp_fingerprint 2>/dev/null; /usr/sbin/nft -f $NFT_FILE'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now tcp-fingerprint-nft.service >/dev/null 2>&1
}

remove_nft_files() {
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
net.ipv4.tcp_rmem = $rmem
net.core.rmem_max = $rmax
EOF
    fi
}

# ==================== команды ===============================================
cmd_apply() {
    local preset="${1:-}" exit_ip="" assume=0
    shift || true
    while [ $# -gt 0 ]; do
        case "$1" in
            --exit-ip) exit_ip="$2"; shift 2 ;;
            -y|--yes)  assume=1; shift ;;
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
        log "готово: отпечаток отключён, настройки из $ORIG_FILE восстановлены"
        return 0
    fi

    # wscale -> размер пространства: 2^(ws+15) (формула ilog2(space)-15, ядро 6.x)
    local space=$(( 1 << (p_ws + 15) ))

    # чужие sysctl-файлы не должны перебивать наш при загрузке
    neutralize_foreign_sysctls
    echo "$preset" > "$PRESET_FILE"

    # заготовка sysctl-файла с предварительными значениями
    write_sysctl_file "$preset" $(( p_win * 2 > space ? space : p_win * 2 )) "$space" "$space" "$p_ttl" "$p_ts"
    sysctl -w "net.core.rmem_max=$space" >/dev/null
    apply_sysctl

    # калибровка окна по фактическому SYN
    local src=""
    [ -n "$exit_ip" ] && src="$exit_ip"
    [ -z "$src" ] && [ -f "$EXITIP_FILE" ] && src="$(cat "$EXITIP_FILE")"
    ensure_tcpdump 0
    log "калибрую окно под $p_win байт (wscale $p_ws)${src:+, источник $src}..."
    local rmem1 rmem2
    rmem2=$space
    rmem1=$(calibrate_window "$p_win" "$rmem2" "$src" "1.1.1.1")

    # финальная запись и применение
    write_sysctl_file "$preset" "$rmem1" "$rmem2" "$rmem2" "$p_ttl" "$p_ts"
    apply_sysctl

    # TTL-страховка через nft (по выходящему IP)
    if [ -n "$exit_ip" ]; then
        echo "$exit_ip" > "$EXITIP_FILE"
        write_nft_files "$exit_ip" "$p_ttl"
        log "nft-страховка TTL установлена для $exit_ip (unit: tcp-fingerprint-nft)"
    elif [ -f "$EXITIP_FILE" ]; then
        write_nft_files "$(cat "$EXITIP_FILE")" "$p_ttl"
        log "nft-страховка TTL обновлена для $(cat "$EXITIP_FILE")"
    fi

    log "пресет '$preset' применён и сохранён ($SYSCTL_FILE)"
    log "проверка: tcp-fingerprint.sh verify"
}

cmd_status() {
    echo "=== tcp-fingerprint v$VERSION ==="
    if [ -f "$PRESET_FILE" ]; then
        echo "пресет: $(cat "$PRESET_FILE")"
    else
        echo "пресет: не установлен (скрипт не применялся)"
    fi
    echo "файл:   ${SYSCTL_FILE} $([ -f "$SYSCTL_FILE" ] && echo '[есть]' || echo '[нет]')"
    [ -f "$EXITIP_FILE" ] && echo "exit-ip: $(cat "$EXITIP_FILE")"
    [ -f "$UNIT_FILE" ] && echo "nft-unit: установлен ($(systemctl is-active tcp-fingerprint-nft.service 2>/dev/null))"
    echo "--- текущие значения ядра ---"
    echo "net.ipv4.ip_default_ttl = $(sysctl_get net.ipv4.ip_default_ttl)"
    echo "net.ipv4.tcp_timestamps = $(sysctl_get net.ipv4.tcp_timestamps)"
    echo "net.ipv4.tcp_rmem       = $(sysctl_get net.ipv4.tcp_rmem | tr '\t' ' ')"
    echo "net.core.rmem_max       = $(sysctl_get net.core.rmem_max)"
    if [ -f "$ORIG_FILE" ]; then
        echo "--- оригиналы (для off) ---"
        grep -v '^#' "$ORIG_FILE" | grep -v '^$'
    fi
}

cmd_verify() {
    local ip="" dst="1.1.1.1"
    while [ $# -gt 0 ]; do
        case "$1" in
            --ip) ip="$2"; shift 2 ;;
            --dst) dst="$2"; shift 2 ;;
            *) die "неизвестный аргумент: $1" ;;
        esac
    done
    need_root; ensure_tools; ensure_tcpdump "${ASSUME_YES:-0}"
    local preset="none"
    [ -f "$PRESET_FILE" ] && preset="$(cat "$PRESET_FILE")"
    [ "$preset" = "none" ] && die "пресет не применён (сначала apply)"
    [ -z "$ip" ] && [ -f "$EXITIP_FILE" ] && ip="$(cat "$EXITIP_FILE")"

    local meas ttl win mss ws ts
    meas=$(measure_syn_full "$ip" "$dst") || die "SYN не пойман — проверьте связность с $dst"
    IFS='|' read -r ttl win mss ws ts <<< "$meas"

    local e_ttl e_ts e_win e_ws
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
    echo "=== verify (пресет: $preset, src: ${ip:-default}) ==="
    printf "%-10s факт %-8s ожид %-8s %s\n" "TTL" "$ttl" "${e_ttl:-*}" "$([ "$ttl" = "$e_ttl" ] && echo PASS || echo FAIL)"
    if [ -n "$e_win" ]; then
        printf "%-10s факт %-8s ожид %-8s %s\n" "окно" "$win" "$e_win" "$([ "$win" = "$e_win" ] && echo PASS || echo FAIL)"
        printf "%-10s факт %-8s ожид %-8s %s\n" "wscale" "$ws" "$e_ws" "$([ "$ws" = "$e_ws" ] && echo PASS || echo FAIL)"
    fi
    printf "%-10s факт %-8s ожид %-8s %s\n" "timestamps" "$ts" "${e_ts:-*}" "$([ "$ts" = "$e_ts" ] && echo PASS || echo FAIL)"
    printf "%-10s факт %-8s\n" "mss" "$mss"
    # JA4T-строка (как её видят детекторы): окно_опции_mss_wscale
    echo "совет: для живой проверки откройте https://browserleaks.com/ip (TCP/IP Fingerprint, JA4T)"
    # код возврата: 0 если TTL/ts/wscale сошлись
    local rc=0
    [ "$ttl" = "$e_ttl" ] || rc=1
    [ "$ts" = "$e_ts" ] || rc=1
    if [ -n "$e_ws" ] && [ "$ws" != "$e_ws" ]; then rc=1; fi
    exit $rc
}

cmd_uninstall() {
    local assume=0
    [ "${1:-}" = "-y" ] || [ "${1:-}" = "--yes" ] && assume=1
    need_root; ensure_tools
    if [ "$assume" != "1" ] && [ "${ASSUME_YES:-0}" != "1" ]; then
        printf "Удалить tcp-fingerprint и восстановить оригинальные настройки? [y/N] "
        read -r ans
        case "$ans" in y|Y|yes|Yes) ;; *) log "отменено"; return 0 ;; esac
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
    log "сам скрипт ($(command -v $NAME 2>/dev/null || echo '/usr/local/sbin/tcp-fingerprint')) удалите вручную при желании"
}

cmd_help() {
    cat <<EOF
tcp-fingerprint v$VERSION — TCP/IP-отпечаток сервера под выбранную ОС
Debian 12/13, работает из pipа или после установки в /usr/local/sbin.

Команды:
  apply <windows|android|iphone|off> [--exit-ip IP] [-y]
        Применить пресет. --exit-ip — выходящий IP ноды: включает nft-страховку
        TTL именно для него и калибровку окна с этого источника.
  verify [--ip X.X.X.X] [--dst HOST]
        Захватить живой SYN и сверить TTL/окно/wscale/timestamps с пресетом.
  status            Текущее состояние, значения ядра, оригиналы.
  uninstall [-y]    Вернуть оригинальные настройки и удалить все файлы скрипта.
  help              Эта справка.

Пресеты (JA4T-совместимость):
  windows  TTL 128, без TS, окно 64240, wscale 8 — полный клон Win10/11 [full]
  android  TTL 64, TS, окно 65535, wscale 9 — стек Linux ≈ Android [full]
  iphone   TTL 64, TS, окно 65535, wscale 4 — параметры совпадают,
           порядок TCP-опций iOS невоспроизводим sysctl [partial]
  off      восстановить оригинальные настройки сервера

Важно:
  * не поднимайте tcp_rmem[2]/net.core.rmem_max выше значений пресета —
    сломается window scale (tcp_wmem скрипт сознательно не трогает);
  * wscale 4 (iphone) ограничивает окно 1MB -> скорость на дальних каналах;
    если критична скорость, а не точность — используйте windows/android.
EOF
}

# ==================== main ===================================================
main() {
    local cmd="${1:-help}"
    [ $# -gt 0 ] && shift
    case "$cmd" in
        apply)      cmd_apply "$@" ;;
        status)     cmd_status ;;
        verify)     ASSUME_YES=${ASSUME_YES:-0}; cmd_verify "$@" ;;
        off)        cmd_apply off "$@" ;;
        uninstall)  cmd_uninstall "$@" ;;
        help|--help|-h) cmd_help ;;
        --version|-v) echo "$NAME v$VERSION" ;;
        *) die "неизвестная команда '$cmd' (см. tcp-fingerprint.sh help)" ;;
    esac
}

# measure_syn (упрощённая, оставлена для совместимости) — удалена
main "$@"
