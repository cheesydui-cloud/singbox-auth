#!/usr/bin/env bash
# 客户执行的安装入口。授权通过后，才会向授权服务器领取真正的安装脚本。
set -euo pipefail

# 授权服务器在下发本文件时会把 __LICENSE_BASE__ 换成真实地址。
# 也可以在执行前设置环境变量 SINGBOX_LICENSE_URL 覆盖。
LICENSE_BASE="${SINGBOX_LICENSE_URL:-__LICENSE_BASE__}"
LICENSE_BASE="${LICENSE_BASE%/}"

ui_tty() {
    [ -t 1 ] && [ "${TERM:-}" != "dumb" ]
}

ui_show_cursor() {
    printf '\033[?25h' >/dev/tty 2>/dev/null || printf '\033[?25h'
}

ui_palette() {
    case $(( $1 % 6 )) in
        0) printf 196;;
        1) printf 208;;
        2) printf 226;;
        3) printf 46;;
        4) printf 51;;
        *) printf 201;;
    esac
}

ui_rule() {
    local shift=$1 width=${2:-48} i c
    printf '  '
    for ((i = 0; i < width; i++)); do
        c=$(ui_palette $((i + shift)))
        printf '\033[38;5;%sm=\033[0m' "$c"
    done
}

ui_title() {
    local text=$1 shift=$2 i c ch
    for ((i = 0; i < ${#text}; i++)); do
        ch=${text:i:1}
        c=$(ui_palette $((i + shift)))
        printf '\033[1;38;5;%sm%s\033[0m' "$c" "$ch"
    done
}

# 每次重绘固定 6 行，避免光标上移后把画面撕开。
ui_frame() {
    local shift=$1
    local marks='.+*o+*.+'
    local i ch c
    printf '\033[K  '
    for ((i = 0; i < 46; i++)); do
        ch=${marks:$(( (i + shift) % ${#marks} )):1}
        c=$(ui_palette $((i + shift)))
        if (( (i + shift) % 5 == 0 )); then
            printf '\033[1;38;5;%sm%s\033[0m' "$c" "$ch"
        else
            printf ' '
        fi
    done
    printf '\n\033[K'
    ui_rule "$shift"
    printf '\n\033[K        '
    ui_title "CNODELINK" "$shift"
    printf '    '
    ui_title "SING-BOX" $((shift + 3))
    printf '\n\033[K'
    printf '               \033[1;38;5;51m授权安装\033[0m\n\033[K'
    ui_rule $((shift + 3))
    printf '\n\033[K                  \033[2;38;5;250m准备连接授权服务器\033[0m\n'
}

ui_intro() {
    local frame
    if ! ui_tty; then
        echo "CnodeLink Sing-box 授权安装"
        return
    fi
    printf '\033[?25l'
    for frame in 0 1 2 3 4 5 6 7 8 9 10; do
        [ "$frame" -gt 0 ] && printf '\033[6A'
        ui_frame "$frame"
        sleep 0.06
    done
    ui_show_cursor
    echo
}

ui_ok() {
    if ui_tty; then
        echo -e "\033[1;38;5;46m  +\033[0m $*"
    else
        echo "OK $*"
    fi
}

ui_fail() {
    if ui_tty; then
        echo -e "\033[1;38;5;196m  x\033[0m $*" >&2
    else
        echo "ERR $*" >&2
    fi
}

ui_spin() {
    local pid=$1 msg=$2 i=0 c ch
    if ! ui_tty; then
        return
    fi
    printf '\033[?25l'
    while kill -0 "$pid" 2>/dev/null; do
        c=$(ui_palette "$i")
        case $((i % 4)) in
            0) ch='|';;
            1) ch='/';;
            2) ch='-';;
            *) ch='\';;
        esac
        printf '\r\033[K  \033[1;38;5;%sm%s\033[0m  %s' "$c" "$ch" "$msg"
        i=$((i + 1))
        sleep 0.08
    done
    printf '\r\033[K'
    ui_show_cursor
}

tmp=""
hdr=""
codefile=""
cleanup() {
    ui_show_cursor
    rm -f "$tmp" "$hdr" "$codefile"
}
trap cleanup EXIT

ui_intro

if [ "$(id -u)" != "0" ]; then
    ui_fail "请用 root 运行此安装命令"
    exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
    ui_fail "系统没有 curl，请先安装 curl"
    exit 1
fi

case "$LICENSE_BASE" in
    http://*|https://*) ;;
    *)
        ui_fail "授权服务器地址未配置。请在授权后台复制安装命令。"
        exit 1
        ;;
esac

AUTH_CODE="${SINGBOX_AUTH_CODE:-}"
if [ -z "$AUTH_CODE" ]; then
    if ui_tty; then
        printf '\033[1;38;5;51m  请输入授权码\033[0m \033[2m向管理员领取\033[0m\n'
        printf '\033[1;38;5;201m  > \033[0m'
        read -r AUTH_CODE
    else
        ui_fail "未提供授权码。请设置 SINGBOX_AUTH_CODE 后重试"
        exit 1
    fi
fi
AUTH_CODE=$(printf '%s' "$AUTH_CODE" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')
if [ -z "$AUTH_CODE" ]; then
    ui_fail "未输入授权码，安装已取消"
    exit 1
fi
case "$AUTH_CODE" in
    *[!A-Z0-9-]*)
        ui_fail "授权码格式不正确"
        exit 1
        ;;
esac

umask 077
tmp=$(mktemp)
hdr=$(mktemp)
codefile=$(mktemp)

set +e
curl -sS --max-time 60 -D "$hdr" -o "$tmp" -w "%{http_code}" \
    -X POST "${LICENSE_BASE}/v1/install" \
    -H "Content-Type: application/json" \
    --data "{\"code\":\"${AUTH_CODE}\"}" >"$codefile" &
curl_pid=$!
ui_spin "$curl_pid" "正在核验授权码"
wait "$curl_pid"
curl_rc=$?
set -e
if [ "$curl_rc" -ne 0 ]; then
    ui_fail "无法连接授权服务器"
    exit 1
fi

http=$(tr -d '\r\n' <"$codefile")
if [ "$http" != "200" ]; then
    msg=$(sed -n 's/.*"error"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp" | head -n 1)
    ui_fail "${msg:-授权失败，安装已取消}"
    exit 1
fi

if ! head -n 1 "$tmp" | grep -q 'bash'; then
    ui_fail "授权服务器返回的安装脚本异常"
    exit 1
fi

token=$(grep -i '^X-Install-Token:' "$hdr" | head -n 1 | cut -d' ' -f2- | tr -d '\r[:space:]')
confirm=$(grep -i '^X-License-Confirm:' "$hdr" | head -n 1 | cut -d' ' -f2- | tr -d '\r[:space:]')
if [ -n "${token:-}" ]; then
    export SINGBOX_INSTALL_TOKEN="$token"
fi
if [ -n "${confirm:-}" ]; then
    export SINGBOX_LICENSE_CONFIRM_URL="$confirm"
fi
export SINGBOX_AUTH_CODE="$AUTH_CODE"

ui_ok "授权码已接受，开始安装"
echo
ui_show_cursor
bash "$tmp"
