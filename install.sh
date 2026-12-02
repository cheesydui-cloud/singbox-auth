#!/usr/bin/env bash
# 客户执行的安装入口。授权通过后，才会向授权服务器领取真正的安装脚本。
set -euo pipefail

# 授权服务器在下发本文件时会把 __LICENSE_BASE__ 换成真实地址。
# 也可以在执行前设置环境变量 SINGBOX_LICENSE_URL 覆盖。
LICENSE_BASE="${SINGBOX_LICENSE_URL:-__LICENSE_BASE__}"
LICENSE_BASE="${LICENSE_BASE%/}"

info() { echo -e "\033[1;34m[INFO]\033[0m $*"; }
err()  { echo -e "\033[1;31m[ERR]\033[0m $*" >&2; }

if [ "$(id -u)" != "0" ]; then
    err "请用 root 运行此安装命令"
    exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
    err "系统没有 curl，请先安装 curl"
    exit 1
fi

case "$LICENSE_BASE" in
    http://*|https://*) ;;
    *)
        err "授权服务器地址未配置。请在授权后台复制安装命令。"
        exit 1
        ;;
esac

AUTH_CODE="${SINGBOX_AUTH_CODE:-}"
if [ -z "$AUTH_CODE" ]; then
    read -r -p "请输入授权码: " AUTH_CODE
fi
AUTH_CODE=$(printf '%s' "$AUTH_CODE" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')
if [ -z "$AUTH_CODE" ]; then
    err "未输入授权码，安装已取消"
    exit 1
fi
case "$AUTH_CODE" in
    *[!A-Z0-9-]*)
        err "授权码格式不正确"
        exit 1
        ;;
esac

umask 077
tmp=$(mktemp)
hdr=$(mktemp)
trap 'rm -f "$tmp" "$hdr"' EXIT

http=$(curl -sS --max-time 60 -D "$hdr" -o "$tmp" -w "%{http_code}" \
    -X POST "${LICENSE_BASE}/v1/install" \
    -H "Content-Type: application/json" \
    --data "{\"code\":\"${AUTH_CODE}\"}") || {
    err "无法连接授权服务器"
    exit 1
}

if [ "$http" != "200" ]; then
    msg=$(sed -n 's/.*"error"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp" | head -n 1)
    err "${msg:-授权失败，安装已取消}"
    exit 1
fi

if ! head -n 1 "$tmp" | grep -q 'bash'; then
    err "授权服务器返回的安装脚本异常"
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

info "授权码已接受，开始安装"
bash "$tmp"
