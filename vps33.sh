#!/usr/bin/env bash
# Debian 12 单节点部署：VLESS + REALITY + XTLS-Vision (TCP 443)
# 用法：bash vps33.sh [install|ssh|show]
# 所有密钥都在 VPS 本地生成，脚本内不含任何凭据。
set -Eeuo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8

XRAY_VERSION="v26.12.22"
XRAY_SHA256="70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"
CONFIG=/etc/xray/config.json
CLIENT=/root/vps33-client.txt
SSH_CONF=/etc/ssh/sshd_config.d/00-hardening.conf
NFT_CONF=/etc/vps33_guard.nft
ADMIN_USER=ops
CANDIDATES=(www.python.org www.debian.org www.kernel.org addons.mozilla.org
            www.nvidia.com www.amd.com www.oracle.com www.gnu.org www.postgresql.org)

WORK=""
TEST_PID=""
FIREWALL_STATE="未启用"

info() { printf '\n\033[32m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33m[注意] %s\033[0m\n' "$*"; }
die()  { printf '\033[31m[停止] %s\033[0m\n' "$*" >&2; exit 1; }

trap 'printf "\033[31m[出错] 第 %s 行执行失败，已停止。请把上面的报错发出来（不要包含密钥）。\033[0m\n" "$LINENO" >&2' ERR
trap '[[ -z "$TEST_PID" ]] || kill "$TEST_PID" 2>/dev/null; [[ -z "$WORK" ]] || rm -rf "$WORK"' EXIT

ask() { # ask 变量名 提示语
    local _input # 不能与调用者的变量同名，否则结果传不出去
    read -r -p "$2" _input </dev/tty
    printf -v "$1" '%s' "$_input"
}

confirm_login() { # 在自动撤销前等待用户输入 YES
    local reply=""
    read -r -t 240 -p "$1" reply </dev/tty || true
    [[ "$reply" == "YES" ]]
}

schedule_undo() { # schedule_undo 单元名 命令... ：5 分钟后自动执行撤销命令
    local unit=$1; shift
    cancel_undo "$unit"
    systemd-run --quiet --collect --unit="$unit" --on-active=5m --timer-property=AccuracySec=1s "$@"
}

cancel_undo() {
    systemctl stop "$1.timer" 2>/dev/null || true
    systemctl reset-failed "$1.service" 2>/dev/null || true
}

ssh_ports() { sshd -T | awk '$1 == "port" {print $2}' | sort -un; }

check_system() {
    [[ $EUID -eq 0 ]] || die "请用 root 运行，或先执行 sudo -i。"
    # shellcheck disable=SC1091
    . /etc/os-release
    [[ "$ID" == debian && "$VERSION_ID" == 12 ]] || die "只支持 Debian 12，当前是 $PRETTY_NAME。"
    [[ "$(uname -m)" == x86_64 ]] || die "只支持 x86_64。"
    [[ -d /run/systemd/system ]] || die "系统没有使用 systemd。"
}

check_port() {
    local used
    used=$(ss -Hlnt 'sport = :443')
    if [[ -n "$used" ]] && ! systemctl is-active --quiet xray; then
        ss -lntp 'sport = :443'
        die "TCP 443 已被其他程序占用，未做任何修改。"
    fi
}

install_packages() {
    info "安装依赖"
    export DEBIAN_FRONTEND=noninteractive
    local opts=(-y -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold) i
    for i in 1 2 3 4 5 6; do # 刚开机时系统可能正在自动更新，占用软件源锁
        apt-get update </dev/null && break
        [[ $i -lt 6 ]] || die "软件源更新失败，请检查上方报错。"
        warn "软件源暂时不可用，20 秒后重试。"
        sleep 20
    done
    apt-get "${opts[@]}" install curl unzip openssl nftables sudo iproute2 ca-certificates unattended-upgrades </dev/null
    # 安全更新交给系统每天自动安装，不在这里整机升级
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
}

enable_bbr() {
    info "开启 BBR"
    modprobe tcp_bbr 2>/dev/null || true
    cat > /etc/sysctl.d/90-bbr.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
    if ! sysctl -p /etc/sysctl.d/90-bbr.conf; then
        rm -f /etc/sysctl.d/90-bbr.conf
        warn "此 VPS 不支持设置 BBR，已跳过，不影响节点使用。"
    fi
}

install_xray() {
    info "安装 Xray $XRAY_VERSION"
    WORK=$(mktemp -d)
    curl -fL --retry 5 --retry-all-errors --connect-timeout 15 -o "$WORK/xray.zip" \
        "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/Xray-linux-64.zip"
    echo "$XRAY_SHA256  $WORK/xray.zip" | sha256sum -c - || die "安装包校验失败，未安装。"
    unzip -q "$WORK/xray.zip" xray -d "$WORK"
    install -m 755 "$WORK/xray" /usr/local/bin/xray
    id xray >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin xray
    install -d -m 750 -o root -g xray /etc/xray
    xray version
}

probe_target() { # probe_target 域名 strict|loose ：三次都合格时输出最慢一次的 TLS 秒数
    local host=$1 mode=$2 i out ver code tls server worst=0
    for i in 1 2 3; do
        out=$(curl -sSI -o /dev/null -m 6 --http2 --tlsv1.3 --curves X25519 \
            -w '%{http_version} %{http_code} %{time_appconnect} %header{server}' \
            "https://$host/" 2>/dev/null) || return 1
        read -r ver code tls server <<<"$out"
        [[ "$ver" == 2 ]] || return 1
        [[ "$mode" == loose || ( "$code" == 200 && "${server,,}" != *cloudflare* ) ]] || return 1
        worst=$(awk -v a="$worst" -v b="$tls" 'BEGIN {print (b > a) ? b : a}')
    done
    echo "$worst"
}

choose_target() { # 自动选择延迟最低的合格域名
    info "测试伪装目标站（每个测 3 次，自动选最快的）"
    local host tls mode best_tls=999
    TARGET=""
    for mode in strict loose; do
        for host in "${CANDIDATES[@]}"; do
            if tls=$(probe_target "$host" "$mode"); then
                printf '  合格    %-24s TLS %ss\n' "$host" "$tls"
                if awk -v a="$tls" -v b="$best_tls" 'BEGIN {exit !(a < b)}'; then
                    TARGET=$host; best_tls=$tls
                fi
            else
                printf '  不合格  %s\n' "$host"
            fi
        done
        [[ -z "$TARGET" ]] || break
        [[ "$mode" == loose ]] || warn "没有完全合格的域名，放宽条件再测一次。"
    done
    [[ -n "$TARGET" ]] || die "所有目标站都连不上，请检查 VPS 的网络和 DNS。"
    echo "已自动选择：$TARGET"
}

detect_ip() {
    IP=$(ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
    if [[ "$IP" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]; then
        IP=$(curl -4 -fsS -m 10 https://api.ipify.org)
        warn "网卡使用内网地址，请确认商家已把公网 TCP 443 映射到本机。"
    fi
    [[ "$IP" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || die "无法识别公网 IPv4。"
}

write_config() {
    if [[ -f "$CONFIG" ]]; then
        info "已有配置，保留原密钥，不重新生成"
        return
    fi
    choose_target
    detect_ip
    info "生成密钥和配置"
    local u1 u2 s1 s2 keys priv pub candidate=/etc/xray/candidate.json
    u1=$(xray uuid); u2=$(xray uuid)
    s1=$(openssl rand -hex 8); s2=$(openssl rand -hex 8)
    keys=$(xray x25519)
    priv=$(awk 'NR == 1 {print $NF}' <<<"$keys")
    pub=$(awk 'NR == 2 {print $NF}' <<<"$keys")
    [[ ${#priv} -eq 43 && ${#pub} -eq 43 ]] || die "无法识别 REALITY 密钥格式。"

    install -m 640 -o root -g xray /dev/null "$candidate"
    cat > "$candidate" <<EOF
{
  "log": {"access": "none", "loglevel": "warning"},
  "dns": {"servers": ["localhost"]},
  "inbounds": [{
    "tag": "home-reality", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
    "settings": {
      "users": [
        {"id": "$u1", "email": "home-oc", "flow": "xtls-rprx-vision"},
        {"id": "$u2", "email": "win-mobile", "flow": "xtls-rprx-vision"}
      ],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "raw", "security": "reality",
      "realitySettings": {
        "target": "$TARGET:443", "serverNames": ["$TARGET"],
        "privateKey": "$priv", "shortIds": ["$s1", "$s2"], "maxTimeDiff": 0
      }
    }
  }],
  "outbounds": [
    {
      "tag": "tcp-default", "protocol": "freedom",
      "settings": {"firewall": [
        {"action": "block", "network": "udp"},
        {"action": "block", "network": "tcp", "port": "25"}
      ]},
      "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}}
    },
    {
      "tag": "win-udp", "protocol": "freedom",
      "settings": {"firewall": [
        {"action": "block", "network": "tcp"},
        {"action": "block", "network": "udp", "port": "19,161,389,1900,11211"}
      ]},
      "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}}
    }
  ],
  "routing": {"rules": [
    {"inboundTag": ["home-reality"], "user": ["win-mobile"], "network": "udp", "outboundTag": "win-udp"}
  ]}
}
EOF
    runuser -u xray -- /usr/local/bin/xray run -test -c "$candidate" || die "Xray 配置预检失败，未启用。"

    install -m 600 /dev/null "$CLIENT"
    cat > "$CLIENT" <<EOF
[v2rayN]
vless://$u2@$IP:443?encryption=none&security=reality&sni=$TARGET&fp=chrome&pbk=$pub&sid=$s2&type=tcp&flow=xtls-rprx-vision#VPS33-TCP

[OpenClash]
proxies:
  - name: VPS33-TCP
    type: vless
    server: $IP
    port: 443
    uuid: $u1
    network: tcp
    tls: true
    udp: false
    flow: xtls-rprx-vision
    servername: $TARGET
    client-fingerprint: chrome
    reality-opts:
      public-key: $pub
      support-x25519mlkem768: true
      short-id: "$s1"
EOF
    mv "$candidate" "$CONFIG"
}

start_service() {
    info "启动 Xray"
    cat > /etc/systemd/system/xray.service <<'EOF'
[Unit]
Description=Xray
After=network-online.target
Wants=network-online.target

[Service]
User=xray
Group=xray
ExecStart=/usr/local/bin/xray run -c /etc/xray/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable xray
    systemctl restart xray
    sleep 3
    if ! systemctl is-active --quiet xray || [[ -z "$(ss -Hlnt 'sport = :443')" ]]; then
        journalctl -u xray -n 20 --no-pager
        die "Xray 启动失败。"
    fi
    echo "Xray 正在运行，TCP 443 已监听。"
}

self_test() { # 用生成的链接真实连接一次，确认节点可用
    info "自检：通过节点访问外网"
    local link re out="" i url
    link=$(grep '^vless://' "$CLIENT")
    re='^vless://([^@]+)@([^:]+):443\?.*&sni=([^&]+)&.*&pbk=([^&]+)&sid=([^&]+)&'
    [[ "$link" =~ $re ]] || die "节点信息格式不对：$CLIENT"
    [[ -n "$WORK" ]] || WORK=$(mktemp -d)
    cat > "$WORK/test.json" <<EOF
{
  "log": {"loglevel": "warning"},
  "inbounds": [{"listen": "127.0.0.1", "port": 10833, "protocol": "socks"}],
  "outbounds": [{
    "protocol": "vless",
    "settings": {
      "address": "${BASH_REMATCH[2]}", "port": 443, "id": "${BASH_REMATCH[1]}",
      "flow": "xtls-rprx-vision", "encryption": "none"
    },
    "streamSettings": {
      "network": "raw", "security": "reality",
      "realitySettings": {
        "serverName": "${BASH_REMATCH[3]}", "fingerprint": "chrome",
        "publicKey": "${BASH_REMATCH[4]}", "shortId": "${BASH_REMATCH[5]}"
      }
    }
  }]
}
EOF
    xray run -c "$WORK/test.json" >"$WORK/test.log" 2>&1 &
    TEST_PID=$!
    sleep 2
    for i in 1 2 3; do
        for url in https://api.ipify.org https://icanhazip.com; do
            out=$(curl -4 -fsS -m 10 -x socks5h://127.0.0.1:10833 "$url" 2>/dev/null) && break 2
        done
        sleep 2
    done
    kill "$TEST_PID" 2>/dev/null || true
    TEST_PID=""
    if [[ -z "$out" ]]; then
        tail -n 10 "$WORK/test.log"
        journalctl -u xray -n 10 --no-pager
        die "节点自检失败，请把上面的日志发出来。"
    fi
    echo "自检通过，经节点访问的出口 IP：$out"
}

print_links() {
    info "节点链接（内容等同密码，不要截图或发给别人）"
    cat "$CLIENT"
}

setup_firewall() {
    info "设置防火墙"
    local tables ports port_set p
    tables=$(nft list tables)
    if [[ "$tables" == *vps33_guard* ]]; then
        if grep -qF "$NFT_CONF" /etc/nftables.conf; then
            FIREWALL_STATE="已启用"
            echo "防火墙规则已存在，跳过。"
            return
        fi
        # 上次没有确认、还在等待自动撤销：先清掉再重新设置
        cancel_undo vps33-undo
        nft delete table inet vps33_guard
        tables=$(nft list tables)
    fi
    if [[ -n "$tables" ]] || command -v docker >/dev/null || systemctl is-active --quiet ufw || systemctl is-active --quiet firewalld; then
        warn "检测到其他防火墙规则或 Docker，跳过。请在原防火墙中放行 TCP 443。"
        return
    fi
    ports=$(ssh_ports)
    [[ -n "$ports" ]] || die "无法识别 SSH 端口，未启用防火墙。"
    for p in $ports; do
        if ss -Htn state established "( sport = :$p )" | awk '$3 ~ /^\[/ && $3 !~ /ffff:/ {found = 1} END {exit !found}'; then
            warn "你正在用 IPv6 登录 SSH，跳过防火墙，避免锁死。"
            return
        fi
    done
    port_set=$(printf '%s, ' $ports)
    cat > "$NFT_CONF" <<EOF
table inet vps33_guard {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    meta nfproto ipv4 meta l4proto icmp accept
    meta nfproto ipv6 meta l4proto icmpv6 accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept
    ct state invalid drop
    ct state established,related accept
    meta nfproto ipv4 tcp dport { ${port_set}443 } accept
  }
  chain forward { type filter hook forward priority 0; policy drop; }
}
EOF
    nft -c -f "$NFT_CONF"
    schedule_undo vps33-undo /usr/sbin/nft delete table inet vps33_guard
    nft -f "$NFT_CONF"
    echo
    warn "防火墙已临时启用，5 分钟后自动撤销。放行的 SSH 端口：$(echo $ports)"
    echo "请保留本窗口，立刻在 FinalShell 新开一个连接测试登录。"
    if confirm_login "新窗口登录成功后，输入 YES 并回车（4 分钟内有效）: "; then
        cancel_undo vps33-undo
        nft list table inet vps33_guard >/dev/null
        grep -qF "$NFT_CONF" /etc/nftables.conf || echo "include \"$NFT_CONF\"" >> /etc/nftables.conf
        nft -c -f /etc/nftables.conf
        systemctl enable nftables
        FIREWALL_STATE="已启用"
    else
        warn "未确认，防火墙会自动撤销，节点不受影响。以后运行 vps33 可重新启用。"
    fi
}

cmd_install() {
    check_system
    check_port
    echo "将安装 Xray 节点、开启 BBR、设置防火墙。不会清空磁盘，也不会改 SSH 登录方式。"
    install_packages
    if [[ -f "$0" && ! "$0" -ef /usr/local/sbin/vps33 ]]; then
        install -m 755 "$0" /usr/local/sbin/vps33
    fi
    enable_bbr
    install_xray
    write_config
    start_service
    self_test
    print_links
    echo "节点已经可以使用。下面设置防火墙，之后会再显示一次链接。"
    setup_firewall
    print_links
    info "安装完成"
    echo "Xray：运行中    自检：通过    防火墙：$FIREWALL_STATE"
    echo "v2rayN：复制 vless:// 开头的整行，从剪贴板导入。"
    echo "再次查看链接：vps33 show    改为密钥登录：vps33 ssh"
}

cmd_ssh() {
    check_system
    command -v sudo >/dev/null || die "请先运行安装。"
    echo "将创建用户 $ADMIN_USER，测试成功后禁止密码登录和 root 远程登录。"
    local key keyfile home reply effective
    ask key "粘贴公钥整行（以 ssh-ed25519 或 ssh-rsa 开头）: "
    [[ "$key" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+)\  ]] || die "这不是公钥。不要粘贴私钥。"
    WORK=$(mktemp -d); keyfile="$WORK/key.pub"
    printf '%s\n' "$key" > "$keyfile"
    ssh-keygen -lf "$keyfile" || die "公钥无效或没有复制完整。"

    if ! id "$ADMIN_USER" >/dev/null 2>&1; then
        adduser --disabled-password --gecos "" "$ADMIN_USER"
    fi
    if [[ "$(passwd -S "$ADMIN_USER" | awk '{print $2}')" != P ]]; then
        echo "请为 $ADMIN_USER 设置密码（用于 sudo，输入时不显示）："
        passwd "$ADMIN_USER" </dev/tty
    fi
    usermod -aG sudo "$ADMIN_USER"
    home=$(getent passwd "$ADMIN_USER" | cut -d: -f6)
    install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "$home/.ssh"
    touch "$home/.ssh/authorized_keys"
    grep -qxF "$key" "$home/.ssh/authorized_keys" || printf '%s\n' "$key" >> "$home/.ssh/authorized_keys"
    chown "$ADMIN_USER:$ADMIN_USER" "$home/.ssh/authorized_keys"
    chmod 600 "$home/.ssh/authorized_keys"

    info "请保留本窗口，新开 FinalShell 连接"
    echo "用户 $ADMIN_USER，认证方式选公钥并导入私钥，登录后执行 sudo -i。"
    ask reply "两步都成功后输入 YES: "
    [[ "$reply" == YES ]] || die "未确认，原登录方式保持不变。"

    schedule_undo vps33-ssh-undo /bin/sh -c "rm -f $SSH_CONF; systemctl reload ssh"
    cat > "$SSH_CONF" <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
EOF
    effective=""
    if sshd -t; then effective=$(sshd -T); fi
    if [[ "$effective" != *"permitrootlogin no"* || "$effective" != *"passwordauthentication no"* \
        || "$effective" != *"kbdinteractiveauthentication no"* ]]; then
        rm -f "$SSH_CONF"
        cancel_undo vps33-ssh-undo
        die "SSH 设置没有按预期生效，已撤销。"
    fi
    systemctl reload ssh
    warn "新设置已生效，5 分钟后自动撤销。请再新开一个窗口，用 $ADMIN_USER 登录。"
    if confirm_login "登录成功后输入 YES 并回车（4 分钟内有效）: "; then
        cancel_undo vps33-ssh-undo
        [[ -f "$SSH_CONF" ]] || die "设置已被自动撤销，请重新运行。"
        info "SSH 加固完成，以后用 $ADMIN_USER 登录，再执行 sudo -i"
    else
        warn "未确认，会自动恢复原登录方式。"
    fi
}

cmd_show() {
    [[ $EUID -eq 0 ]] || die "请执行 sudo vps33 show。"
    [[ -f "$CLIENT" ]] || die "没有找到节点信息，请先安装。"
    cat "$CLIENT"
}

main() {
    case "${1:-install}" in
        install) cmd_install ;;
        ssh) cmd_ssh ;;
        show) cmd_show ;;
        *) die "用法：vps33 [install|ssh|show]" ;;
    esac
}

main "$@"
