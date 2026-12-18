#!/bin/bash
# Embedded, fixed operations for a dedicated Debian 12 amd64 VPS.
# Only the server JSON is received on stdin. No password or private key in argv.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
action=$1
owner=$2
txn=$3
root=/opt/carbonvpn-node
unit=carbonvpn-node.service
link=/etc/systemd/system/$unit
wanted=/etc/systemd/system/multi-user.target.wants/$unit
timer=carbonvpn-rollback-$txn
archive=sing-box-1.14.9-linux-amd64
digest=24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33
fail() { printf 'ERR %s\n' "$1"; exit 1; }
[[ $owner =~ ^[0-9a-f]{32}$ && $txn =~ ^[0-9a-f]{32}$ ]] || fail input
[[ $EUID == 0 ]] || fail rights
[[ $(uname -m) == x86_64 && -d /run/systemd/system ]] || fail system
grep -qx 'ID=debian' /etc/os-release && grep -qx 'VERSION_ID="12"' /etc/os-release || fail system
for tool in systemd-run systemctl flock ss sha256sum df awk find tar install readlink; do
    command -v "$tool" >/dev/null || fail tools
done
# No network requests or writes during inspection.
[[ -d /opt && ! -L /opt && $(stat -c '%u' /opt) == 0 ]] || fail conflict
if [[ $action != inspect ]]; then
    exec 9</opt
    flock -w 15 9 || fail busy
fi
valid_root() {
    [[ -d $root && ! -L $root && $(stat -c '%u:%a' "$root") == 0:755 &&
        -f $root/owner && ! -L $root/owner && $(stat -c '%u:%a:%h' "$root/owner") == 0:600:1 &&
        $(cat "$root/owner") == "$owner" ]]
}
# An extra entry can make removal fail after the previous instance has
# already been stopped. Reject a changed layout before any destructive step.
valid_layout() {
    local file extra
    extra=$(find "$root" -mindepth 1 -maxdepth 1 ! -name current ! -name owner ! -name committed \
        ! -name previous ! -name stage ! -name pending ! -name undo.sh -print -quit) || return 1
    [[ -z $extra ]] || return 1
    for file in committed pending undo.sh; do
        if [[ -e $root/$file || -L $root/$file ]]; then
            [[ -f $root/$file && ! -L $root/$file && $(stat -c '%u:%a:%h' "$root/$file") == 0:600:1 ]] || return 1
        fi
    done
    for file in current stage previous; do
        if [[ -e $root/$file || -L $root/$file ]]; then
            [[ -d $root/$file && ! -L $root/$file && $(stat -c '%u:%a' "$root/$file") == 0:755 ]] || return 1
        fi
    done
    if [[ -e $root/pending ]]; then
        [[ $(cat "$root/pending") =~ ^[0-9a-f]{32}$ ]]
    else
        [[ ! -e $root/undo.sh && ! -e $root/stage && ! -e $root/previous &&
            -f $root/committed && -f $root/current/transaction && ! -L $root/current/transaction &&
            $(cat "$root/committed") == "$(cat "$root/current/transaction")" ]]
    fi
}
own_links() {
    for entry in "$link" "$wanted"; do
        if [[ -e $entry || -L $entry ]]; then
            [[ -L $entry && $(readlink -m "$entry") == "$root/current/$unit" ]] || return 1
        fi
    done
    [[ ! -e $link.d && ! -L $link.d && ! -e /run/systemd/system/$unit &&
        ! -e /lib/systemd/system/$unit && ! -e /usr/lib/systemd/system/$unit ]]
}
checksum() {
    (cd -- "$1" && sha256sum -- sing-box server.json "$unit" version transaction | sha256sum | awk '{print $1}')
}
intact() {
    local dir=$1 name mode
    [[ -d $dir && ! -L $dir && $(stat -c '%u:%a' "$dir") == 0:755 ]] || return 1
    for name in sing-box server.json "$unit" version transaction checksum; do
        case $name in sing-box) mode=755 ;; "$unit") mode=644 ;; *) mode=600 ;; esac
        [[ -f $dir/$name && ! -L $dir/$name && $(stat -c '%u:%a:%h' "$dir/$name") == 0:"$mode":1 ]] || return 1
    done
    [[ -z $(find "$dir" -mindepth 1 -maxdepth 1 ! -name sing-box ! -name server.json ! -name "$unit" \
        ! -name version ! -name transaction ! -name checksum -print -quit) &&
        $(cat "$dir/checksum") == "$(checksum "$dir")" ]]
}
clean_dir() {
    local dir=$1
    [[ -d $dir && ! -L $dir ]] || return 1
    case "$dir" in "$root/stage"|"$root/current"|"$root/previous") ;; *) return 1 ;; esac
    rm -f -- "$dir"/{sing-box,server.json,version,transaction,checksum,archive.tgz} "$dir/$unit"
    rmdir -- "$dir"
}
stop_own() {
    own_links || return 1
    if [[ -L $link ]]; then
        systemctl stop "$unit" || return 1
        if systemctl is-active --quiet "$unit"; then return 1; fi
    fi
    [[ ! -L $wanted ]] || unlink "$wanted"
    [[ ! -L $link ]] || unlink "$link"
}
start_own() {
    own_links || return 1
    [[ -L $link ]] || ln -s "$root/current/$unit" "$link" || return 1
    systemctl daemon-reload || return 1
    systemctl start "$unit" || return 1
    sleep 1
    systemctl is-active --quiet "$unit"
}
cancel_timer() { systemctl stop "$timer.timer" >/dev/null 2>&1 || true; }
clean_root() {
    [[ ! -e $root/current && ! -e $root/previous && ! -e $root/stage ]] || return 1
    rm -f -- "$root"/{owner,undo.sh,committed,pending}
    rmdir -- "$root"
}
rollback() {
    valid_root && own_links || return 1
    [[ -f $root/pending && $(cat "$root/pending") == "$txn" ]] || return 1
    if [[ -d $root/current && $(cat "$root/current/transaction") == "$txn" ]]; then
        intact "$root/current" && stop_own && clean_dir "$root/current" || return 1
    fi
    if [[ -d $root/previous ]]; then
        intact "$root/previous" && [[ ! -e $root/current ]] || return 1
        mv -T -- "$root/previous" "$root/current" || return 1
    fi
    if [[ -d $root/stage ]]; then clean_dir "$root/stage" || return 1; fi
    if [[ -d $root/current ]]; then
        intact "$root/current" && start_own || return 1
        [[ -L $wanted ]] || ln -s "$root/current/$unit" "$wanted" || return 1
        rm -f -- "$root/pending" "$root/undo.sh"
    else
        systemctl daemon-reload || return 1
        clean_root || return 1
    fi
    cancel_timer
}
own_links || fail conflict
existing=0
if [[ -e $root || -L $root ]]; then
    valid_root || fail conflict
    valid_layout || fail changed
    existing=1
fi
if [[ $action == rollback ]]; then
    if [[ $existing == 0 ]]; then echo ROLLED; exit 0; fi
    if [[ ! -e $root/pending && -d $root/current && $(cat "$root/current/transaction") != "$txn" ]]; then
        intact "$root/current" || fail changed
    else
        rollback || fail rollback
    fi
    echo ROLLED
    exit 0
fi
if [[ $existing == 1 ]]; then
    if [[ -e $root/pending ]]; then
        [[ $action == commit && $(cat "$root/pending") == "$txn" ]] || fail busy
    fi
    intact "$root/current" || fail changed
    [[ -L $link && $(systemctl show -p FragmentPath --value "$unit") == "$root/current/$unit" ]] ||
        [[ -L $link && $(systemctl show -p FragmentPath --value "$unit") == "$link" ]] || fail changed
else
    [[ ! -L $link && ! -L $wanted && $(systemctl show -p LoadState --value "$unit") == not-found ]] || fail conflict
fi
case $action in
    commit)
        [[ $existing == 1 && -f $root/pending && $(cat "$root/current/transaction") == "$txn" ]] || fail conflict
        systemctl is-active --quiet "$unit" || fail service
        [[ -L $wanted ]] || ln -s "$root/current/$unit" "$wanted"
        mv -T -- "$root/pending" "$root/committed"
        cancel_timer
        if [[ -d $root/previous ]]; then
            intact "$root/previous" && clean_dir "$root/previous" || fail cleanup
        fi
        rm -f -- "$root/undo.sh"
        echo SAVED
        exit 0 ;;
    remove)
        [[ $existing == 1 && ! -e $root/previous && ! -e $root/stage ]] || fail conflict
        stop_own && clean_dir "$root/current" && clean_root || fail cleanup
        systemctl daemon-reload
        [[ ! -e $root && ! -L $link && ! -L $wanted ]] || fail cleanup
        echo REMOVED
        exit 0 ;;
    inspect|deploy|refresh) ;;
    *) fail input ;;
esac
mem=$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo)
disk=$(df -Pm /opt | awk 'NR==2 {print $4}')
if [[ $existing == 0 ]]; then
    for other in xray sing-box hysteria hysteria-server v2ray mihomo; do
        if systemctl is-active --quiet "$other.service"; then fail conflict; fi
    done
    tcp=$(ss -H -ltn 'sport = :443')
    udp=$(ss -H -lun 'sport = :443')
    [[ -z $tcp ]] || fail tcpBusy
    [[ -z $udp ]] || fail udpBusy
fi
if [[ $action == inspect ]]; then
    printf 'READY %s %s %s\n' "$existing" "$mem" "$disk"
    exit 0
fi
[[ $mem -ge 128 && $disk -ge 256 ]] || fail resources
command -v curl >/dev/null || fail curl
[[ ! -e $root/stage && ! -e $root/previous && ! -e $root/pending ]] || fail busy
if [[ $action == deploy ]]; then
    [[ $existing == 0 ]] || fail conflict
    mkdir -m 755 -- "$root"
    printf '%s\n' "$owner" >"$root/owner"
else
    [[ $existing == 1 ]] || fail conflict
fi
printf '%s\n' "$txn" >"$root/pending"
on_error() {
    local rc=$?
    trap - EXIT HUP INT TERM
    if [[ $rc != 0 ]]; then
        if rollback; then echo ROLLED; else echo 'ERR rollback'; fi
    fi
    exit "$rc"
}
trap on_error EXIT
trap 'exit 1' HUP INT TERM
# A disconnection after activation must not leave a half-installed server.
printf '%s\n' "$BASH_EXECUTION_STRING" >"$root/undo.sh"
systemd-run --quiet --on-active=8m --unit="$timer" /bin/bash "$root/undo.sh" rollback "$owner" "$txn"
dir=$root/stage
mkdir -m 755 -- "$dir"
if [[ $existing == 1 ]]; then
    install -m 600 "$root/current/server.json" "$dir/server.json"
else
    head -c 32769 >"$dir/server.json"
    [[ -s $dir/server.json && $(stat -c '%s' "$dir/server.json") -le 32768 ]]
fi
curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 100 --max-filesize 32066841 \
    "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/$archive.tar.gz" -o "$dir/archive.tgz"
printf '%s  %s\n' "$digest" "$dir/archive.tgz" | sha256sum -c --status -
tar -xOzf "$dir/archive.tgz" "$archive/sing-box" >"$dir/sing-box"
rm -- "$dir/archive.tgz"
chmod 755 "$dir/sing-box"
printf '%s\n' "$txn" >"$dir/transaction"
printf '1.14.9\n' >"$dir/version"
cat >"$dir/$unit" <<'UNIT'
[Unit]
Description=CarbonVPN personal server
After=network-online.target
Wants=network-online.target
[Service]
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
LoadCredential=server.json:/opt/carbonvpn-node/current/server.json
ExecStart=/opt/carbonvpn-node/current/sing-box run -c %d/server.json
Restart=on-failure
RestartSec=3
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
UNIT
chmod 644 "$dir/$unit"
"$dir/sing-box" check -c "$dir/server.json" >/dev/null 2>&1
checksum "$dir" >"$dir/checksum"
intact "$dir"
if [[ $existing == 1 ]]; then
    stop_own
    mv -T -- "$root/current" "$root/previous"
fi
mv -T -- "$dir" "$root/current"
start_own
memory=$(systemctl show -p MemoryCurrent --value "$unit")
[[ $memory =~ ^[0-9]+$ ]] || memory=0
printf 'STAGED %s\n' "$memory"
trap - EXIT HUP INT TERM
