#!/bin/bash
# Wazuh 5 single-node package installation. Run during a maintenance window.
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]]
umask 077
cfg=/etc/wazuh-dashboard/opensearch_dashboards.yml
state=/var/lib/wazuh-msp-shared
drop=/etc/systemd/system/wazuh-msp.service.d/shared.conf
unit=wazuh-msp-shared.service
cert=/etc/wazuh-dashboard/certs/dashboard.pem
key=/etc/wazuh-dashboard/certs/dashboard-key.pem
rollback() {
    systemctl disable --now "$unit" 2>/dev/null || true
    cp -p "$state/dashboard.before" "$cfg"
    rm -f "$drop"
    systemctl daemon-reload
    systemctl restart wazuh-msp wazuh-dashboard
    mv "$state/dashboard.before" "$state/dashboard.restored.$(date +%s)"
}
if [[ ${1:-} == restore ]]; then
    test -f "$state/dashboard.before"
    rollback
    exit
fi
ipaddr=${MSP_LISTEN_IP:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}')}
python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$ipaddr"
check() { curl --max-time 4 --silent --show-error --cacert "$cert" "$@"; }
if systemctl is-active --quiet "$unit" && [[ -f "$state/dashboard.before" ]]; then
    check --fail "https://$ipaddr/msp/" >/dev/null
    echo "https://$ipaddr/msp/"
    exit
fi
test ! -e "$state/dashboard.before" || { echo "Existing backup found. Inspect setup or run: sudo bash shared-https.sh restore"; exit 1; }
pid=$(systemctl show -p MainPID --value wazuh-dashboard)
[[ $pid != 0 ]] && ss -H -ltnp 'sport = :443' | grep -F "pid=$pid," >/dev/null || { echo "443 is not owned by wazuh-dashboard"; exit 1; }
test -z "$(ss -H -ltn 'sport = :18443')"
grep -Eq '^server.port:[[:space:]]*443[[:space:]]*$' "$cfg"
grep -Eq '^server\.host:[[:space:]]*0\.0\.0\.0[[:space:]]*$' "$cfg"
check --fail "https://$ipaddr/" >/dev/null
curl -fsS http://127.0.0.1:18765/ >/dev/null
command -v haproxy >/dev/null || apt-get install -y --no-install-recommends haproxy
install -d -m700 "$state"
ln -sfn "$cert" "$state/frontend.pem"
ln -sfn "$key" "$state/frontend.pem.key"
cat > "$state/haproxy.cfg" <<EOF
global
    user haproxy
    group haproxy
defaults
    mode http
    timeout connect 5s
    timeout client 120s
    timeout server 120s
    timeout tunnel 1h
frontend shared
    bind 0.0.0.0:443 ssl crt $state/frontend.pem ssl-min-ver TLSv1.2
    http-request redirect location /msp/ if { path -m str /msp }
    use_backend panel if { path_beg /msp/ }
    default_backend dashboard
backend panel
    http-request replace-path ^/msp/(.*)$ /\1
    http-request del-header Cookie
    server panel 127.0.0.1:18765
backend dashboard
    server dashboard 127.0.0.1:18443 ssl verify required ca-file $cert
EOF
haproxy -c -f "$state/haproxy.cfg"
install -m644 server.py /opt/wazuh-msp/
install -m644 web/index.html web/panel.js /opt/wazuh-msp/web/
cat >/etc/systemd/system/$unit <<EOF
[Unit]
Description=Wazuh Dashboard and MSP HTTPS
After=network-online.target wazuh-dashboard.service wazuh-msp.service
Wants=network-online.target wazuh-dashboard.service wazuh-msp.service
[Service]
ExecStart=/usr/sbin/haproxy -db -f $state/haproxy.cfg
Restart=on-failure
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/$unit
install -d /etc/systemd/system/wazuh-msp.service.d
cp -p "$cfg" "$state/dashboard.before"
trap 'exit 1' INT TERM
trap 'rc=$?; if ((rc)); then echo "Restoring Dashboard on 443"; rollback; fi' EXIT
printf '[Service]\nEnvironment=MSP_SHARED_HOST=%s\n' "$ipaddr" > "$drop"
sed -i -E 's/^server\.port:.*/server.port: 18443/;s/^server\.host:.*/server.host: 127.0.0.1/' "$cfg"
systemctl daemon-reload
systemctl restart wazuh-msp wazuh-dashboard
systemctl enable --now "$unit"
ready=0
for ((i=0;i<90;i++)); do
    if check --fail "https://$ipaddr/" >/dev/null 2>&1 &&
       check --fail "https://$ipaddr/msp/" | grep -F 'Wazuh MSP' >/dev/null &&
       check --fail "https://$ipaddr/msp/panel.js" >/dev/null; then ready=1; break; fi
    sleep 2
done
(( ready ))
echo "https://$ipaddr/msp/"
