#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
test "$(id -u)" -eq 0 || { echo "Run with sudo"; exit 1; }
address=${MSP_LISTEN_IP:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}')}
python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$address"
cert=/etc/wazuh-dashboard/certs/dashboard.pem
key=/etc/wazuh-dashboard/certs/dashboard-key.pem
test -s "$cert" && test -s "$key" || { echo "Dashboard TLS certificate or key missing"; exit 1; }
openssl x509 -in "$cert" -noout -checkip "$address" | grep -q 'does match' || { echo "Dashboard certificate must include IP $address (or set MSP_LISTEN_IP to its local IP)"; exit 1; }
command -v stunnel4 >/dev/null || apt-get install -y --no-install-recommends stunnel4
install -m644 server.py /opt/wazuh-msp/server.py
install -d /etc/systemd/system/wazuh-msp.service.d
cat > /etc/systemd/system/wazuh-msp.service.d/https.conf <<EOF
[Service]
Environment=MSP_HTTPS_HOST=$address:18766
EOF
cat > /etc/wazuh-msp/https.conf <<EOF
foreground = yes
syslog = no
pid =
[web]
accept = $address:18766
connect = 127.0.0.1:18765
sslVersionMin = TLSv1.2
cert = /run/credentials/wazuh-msp-https.service/cert
key = /run/credentials/wazuh-msp-https.service/key
EOF
chmod 644 /etc/wazuh-msp/https.conf
install -m644 wazuh-msp-https.service /etc/systemd/system/
systemctl daemon-reload
systemctl restart wazuh-msp
systemctl enable wazuh-msp-https
systemctl restart wazuh-msp-https
curl --retry 5 --retry-connrefused --cacert "$cert" --silent --show-error --fail "https://$address:18766/" -o /dev/null
echo "Wazuh MSP: https://$address:18766/"
