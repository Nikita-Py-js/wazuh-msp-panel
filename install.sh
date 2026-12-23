#!/bin/bash
set -eu
cd "$(dirname "$0")"
test "$(id -u)" -eq 0 || { echo "Запустите через sudo"; exit 1; }
umask 022
app=/opt/wazuh-msp
if [ ! -d vendor ]; then
    python3 -m pip install --disable-pip-version-check --target vendor -r requirements.txt
fi
export PYTHONPATH="$PWD/vendor"
python3 -c 'import flask,waitress,urllib3'
python3 setup.py
install -d -m755 "$app" "$app/web" "$app/vendor"
cp -R vendor/. "$app/vendor/"
chmod -R a+rX,go-w "$app/vendor"
install -m644 server.py incidents.py wazuh_api.py access.py "$app/"
install -m644 web/panel.js web/panel.css web/index.html web/logo.svg "$app/web/"
install -m644 wazuh-msp.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable wazuh-msp
systemctl restart wazuh-msp
sleep 2
systemctl is-active wazuh-msp
curl --fail -sS -o /dev/null http://127.0.0.1:18765/
bash dashboard/install-directory.sh
bash enable-https.sh
