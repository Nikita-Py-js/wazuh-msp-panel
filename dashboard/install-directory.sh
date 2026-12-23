#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD:/opt/wazuh-msp/vendor"
python3 dashboard/provision.py
install -m644 access.py dashboard/directory.py /opt/wazuh-msp/
install -m644 dashboard/wazuh-msp-directory.{timer,service} /etc/systemd/system/
systemctl daemon-reload
systemctl restart wazuh-msp
systemctl enable --now wazuh-msp-directory.timer
systemctl start wazuh-msp-directory.service
systemctl is-active wazuh-msp wazuh-msp-directory.timer
