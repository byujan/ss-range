#!/usr/bin/env bash
set -euo pipefail
dnf install -y python3-pip git || yum install -y python3-pip git
pip3 install fastapi uvicorn
mkdir -p /opt/verifier
# app.py is synced via SSM from infra/attribution/verifier/app.py
cat > /etc/systemd/system/verifier.service <<'EOT'
[Unit]
Description=Egress Verifier
[Service]
ExecStart=/usr/bin/python3 -m uvicorn app:app --host 0.0.0.0 --port 8080
WorkingDirectory=/opt/verifier
Restart=always
[Install]
WantedBy=multi-user.target
EOT
systemctl daemon-reload
systemctl enable verifier || true
