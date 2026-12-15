#!/usr/bin/env bash
set -euo pipefail
dnf install -y python3-pip git || yum install -y python3-pip git
mkdir -p /opt/attribution
cat > /etc/systemd/system/controlplane.service <<'EOT'
[Unit]
Description=Attribution Control Plane
[Service]
ExecStart=/usr/bin/python3 -m uvicorn attribution.main:app --host 0.0.0.0 --port 8000
WorkingDirectory=/opt/attribution
Restart=always
[Install]
WantedBy=multi-user.target
EOT
systemctl daemon-reload
systemctl enable controlplane || true
