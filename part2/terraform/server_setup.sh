#!/bin/bash
set -e

echo "Code version: ${code_version}"
dnf install -y python3.12 python3.12-pip amazon-cloudwatch-agent

useradd --system --create-home phishing
mkdir -p /opt/phishing
aws s3 cp --recursive "s3://${bucket}/" /opt/phishing/
cd /opt/phishing
python3.12 -m venv venv
venv/bin/pip install -r requirements.txt

cat > start.sh <<'START'
#!/bin/bash
set -e
export DB_HOST="${db_host}"
DB_PASSWORD=$(aws secretsmanager get-secret-value --region eu-north-1 --secret-id "${db_secret}" --query SecretString --output text | python3 -c "import json, sys; print(json.load(sys.stdin)['password'])")
HASH_KEY=$(aws secretsmanager get-secret-value --region eu-north-1 --secret-id "${hash_secret}" --query SecretString --output text)
export DB_PASSWORD HASH_KEY
venv/bin/python setup_db.py
exec venv/bin/gunicorn --bind 0.0.0.0:5000 --workers 2 app:app
START
chmod +x start.sh

cat > /etc/systemd/system/phishing.service <<'SERVICE'
[Unit]
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=phishing
WorkingDirectory=/opt/phishing
ExecStart=/opt/phishing/start.sh
Restart=always
RestartSec=10
StandardOutput=append:/var/log/phishing.log
StandardError=append:/var/log/phishing.log

[Install]
WantedBy=multi-user.target
SERVICE

cat > /opt/aws/amazon-cloudwatch-agent/etc/phishing.json <<'AGENT'
{
  "logs": {
    "logs_collected": {
      "files": {
        "collect_list": [
          {
            "file_path": "/var/log/phishing.log",
            "log_group_name": "${log_group}",
            "log_stream_name": "{instance_id}"
          }
        ]
      }
    }
  }
}
AGENT

systemctl daemon-reload
systemctl enable --now phishing
/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s -c file:/opt/aws/amazon-cloudwatch-agent/etc/phishing.json
