#!/bin/bash
# Generate self-signed TLS certificate for SOC Playbook Platform
# Run this once before starting nginx

set -e
mkdir -p certs

echo ""
echo "Generating self-signed TLS certificate..."
echo ""

openssl req -x509 -nodes -days 365 -newkey rsa:4096 \
  -keyout certs/soc-platform.key \
  -out certs/soc-platform.crt \
  -subj "/C=US/ST=SOC/L=SOC/O=SOC Platform/CN=soc.yourdomain.internal" \
  -addext "subjectAltName=DNS:soc.yourdomain.internal,DNS:localhost,IP:127.0.0.1"

chmod 600 certs/soc-platform.key

echo ""
echo "Certificate generated:"
echo "  certs/soc-platform.crt  (certificate)"
echo "  certs/soc-platform.key  (private key)"
echo ""
echo "Next steps:"
echo "  1. Update nginx.conf with your hostname"
echo "  2. sudo cp nginx.conf /etc/nginx/sites-available/soc-platform"
echo "  3. sudo ln -s /etc/nginx/sites-available/soc-platform /etc/nginx/sites-enabled/"
echo "  4. sudo cp -r certs/ /etc/nginx/certs/"
echo "  5. sudo nginx -t && sudo systemctl restart nginx"
echo "  6. Access platform at: https://localhost"
echo ""
