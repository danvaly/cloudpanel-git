#!/bin/bash
# Install/upgrade clp-git on a CloudPanel server. Run as root from the repo directory.
#   ./install.sh                               UI on 127.0.0.1:8444 (reach it via SSH tunnel)
#   CLP_GIT_DOMAIN=git.example.com ./install.sh   also publish the UI through a CloudPanel reverse-proxy site
# Re-running is safe. To reset the UI password: rm /etc/clp-git/ui.passwd && ./install.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")" && pwd)
PORT=${CLP_GIT_PORT:-8444}
PHP=$(command -v php)

apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get install -y supervisor git curl
systemctl enable --now supervisor

id clp-git >/dev/null 2>&1 || useradd --system --home-dir /var/lib/clp-git --create-home --shell /usr/sbin/nologin clp-git

# Code is root-owned: the UI user must never be able to modify what it is allowed to sudo.
install -d -o root -g root -m 755 /opt/clp-git /opt/clp-git/public
install -o root -g root -m 755 "$SRC/clp-git" /opt/clp-git/clp-git
install -o root -g root -m 644 "$SRC/public/index.php" "$SRC/public/hook.php" /opt/clp-git/public/
ln -sf /opt/clp-git/clp-git /usr/local/bin/clp-git
install -d -o root -g root -m 711 /etc/clp-git
install -d -o root -g root -m 755 /etc/clp-git/run /var/log/clp-git
install -d -o clp-git -g clp-git -m 700 /var/lib/clp-git/sessions

echo 'clp-git ALL=(root) NOPASSWD: /opt/clp-git/clp-git' > /etc/sudoers.d/clp-git
chmod 440 /etc/sudoers.d/clp-git
visudo -cf /etc/sudoers.d/clp-git

if [ ! -s /etc/clp-git/ui.passwd ]; then
  PASS=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
  "$PHP" -r 'echo password_hash($argv[1], PASSWORD_DEFAULT), "\n";' "$PASS" > /etc/clp-git/ui.passwd
  chown root:clp-git /etc/clp-git/ui.passwd
  chmod 640 /etc/clp-git/ui.passwd
  echo "UI password: $PASS  (shown once)"
fi

cat > /etc/systemd/system/clp-git-ui.service <<EOF
[Unit]
Description=clp-git web UI
After=network.target

[Service]
User=clp-git
Environment=PHP_CLI_SERVER_WORKERS=4
ExecStart=$PHP -d session.save_path=/var/lib/clp-git/sessions -d expose_php=0 -S 127.0.0.1:$PORT -t /opt/clp-git/public
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable clp-git-ui
systemctl restart clp-git-ui

if [ -n "${CLP_GIT_DOMAIN:-}" ] && [ ! -d "/home/clpgitui/htdocs/$CLP_GIT_DOMAIN" ]; then
  clpctl site:add:reverse-proxy --domainName="$CLP_GIT_DOMAIN" --reverseProxyUrl="http://127.0.0.1:$PORT" \
    --siteUser=clpgitui --siteUserPassword="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
  clpctl lets-encrypt:install:certificate --domainName="$CLP_GIT_DOMAIN" || echo "SSL failed; point DNS here and rerun: clpctl lets-encrypt:install:certificate --domainName=$CLP_GIT_DOMAIN"
  echo "UI: https://$CLP_GIT_DOMAIN"
else
  echo "UI: ssh -L $PORT:127.0.0.1:$PORT root@<server>  then open http://127.0.0.1:$PORT"
fi
echo "CLI: clp-git help"
