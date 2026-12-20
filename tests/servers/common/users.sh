#!/bin/sh
# Test accounts (values are test-only, see tests/servers/test-credentials.env):
#   root      — key login
#   deployer  — key login, sudo NOPASSWD
#   siteuser  — key login, no sudo, owns the site (shared-hosting-like profile)
#   passuser  — password login only
# $1 = web server user (www-data | nginx)
set -e
WEBUSER="$1"
mkdir -p /root/.ssh && chmod 700 /root/.ssh
cp /opt/guard-test/keys/guard_test_ed25519.pub /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys

for u in deployer siteuser; do
  useradd -m -s /bin/bash "$u"
  install -d -m 700 -o "$u" -g "$u" "/home/$u/.ssh"
  install -m 600 -o "$u" -g "$u" /opt/guard-test/keys/guard_test_ed25519.pub "/home/$u/.ssh/authorized_keys"
done
echo 'deployer ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/deployer
chmod 440 /etc/sudoers.d/deployer

useradd -m -s /bin/bash passuser
echo 'passuser:Guard-Test-Pass-2026' | chpasswd
usermod -aG "$WEBUSER" siteuser 2>/dev/null || true

# sshd: keys for everyone, passwords only for passuser
cat > /etc/ssh/sshd_config.d/10-guard-test.conf <<'EOF'
PubkeyAuthentication yes
PasswordAuthentication no
PermitRootLogin prohibit-password
Match User passuser
    PasswordAuthentication yes
EOF
