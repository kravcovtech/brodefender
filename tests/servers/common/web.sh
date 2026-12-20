#!/bin/sh
# Profile "web" (plan task 6.x): sites for the external checks.
#   site.test  (80 default_server, 443) — planted problems; PLANTED_EXT in tests/test_external_live.py
#   clean.test (80, 8443)               — nothing to report
#   soft.test  (80, 8443)               — answers 200 with the same page for every path (soft-404 trap)
# TLS: own CA in /etc/guard-ca/ca.pem; 443 accepts TLS 1.0, 8443 only TLS 1.2+.
set -e
CONF_DIR=$(dirname "$(ls /etc/nginx/sites-enabled/site.conf /etc/nginx/conf.d/site.conf 2>/dev/null | head -n 1)")
rm -f "$CONF_DIR/site.conf"

# ---- certificates
mkdir -p /etc/guard-ca && cd /etc/guard-ca
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Guard Test CA" -keyout ca.key -out ca.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
printf 'subjectAltName=DNS:site.test,DNS:www.site.test,DNS:clean.test,DNS:soft.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl req -newkey rsa:2048 -nodes -subj "/CN=site.test" -keyout site.key -out site.csr 2>/dev/null
openssl x509 -req -in site.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 90 -extfile ext.cnf -out site.pem 2>/dev/null
chmod 644 ca.pem site.pem

# ---- dirty site files
W=/var/www/site/public
mkdir -p "$W/.git" "$W/uploads" "$W/old"
printf 'ref: refs/heads/main\n' > "$W/.git/HEAD"
printf '[core]\n\trepositoryformatversion = 0\n' > "$W/.git/config"
printf 'APP_NAME=Shop\nAPP_KEY=base64:R3VhcmRUZXN0V2ViS2V5MjAyNk5vdEFSZWFsU2VjcmV0IQ==\nDB_HOST=127.0.0.1\nDB_PASSWORD=Guard-Web-Db-2026\n' > "$W/.env"
printf -- '-- MariaDB dump 10.19\n--\nCREATE TABLE `users` (`id` int);\nINSERT INTO `users` VALUES (1);\n' > "$W/backup.sql"
printf 'x%.0s' $(seq 1 3000) | gzip > "$W/old/site.tar.gz"
printf '<?php phpinfo();\n' > "$W/phpinfo.php"
printf 'photo\n' > "$W/uploads/photo.jpg"
cp "$W/backup.sql" "$W/uploads/old-dump.sql"
printf '<html><title>Shop Example</title><body>Catalog</body></html>\n' > "$W/index.html"
printf '<html><title>Login</title><form><input name="u"><input type="password" name="p"></form></html>\n' > "$W/login.html"
chown -R siteuser:siteuser /var/www/site

# ---- clean and soft-404 sites
mkdir -p /var/www/clean /var/www/soft
printf '<html><title>Clean Example</title><body>Hello</body></html>\n' > /var/www/clean/index.html
printf '<html><title>Clean Login</title><form><input type="password" name="p"></form></html>\n' > /var/www/clean/login.html
cat > /var/www/soft/index.html <<'EOF'
<html><title>Laravel tips</title><body><h1>How to configure .env</h1>
<pre>APP_KEY=base64:example
DB_PASSWORD=secret
DB_HOST=127.0.0.1</pre><p>Index of /docs</p> ref: refs/heads/main PHP Version 8.3 phpMyAdmin pma_username
window.Telescope = {} Active connections: server accepts handled requests</body></html>
EOF

SOCK=/run/php/php8.3-fpm.sock
[ -S "$SOCK" ] || [ -d /run/php ] || SOCK=/run/php-fpm/www.sock
cat > "$CONF_DIR/web.conf" <<EOF
server {
    listen 80 default_server;
    listen 443 ssl default_server;
    server_name site.test www.site.test;
    ssl_certificate /etc/guard-ca/site.pem;
    ssl_certificate_key /etc/guard-ca/site.key;
    ssl_protocols TLSv1 TLSv1.2 TLSv1.3;
    ssl_ciphers DEFAULT:@SECLEVEL=0;
    root /var/www/site/public;
    index index.html index.php;
    add_header Access-Control-Allow-Origin \$http_origin always;
    add_header Access-Control-Allow-Credentials true always;
    location = / {
        add_header Set-Cookie "PHPSESSID=guardtestsession; path=/";
        add_header Access-Control-Allow-Origin \$http_origin always;
        add_header Access-Control-Allow-Credentials true always;
        try_files /index.html =404;
    }
    location = /login { try_files /login.html =404; }
    location /uploads/ { autoindex on; }
    location = /nginx_status { stub_status; }
    location ~ \.php\$ {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;
        fastcgi_pass unix:$SOCK;
    }
}
server {
    listen 80;
    server_name clean.test soft.test;
    return 301 https://\$host\$request_uri;
}
server {
    listen 8443 ssl;
    server_name clean.test;
    ssl_certificate /etc/guard-ca/site.pem;
    ssl_certificate_key /etc/guard-ca/site.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    root /var/www/clean;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location ~ /\. { deny all; }
    location = / {
        add_header Set-Cookie "PHPSESSID=cleansession; path=/; Secure; HttpOnly";
        add_header Strict-Transport-Security "max-age=31536000" always;
        try_files /index.html =404;
    }
    location = /login { try_files /login.html =404; }
}
server {
    listen 8443 ssl default_server;
    server_name soft.test;
    ssl_certificate /etc/guard-ca/site.pem;
    ssl_certificate_key /etc/guard-ca/site.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    root /var/www/soft;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / { try_files /index.html =404; }
}
EOF
nginx -t
