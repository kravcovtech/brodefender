#!/bin/sh
# Minimal PHP site under /var/www/site owned by siteuser, served by nginx + php-fpm.
# $1 = web server user, $2 = php-fpm flavour (php8.3-fpm | php-fpm)
set -e
WEBUSER="$1"
FPM="$2"
mkdir -p "/var/www/site/public/uploads" "/var/www/site/dir with space"
cp -r /opt/guard-test/site/. /var/www/site/
chown -R siteuser:siteuser /var/www/site
# files copied from a Windows checkout arrive as 0755: normalise to what a real deploy has
find /var/www/site -type d -exec chmod 755 {} +
find /var/www/site -type f -exec chmod 644 {} +

if [ "$FPM" = "php8.3-fpm" ]; then
  SOCK=/run/php/php8.3-fpm.sock
  CONF_DIR=/etc/nginx/sites-enabled
  rm -f /etc/nginx/sites-enabled/default
else
  SOCK=/run/php-fpm/www.sock
  CONF_DIR=/etc/nginx/conf.d
fi

cat > "$CONF_DIR/site.conf" <<EOF
server {
    listen 80 default_server;
    server_name site.test www.site.test;
    root /var/www/site/public;
    index index.php;
    location ~ \.php\$ {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;
        fastcgi_pass unix:$SOCK;
    }
}
EOF
