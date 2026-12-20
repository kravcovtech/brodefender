#!/bin/sh
# Start services without systemd, then keep sshd in the foreground.
set -e
mkdir -p /run/php-fpm
php-fpm -D
nginx
(/usr/bin/mysqld_safe >/dev/null 2>&1 &)
redis-server /etc/redis/redis.conf --daemonize yes
crond
# application DB account for the profile (DB-03); finishes before sshd accepts test logins
for i in $(seq 1 60); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done
mysql < /opt/guard-test/db-init.sql || echo "db-init failed" >&2
exec /usr/sbin/sshd -D -e
