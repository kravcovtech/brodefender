# Test server: Ubuntu 24.04 with sshd, nginx, php-fpm, MariaDB, Redis (plan task 2.1).
FROM ubuntu:24.04

ARG PROFILE=clean
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssh-server sudo cron nginx php8.3-fpm php8.3-cli mariadb-server mariadb-client redis-server \
      ca-certificates procps iproute2 \
 && rm -rf /var/lib/apt/lists/*

COPY common/ /opt/guard-test/
COPY ubuntu/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /opt/guard-test/*.sh \
 && /opt/guard-test/users.sh www-data \
 && /opt/guard-test/site.sh www-data php8.3-fpm \
 && /opt/guard-test/profile.sh "$PROFILE" /etc/php/8.3/fpm/php.ini /etc/php/8.3/fpm/pool.d/www.conf

EXPOSE 22 80
ENTRYPOINT ["/entrypoint.sh"]
