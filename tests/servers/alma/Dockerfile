# Test server: AlmaLinux 9 with sshd, nginx, php-fpm, MariaDB, Redis (plan task 2.1).
FROM almalinux:9

ARG PROFILE=clean

RUN dnf -y install openssh-server openssh-clients sudo cronie nginx php-fpm php-cli mariadb-server redis \
      procps-ng iproute findutils \
 && dnf clean all \
 && ssh-keygen -A

COPY common/ /opt/guard-test/
COPY alma/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh /opt/guard-test/*.sh \
 && /opt/guard-test/users.sh nginx \
 && /opt/guard-test/site.sh nginx php-fpm \
 && /opt/guard-test/profile.sh "$PROFILE" /etc/php.ini /etc/php-fpm.d/www.conf \
 && mysql_install_db --user=mysql >/dev/null

EXPOSE 22 80
ENTRYPOINT ["/entrypoint.sh"]
