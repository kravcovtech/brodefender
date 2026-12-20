#!/bin/sh
# File-system snapshot for the "zero changes on the server" criterion (spec section 15).
# Run via `docker exec` (never through the SSH session under test).
# Prints: path<TAB>size<TAB>mtime<TAB>ctime<TAB>mode<TAB>owner, sorted.
# Excluded: kernel/runtime trees and files written by the services or by sshd/sudo themselves
# for every login (accounting logs, sudo timestamps) — not by the audit.
find / -xdev \
  \( -path /proc -o -path /sys -o -path /dev -o -path /run \
     -o -path /var/log -o -path /var/lib/mysql -o -path /var/lib/redis -o -path /var/lib/php/sessions \
     -o -path /var/lib/sudo -o -path /var/cache -o -path /var/lib/lastlog -o -path /var/lib/systemd \
     -o -path /var/spool/postfix \) -prune \
  -o -printf '%p\t%s\t%T@\t%C@\t%m\t%u\n' 2>/dev/null | LC_ALL=C sort
