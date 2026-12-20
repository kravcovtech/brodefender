"""Read-only data collector on the audited server (plan task 2.6, spec sections 4 and 14).

One POSIX ``sh`` script is sent over stdin in a single SSH session and evaluated in memory
(``sh -c 'S=$(cat); eval "$S"'``): nothing is written on the server, no temp files, no
packages, no application code executed. Every section runs with ``</dev/null``, a timeout
and an output limit; its stdout is base64-framed so any bytes (paths with spaces, quotes,
newlines) survive. The Python side parses the frames into :class:`Collected`.

Frame format (version ``COLLECTOR_VERSION``)::

    @@GUARD v=<version> uid=<uid>
    @@S <name>            section stdout follows as base64 lines
    @@R <name> <rc>       exit code (124 timeout, 127 missing, 141 truncated by the limit)
    @@E <name>            stderr follows as base64 lines (only when rc != 0)
    @@F <b64 path> <size> file content follows as base64 lines
    @@FR <rc>             end of file
    @@END
"""

from __future__ import annotations

import base64
import binascii
import re
import shlex
from dataclasses import dataclass, field
from typing import Literal

from brodefender import ssh
from brodefender.apps import cms
from brodefender.i18n import tr

COLLECTOR_VERSION = 1
SECTION_LIMIT = 512 * 1024  # bytes of stdout per section
FILE_LIMIT = 512 * 1024  # bytes per fetched file
SECTION_TIMEOUT = 30  # seconds per section
TOTAL_TIMEOUT = 600  # seconds for the whole session
MAX_FILES = 200

# Files fetched from the web root (by basename, up to FETCH_DEPTH levels, vendor dirs pruned).
FETCH_NAMES = (
    "composer.json", "composer.lock", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "Pipfile", "Pipfile.lock", "poetry.lock", "pyproject.toml", "uv.lock",
    "wp-config.php", "version.php", ".settings.php", "dbconn.php", ".env", ".user.ini", ".htaccess",
    "web.config", "settings.py", "local_settings.py", "next.config.js", "next.config.mjs", "next.config.ts",
    ".env.local", ".env.local.php", "production.py", "prod.py", "manage.py", "wsgi.py", "asgi.py",
)  # fmt: skip
FETCH_DEPTH = 4
LOCK_LIMIT = 16 * 1024 * 1024  # lock files are read whole: a truncated lock cannot be parsed
# Packages actually installed next to a lock (VER-05: a dev dependency counts only if it is installed).
INSTALLED_DEPS = r"""find "$WEBROOT" -maxdepth 4 \( -name .git -o -name cache -o -name upload -o -name uploads \) -prune \
  -o -type d \( -name vendor -o -name node_modules \) -print -prune 2>/dev/null | head -n 20 | while IFS= read -r d; do
  printf '@@dir %s\n' "${d#"$WEBROOT"/}"
  case "$d" in
    */vendor) for x in "$d"/*/*; do [ -d "$x" ] && printf '%s\n' "${x#"$d"/}"; done;;
    *) for x in "$d"/* "$d"/@*/*; do [ -d "$x" ] && printf '%s\n' "${x#"$d"/}"; done;;
  esac
done; true"""
# deeper than FETCH_DEPTH, or too common a name to fetch everywhere (index.php)
EXTRA_FILES = ("bitrix/modules/main/classes/general/version.php", "bootstrap/cache/config.php", "web/index.php",
               "frontend/web/index.php", "backend/web/index.php")  # fmt: skip
PRUNE = ("vendor", "node_modules", ".git", ".venv", "venv", "__pycache__", "cache", "upload", "uploads")
PRUNE_CODE = ("vendor", "node_modules", ".git", ".venv", "venv", "__pycache__")
# Directories where an upload bug lands a file (WEB-03) and archive/dump masks (FS-03, catalog К6).
UPLOAD_DIRS = ("uploads", "upload", "files", "cache", "tmp")
DUMP_MASKS = ("*.sql", "*.sql.gz", "*.sql.zst", "*.sql.bz2", "*.dump", "*.zip", "*.tar", "*.tar.gz", "*.tgz",
              "*.tar.bz2", "*.tar.zst", "*.rar", "*.7z", "*.bak", "*~", "*.old")  # fmt: skip
# Backup and upload tools (FS-06/FS-07): ERE for grep on the server, the rules use the same names.
BACKUP_TOOLS = ("mysqldump", "mariadb-dump", "mariabackup", "xtrabackup", "mydumper", "pg_dump", "pg_dumpall",
                "pg_basebackup", "pgbackrest", "barman", "restic", "borg", "borgmatic", "duplicity", "duply", "rclone",
                "rsnapshot", "rdiff-backup", "bacula", "bareos", "burp", "urbackup", "rsync", "s3cmd", "aws s3",
                "gsutil", "azcopy", "lftp", "scp")  # fmt: skip
BACKUP_GREP = "(" + "|".join(t.replace(" ", "[[:space:]]+") for t in BACKUP_TOOLS) + ")|tar[[:space:]]+-?[a-zA-Z]*c"

# name -> shell command. Kept small and read-only; stage 4 rules add what they need here.
SECTIONS: dict[str, str] = {
    "os": "cat /etc/os-release; uname -srm",
    "packages": (
        "if command -v dpkg-query >/dev/null 2>&1; then "
        # OSV keys Debian/Ubuntu advisories by source package and source version
        "dpkg-query -W -f '${Package}\\t${Version}\\t${Status}\\t${source:Package}\\t${source:Version}\\n'; "
        "elif command -v rpm >/dev/null 2>&1; then "
        # rpm run by root opens rpmdb.sqlite read-write and touches its -shm/-wal files: query as nobody
        'RQ=""; if [ "$(id -u)" = 0 ]; then '
        "if command -v setpriv >/dev/null 2>&1; then RQ='setpriv --reuid=65534 --regid=65534 --clear-groups'; "
        "elif command -v runuser >/dev/null 2>&1; then RQ='runuser -u nobody --'; "
        "else echo 'rpm as root would modify rpmdb, no setpriv/runuser' >&2; exit 126; fi; fi; "
        "$RQ rpm -qa --qf '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n'; "
        "elif command -v apk >/dev/null 2>&1; then "
        "apk list -I 2>/dev/null | awk '{print $1}'; "
        "else exit 127; fi"
    ),
    "services": "systemctl list-units --type=service --state=running --no-pager --no-legend --plain",
    "listen": "ss -H -tulpn",
    "sshd": "sshd -T",
    "sshd_files": 'cat /etc/ssh/sshd_config; for f in /etc/ssh/sshd_config.d/*.conf; do [ -f "$f" ] && cat "$f"; done',
    "sudoers": 'cat /etc/sudoers; for f in /etc/sudoers.d/*; do [ -f "$f" ] && cat "$f"; done',
    "passwd": "cat /etc/passwd",
    "firewall": (
        "if command -v nft >/dev/null 2>&1; then nft list ruleset; "
        "elif command -v iptables-save >/dev/null 2>&1; then iptables-save; else exit 127; fi"
    ),
    "nginx": "nginx -T",
    "php": "php -v; php --ini",
    "cron": 'for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && { echo "# $f"; cat "$f"; }; done',
    # --- stage 4: facts for server rules (all read-only; secrets never printed, only their presence)
    # effective sshd settings for a login from a public address (Match blocks applied): root and any user
    "sshd_public_root": "sshd -T -C user=root,host=brodefender.invalid,addr=203.0.113.10",
    "sshd_public_user": "sshd -T -C user=brodefender-probe,host=brodefender.invalid,addr=203.0.113.10",
    # root password state only — the hash is never printed
    "root_pw": (
        '[ -r /etc/shadow ] || exit 13; awk -F: \'$1=="root"{ if ($2=="") print "empty"; '
        'else if ($2 ~ /^[!*]/) print "locked"; else print "set" }\' /etc/shadow'
    ),
    "user_crontabs": (
        'for d in /var/spool/cron/crontabs /var/spool/cron; do [ -d "$d" ] || continue; '
        'if [ -r "$d" ] && [ -x "$d" ]; then for f in "$d"/*; do [ -f "$f" ] && [ -r "$f" ] && '
        '{ echo "# user ${f##*/}"; cat "$f"; }; done; else echo \'@@unreadable\'; exit 13; fi; done; true'
    ),
    "timers": "systemctl list-timers --all --no-legend --no-pager",
    # ---- stage 7: signs of compromise (IOC) and detection readiness (DET); reads only
    # IOC-06: authorized_keys of every account — type, last 12 characters of the key, comment, mtime
    "ssh_keys": (
        "awk -F: '{print $1\":\"$6}' /etc/passwd | while IFS=: read -r u d; do "
        'for f in "$d/.ssh/authorized_keys" "$d/.ssh/authorized_keys2"; do [ -f "$f" ] || continue; '
        'if [ -r "$f" ]; then echo "@@keys $u $(stat -c %Y "$f") $f"; '
        "grep -vE '^[[:space:]]*(#|$)' \"$f\" | awk '{for(i=1;i<=NF;i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) "
        '{c=""; for(j=i+2;j<=NF;j++) c=c" "$j; k=$(i+1); print $i, substr(k, length(k)-11), c; break}}\'; '
        'else echo "@@unreadable $u $f"; fi; done; done; true'
    ),
    # IOC-08: executables in temporary directories, miners by `stratum+tcp` in the command line (no arguments printed)
    "procs_exe": (
        'for p in /proc/[0-9]*; do e=$(readlink "$p/exe" 2>/dev/null) || continue; '
        'case "$e" in /tmp/*|/dev/shm/*|/var/tmp/*|/run/user/*) echo "${p#/proc/} $(stat -c %U "$p") $e";; esac; '
        # the pattern is written as stratum[+]tcp so that this command's own command line does not match it
        "tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null | grep -q 'stratum[+]tcp' && echo \"${p#/proc/} $(stat -c %U \"$p\") @@stratum\"; "
        "done; true"
    ),
    "procs_cpu": (
        "(ps -eo pid,ppid,user,pcpu,etimes,comm --no-headers --sort=-pcpu 2>/dev/null "
        '|| ps -o pid,ppid,user,comm 2>/dev/null | tail -n +2 | awk \'{print $1,$2,$3,"0.0","0",$4}\') | head -n 30'
    ),
    "conns": "ss -H -tnp state established",
    "ld_preload": "cat /etc/ld.so.preload 2>/dev/null; true",
    "mounts": "findmnt -no TARGET,OPTIONS /tmp; findmnt -no TARGET,OPTIONS /dev/shm; true",
    # IOC-12: shell history sent to /dev/null
    "history": (
        "for d in /root $(awk -F: '$3>=1000{print $6}' /etc/passwd); do f=\"$d/.bash_history\"; "
        '[ -L "$f" ] && echo "$f -> $(readlink "$f")"; done; true'
    ),
    # IOC-12, DET-04/06/07/08: detection and logging agents: enabled / active
    "agents": (
        "for u in auditd wazuh-agent ossec crowdsec crowdsec-firewall-bouncer crowdsec-nginx-bouncer fail2ban "
        "aidecheck.timer dailyaidecheck.timer rsyslog fluent-bit td-agent-bit vector promtail filebeat; do "
        'e=$(systemctl is-enabled "$u" 2>/dev/null | head -n 1); a=$(systemctl is-active "$u" 2>/dev/null | head -n 1); '
        'printf \'%s %s %s\\n\' "$u" "${e:--}" "${a:--}"; done'
    ),
    # IOC-13: crashes of php-fpm / nginx / node in the current logs
    "crashes": (
        "{ grep -hsE 'exited on signal (11|6)|SIGSEGV|zend_mm_heap corrupted|segfault' /var/log/php*fpm*.log "
        "/var/log/php-fpm/*.log /var/log/nginx/error.log /var/log/nginx/error.log.1; "
        "journalctl -q -k --since '-30d' --no-pager 2>/dev/null | grep -E 'segfault'; } | tail -n 50; true"
    ),
    # DET-03, IOC-04: FPM logging and prepend settings of the pools and the FPM php.ini
    "fpm_logging": (
        "grep -HsE '^[[:space:]]*(log_level|error_log|catch_workers_output|php_(admin_)?value\\[auto_(prepend|append)_file\\])' "
        "/etc/php/*/fpm/php-fpm.conf /etc/php/*/fpm/pool.d/*.conf /etc/php-fpm.conf /etc/php-fpm.d/*.conf; "
        "grep -HsE '^[[:space:]]*auto_(prepend|append)_file[[:space:]]*=[[:space:]]*[^[:space:]]' "
        "/etc/php/*/fpm/php.ini /etc/php/*/fpm/conf.d/*.ini /etc/php.ini /etc/php.d/*.ini; true"
    ),
    # DET-04…DET-08: WAF, ban, FIM, auditd, log shipping
    "det_conf": (
        "echo @@auditctl; auditctl -l 2>&1 | head -n 200; echo @@f2b; fail2ban-client status 2>&1 | head -n 20; "
        "echo @@rsyslog; grep -hsE '^[^#]*(@@?[A-Za-z0-9.-]+|omfwd|omrelp)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf; "
        "echo @@modsec; grep -rlsE 'SecRuleEngine' /etc/nginx /etc/modsecurity /etc/apache2 /etc/httpd 2>/dev/null "
        '| head -n 20 | while IFS= read -r f; do echo "$f $(stat -c %Y "$f") '
        '$(grep -hE \'^[[:space:]]*SecRuleEngine\' "$f" | tail -n 1)"; done; '
        "echo @@syscheck; grep -hsE '<directories' /var/ossec/etc/ossec.conf; "
        "echo @@aide; grep -hsvE '^[[:space:]]*(#|$)' /etc/aide/aide.conf /etc/aide.conf | grep -E '^/' | head -n 50; "
        "echo @@shippers; ls -d /etc/promtail* /etc/vector /etc/fluent-bit /etc/td-agent-bit /etc/filebeat "
        "/var/ossec /etc/crowdsec 2>/dev/null; true"
    ),
    # SRV-10: AWS by DMI (a file read); only on AWS one GET to the metadata service without a token
    "imds": (
        'v=$(cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/bios_vendor 2>/dev/null | tr "\\n" " "); '
        'echo "vendor=$v"; case "$v" in *Amazon*) if command -v curl >/dev/null 2>&1; then '
        "echo \"v1=$(curl -s -m 3 -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/)\"; "
        'else echo "v1=nocurl"; fi;; esac'
    ),
    # scripts run by run-parts: only their lines that call a backup or upload tool (FS-06/FS-07)
    "cron_scripts": (
        "for f in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do "
        '[ -f "$f" ] && [ -r "$f" ] && { echo "# $f"; grep -m 20 -E '
        + shlex.quote(BACKUP_GREP)
        + ' "$f"; }; done; true'
    ),
    "backups_found": (
        'if [ "$_FP" = 1 ]; then '
        "find /var/backups /backup /backups /root /home /srv -maxdepth 3 -type f "
        "\\( -name '*.sql' -o -name '*.sql.gz' -o -name '*.sql.zst' -o -name '*.dump' -o -name '*.tar' "
        "-o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.tar.zst' -o -name '*.zip' \\) -mtime -14 "
        "-printf '%p\\t%s\\t%TY-%Tm-%Td\\n' 2>/dev/null | head -n 50; "
        "else find /var/backups /backup /backups /root /home /srv -maxdepth 3 -type f "
        "\\( -name '*.sql' -o -name '*.sql.gz' -o -name '*.sql.zst' -o -name '*.dump' -o -name '*.tar' "
        "-o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.tar.zst' -o -name '*.zip' \\) -mtime -14 "
        "2>/dev/null | head -n 50 | while IFS= read -r _p; do "
        '_s=$(stat -c "%s" "$_p" 2>/dev/null || echo 0); '
        '_d=$(stat -c "%y" "$_p" 2>/dev/null | cut -c1-10); '
        'printf \'%s\\t%s\\t%s\\n\' "$_p" "$_s" "$_d"; done; fi; true'
    ),
    "autoupdate": (
        "for u in unattended-upgrades.service apt-daily-upgrade.timer dnf-automatic.timer "
        'dnf-automatic-install.timer; do printf \'%s %s\\n\' "$u" "$(systemctl is-enabled "$u" 2>/dev/null)"; done; '
        "for f in /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/50unattended-upgrades "
        '/etc/dnf/automatic.conf; do [ -f "$f" ] && { echo "# $f"; '
        "grep -E 'Unattended-Upgrade|apply_updates|upgrade_type' \"$f\"; }; done; true"
    ),
    "os_support": (
        "grep -o '\"attached\": *[a-z]*' /var/lib/ubuntu-advantage/status.json 2>/dev/null; "
        "ls /etc/yum.repos.d 2>/dev/null | grep -i els; true"
    ),
    "reboot": "cat /var/run/reboot-required.pkgs 2>/dev/null; [ -f /var/run/reboot-required ] && echo '@@reboot-required'; true",
    "procs": "ps -eo pid,ppid,user,comm --no-headers 2>/dev/null || ps -o pid,ppid,user,comm 2>/dev/null | tail -n +2",
    "procs_deleted": (
        'for p in /proc/[0-9]*; do e=$(readlink "$p/exe" 2>/dev/null) || continue; '
        'case "$e" in *\' (deleted)\') echo "${p#/proc/} $e";; esac; done; true'
    ),
    "php_fpm": (
        'for b in /usr/sbin/php-fpm* /opt/remi/*/root/usr/sbin/php-fpm; do [ -x "$b" ] || continue; '
        'echo "@@bin $b"; "$b" -i 2>/dev/null | grep -E '
        "'^(PHP Version|Loaded Configuration File|allow_url_include|display_errors|"
        # bulletin mitigations (PHP-05, data/php-mitigations.yaml)
        "session.upload_progress.enabled|fatal_error_backtraces) =>'; "
        'echo "@@mods"; "$b" -m 2>/dev/null; done; true'
    ),
    # interpreters of running services (VER-07): Node.js and Python (-I -S: isolated, no site/.pth code)
    "runtimes": (
        'for p in /proc/[0-9]*; do e=$(readlink "$p/exe" 2>/dev/null) || continue; case "${e##*/}" in '
        'node|nodejs|python|python[23]|python[23].*) echo "$e";; esac; done | sort -u | head -n 20 | '
        "while IFS= read -r e; do case \"$e\" in *' (deleted)') continue;; esac; printf '@@rt %s\\n' \"$e\"; "
        'case "${e##*/}" in node*) env -u NODE_OPTIONS "$e" --version 2>&1 | head -n 1;; '
        'python*) env -u PYTHONSTARTUP -u PYTHONPATH "$e" -I -S --version 2>&1 | head -n 1;; esac; done; true'
    ),
    "php_cli": "php -i 2>/dev/null | grep -E '^(PHP Version|Loaded Configuration File|allow_url_include|display_errors) =>'",
    "php_pools": (
        "for f in /etc/php/*/fpm/pool.d/*.conf /etc/php-fpm.d/*.conf /opt/remi/*/root/etc/php-fpm.d/*.conf; do "
        '[ -f "$f" ] || continue; echo "@@file $f"; grep -E \'^[[:space:]]*(\\[|user|group|listen[[:space:]]*=|'
        "php_(admin_)?(value|flag)\\[(allow_url_include|display_errors|session.upload_progress.enabled|"
        "fatal_error_backtraces)\\]|"
        # framework mode set by the pool environment (CODE-04): only these names, never secrets
        'env\\[(APP_ENV|APP_DEBUG|YII_DEBUG|YII_ENV|DJANGO_DEBUG|DJANGO_SETTINGS_MODULE)\\])\' "$f"; done; true'
    ),
    "apache": (
        "if command -v apache2ctl >/dev/null 2>&1; then apache2ctl -M; "
        "elif command -v httpd >/dev/null 2>&1; then httpd -M; else exit 127; fi; "
        # mpm-itk: the user each virtual host runs as (PHP-07, pilot 10: ISPmanager)
        "echo '@@itk'; grep -rHsE '^[[:space:]]*AssignUserID[[:space:]]' /etc/apache2 /etc/httpd 2>/dev/null "
        "| awk -F: '{split($2, a, \" \"); print $1, a[2]}' | sort -u; true"
    ),
    "datastores": (
        'for f in /etc/redis/redis.conf /etc/redis.conf /etc/redis/redis-server.conf; do [ -f "$f" ] || continue; '
        'if [ -r "$f" ]; then echo "redis $f requirepass=$(grep -cE \'^[[:space:]]*requirepass[[:space:]]+[^[:space:]]\' "$f") '
        "aclfile=$(grep -cE '^[[:space:]]*aclfile[[:space:]]' \"$f\") users=$(grep -cE '^[[:space:]]*user[[:space:]]' \"$f\") "
        'protected_off=$(grep -ciE \'^[[:space:]]*protected-mode[[:space:]]+no\' "$f")"; '
        'else echo "redis $f unreadable"; fi; done; '
        'f=/etc/mongod.conf; [ -f $f ] && { [ -r $f ] && echo "mongodb $f authorization=$(grep -cE '
        '\'authorization:[[:space:]]*\\"?enabled\' $f)" || echo "mongodb $f unreadable"; }; '
        # Elasticsearch 8+ enables security by default: only an explicit "false" means no authentication
        'f=/etc/elasticsearch/elasticsearch.yml; [ -f $f ] && { [ -r $f ] && echo "elasticsearch $f security_off=$(grep -cE '
        '\'^[[:space:]]*xpack\\.security\\.enabled:[[:space:]]*false\' $f)" || echo "elasticsearch $f unreadable"; }; '
        "f=/etc/memcached.conf; [ -f $f ] && { [ -r $f ] && echo \"memcached $f sasl=$(grep -cE '^[[:space:]]*-S' $f)\" "
        '|| echo "memcached $f unreadable"; }; true'
    ),
}


def _panels_section() -> str:
    """Existence of hosting panels' install paths and the head of their version files (``panels.yaml``)."""
    from brodefender.vulndata.refdata import panels

    parts = []
    for p in panels().panels:
        for d in p.detect:
            parts.append(f"[ -e {shlex.quote(d)} ] && echo {shlex.quote(f'@@detect {p.id} {d}')}")
        for v in p.version_files:
            q = shlex.quote(v.path)
            # small version files whole; large sources (aaPanel common.py) only their lines mentioning a version
            parts.append(
                f"[ -r {q} ] && {{ echo {shlex.quote(f'@@version {p.id} {v.path}')}; "
                f"if [ $(wc -c <{q}) -le 4096 ]; then cat {q}; else grep -m 20 -i version {q}; fi; echo; }}"
            )
    return "; ".join(parts) + "; true" if parts else "true"


SECTIONS["panels"] = _panels_section()


def _ioc_hits_section() -> str:
    """IOC-14: how often IPs and domains from ``iocs.yaml`` occur in the nginx access logs (counts only)."""
    from brodefender.vulndata.refdata import iocs

    values = [i.value for i in iocs().iocs if i.type in ("ip", "domain")]
    if not values:
        return "true"
    pats = " ".join(f"-e {shlex.quote(v)}" for v in values)
    return (f"grep -hoF {pats} /var/log/nginx/access.log /var/log/nginx/access.log.1 /var/log/nginx/*access*.log "
            "2>/dev/null | sort | uniq -c | sort -rn | head -n 50; true")  # fmt: skip


SECTIONS["ioc_hits"] = _ioc_hits_section()

_SCRIPT = r"""
umask 077
# sshd, nginx, php-fpm, nft, iptables-save live in sbin, which is not on a regular user's PATH
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
export PATH
LIMIT=__LIMIT__
FLIMIT=__FLIMIT__
SECT_TO=__TIMEOUT__
WEBROOT=__WEBROOT__
export WEBROOT
TO=""
if command -v timeout >/dev/null 2>&1; then TO="timeout -k 2 $SECT_TO"; fi
_FP=0
if find /dev/null -maxdepth 0 -printf '' >/dev/null 2>&1; then _FP=1; fi
export _FP
command -v base64 >/dev/null 2>&1 || { echo "@@FATAL no-base64"; exit 3; }
printf '@@GUARD v=%s uid=%s\n' __VERSION__ "$(id -u)"

sec() {
  printf '@@S %s\n' "$1"
  _e=$(
    {
      _r=$( { { $TO sh -c "$2" </dev/null 2>&4; echo "$?" >&5; } | head -c "$LIMIT" | base64 >&3; } 5>&1 )
      printf '@@R %s %s\n' "$1" "$_r" >&3
    } 4>&1 | { head -c 2048; cat >/dev/null; } | base64
  )
  if [ -n "$_e" ]; then
    printf '@@E %s\n%s\n' "$1" "$_e"
  fi
} 3>&1

fetch() {
  for f in "$@"; do
    [ -f "$f" ] || continue
    size=$(wc -c <"$f" 2>/dev/null || echo -1)
    printf '@@F %s %s\n' "$(printf '%s' "$f" | base64 | tr -d '\n')" "$size"
    head -c "${FL:-$FLIMIT}" "$f" 2>/dev/null | base64
    printf '@@FR %s\n' "$?"
  done
}

__SECTIONS__

WEBROOT_FROM=given
# Apps behind nginx (Django, Node): proxy_pass to a loopback port -> working directory of the listening process.
# A release directory behind a `current` symlink (atomic deploy) is reported as .../current.
apps=""
if command -v nginx >/dev/null 2>&1; then
  for port in $(nginx -T 2>/dev/null </dev/null | awk '{for(i=1;i<NF;i++) if($i=="proxy_pass") print $(i+1)}' \
      | sed -n -e 's#^https\{0,1\}://127\.0\.0\.1:\([0-9][0-9]*\).*#\1#p' -e 's#^https\{0,1\}://localhost:\([0-9][0-9]*\).*#\1#p' | sort -u); do
    pid=$(ss -ltnpH "sport = :$port" 2>/dev/null | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' | head -n 1)
    [ -n "$pid" ] || continue
    d=$(readlink "/proc/$pid/cwd" 2>/dev/null) || continue
    case "$d" in /|/root|/tmp|"") continue;; esac
    base=${d%/releases/*}
    if [ "$base" != "$d" ] && [ "$(readlink -f "$base/current" 2>/dev/null)" = "$d" ]; then d="$base/current"; fi
    printf '@@APP %s %s\n' "$port" "$(printf '%s' "$d" | base64 | tr -d '\n')"
    apps="$apps$d
"
  done
fi
apps=$(printf '%s' "$apps" | sort -u)
inside() {  # is $1 equal to, inside or containing one of the lines of $2
  printf '%s\n' "$2" | while IFS= read -r x; do
    [ -n "$x" ] || continue
    case "$1/" in "$x"/*) echo y; break;; esac
    case "$x/" in "$1"/*) echo y; break;; esac
  done
}
if [ -n "$WEBROOT" ] && [ "__STRICT__" != 1 ] && [ -n "$apps" ] && [ "$(printf '%s\n' "$apps" | wc -l)" -eq 1 ]; then
  # a root from the project's docs that neither nginx nor the app confirms: take the app (pilot 9.2)
  nroots=$(nginx -T 2>/dev/null </dev/null | awk '$1=="set"{x=$3; sub(/;$/,"",x); gsub(/"/,"",x); v[$2]=x} $1=="root"{r=$2; sub(/;$/,"",r); gsub(/"/,"",r); if (r in v) r=v[r]; print r}' | sort -u)
  w=${WEBROOT%/}
  if [ -z "$(inside "$w" "$apps")" ] && [ -z "$(inside "$w" "$nroots")" ]; then
    printf '@@WRX %s\n' "$(printf '%s' "$WEBROOT" | base64 | tr -d '\n')"
    WEBROOT=$apps
    WEBROOT_FROM=app
    export WEBROOT
  fi
fi
if [ -z "$WEBROOT" ] && command -v nginx >/dev/null 2>&1; then
  roots=$(nginx -T 2>/dev/null </dev/null | awk '$1=="set"{x=$3; sub(/;$/,"",x); gsub(/"/,"",x); v[$2]=x} $1=="root"{r=$2; sub(/;$/,"",r); gsub(/"/,"",r); if (r in v) r=v[r]; print r}' \
    | grep -v '^/usr/share/nginx/html/*$' | sort -u)
  printf '@@W'
  printf '%s\n' "$roots" | while IFS= read -r r; do
    [ -n "$r" ] && printf ' %s' "$(printf '%s' "$r" | base64 | tr -d '\n')"
  done
  printf '\n'
  if [ -z "$roots" ] && [ -n "$apps" ] && [ "$(printf '%s\n' "$apps" | wc -l)" -eq 1 ]; then
    WEBROOT=$apps
    WEBROOT_FROM=app
    export WEBROOT
  fi
  if [ -n "$roots" ] && [ "$(printf '%s\n' "$roots" | wc -l)" -eq 1 ]; then
    r=${roots%/}
    case "$r" in
      */public|*/web|*/pub)
        p=${r%/*}
        for m in composer.json package.json .env artisan manage.py; do
          if [ -e "$p/$m" ]; then r=$p; break; fi
        done;;
    esac
    WEBROOT=$r
    WEBROOT_FROM=nginx
    export WEBROOT
  fi
fi
printf '@@WR %s %s\n' "$WEBROOT_FROM" "$(printf '%s' "$WEBROOT" | base64 | tr -d '\n')"

if [ -n "$WEBROOT" ]; then
  if [ -d "$WEBROOT" ]; then
    sec webroot_tree \
      "if [ \"\$_FP\" = 1 ]; then find \"\$WEBROOT\" -maxdepth 3 \( __PRUNE__ \) -prune -o -printf '%y %m %u:%g %s %T@ %P\\0'; else find \"\$WEBROOT\" -maxdepth 3 \( __PRUNE__ \) -prune -o -print 2>/dev/null | while IFS= read -r _p; do [ \"\$_p\" = \"\$WEBROOT\" ] && continue; _t=f; [ -d \"\$_p\" ] && _t=d; [ -L \"\$_p\" ] && _t=l; _m=\$(stat -c '%a %U:%G %s %Y' \"\$_p\" 2>/dev/null) || continue; printf '%s %s %s\\0' \"\$_t\" \"\$_m\" \"\${_p#\"\$WEBROOT\"/}\"; done; fi"
    sec webroot_dirs \
      "if [ \"\$_FP\" = 1 ]; then find \"\$WEBROOT\" -maxdepth 6 \( __PRUNE_CODE__ \) -prune -o -type d \( __UPLOAD_DIRS__ \) -printf '%P\\n' | head -n 200; else find \"\$WEBROOT\" -maxdepth 6 \( __PRUNE_CODE__ \) -prune -o -type d \( __UPLOAD_DIRS__ \) -print 2>/dev/null | while IFS= read -r _p; do printf '%s\\n' \"\${_p#\"\$WEBROOT\"/}\"; done | head -n 200; fi"
    sec webroot_dumps \
      "if [ \"\$_FP\" = 1 ]; then find \"\$WEBROOT\" -maxdepth 6 \( __PRUNE_CODE__ \) -prune -o -type f -size +0 \( __DUMPS__ \) -printf '%P\\t%s\\t%u\\n' | head -n 200; else find \"\$WEBROOT\" -maxdepth 6 \( __PRUNE_CODE__ \) -prune -o -type f -size +0 \( __DUMPS__ \) -print 2>/dev/null | head -n 200 | while IFS= read -r _p; do _s=\$(stat -c '%s' \"\$_p\" 2>/dev/null) || continue; _u=\$(stat -c '%U' \"\$_p\" 2>/dev/null || echo unknown); printf '%s\\t%s\\t%s\\n' \"\${_p#\"\$WEBROOT\"/}\" \"\$_s\" \"\$_u\"; done; fi"
    sec webroot_vcs \
      "if [ \"\$_FP\" = 1 ]; then find \"\$WEBROOT\" -maxdepth 6 \( -name vendor -o -name node_modules \) -prune -o -type d \( -name .git -o -name .svn -o -name .hg \) -prune -printf '%P\\n' | head -n 50; else find \"\$WEBROOT\" -maxdepth 6 \( -name vendor -o -name node_modules \) -prune -o -type d \( -name .git -o -name .svn -o -name .hg \) -prune -print 2>/dev/null | while IFS= read -r _p; do printf '%s\\n' \"\${_p#\"\$WEBROOT\"/}\"; done | head -n 50; fi"
    sec webroot_diag \
      "cd \"\$WEBROOT\" && { find . -maxdepth 5 \( __PRUNE_CODE__ \) -prune -o -type f \( -iname 'adminer*.php' -o -iname 'phpinfo*.php' -o -name info.php -o -name i.php -o -name test.php \) -print; find . -maxdepth 5 \( __PRUNE_CODE__ \) -prune -o -type f -name '*.php' -size -512k -exec grep -lE 'phpinfo[[:space:]]*[(]' {} + 2>/dev/null; } | sort -u | head -n 50"
    sec webroot_shells \
      "find \"\$WEBROOT\" -maxdepth 8 -type f \( -name '*.php*' -o -name '*.phtml' -o -name '*.phar' -o -name '*.inc' \) -size -2048k -print0 | xargs -0 -r grep -HnE '(eval|assert|create_function|system|passthru|shell_exec|popen|proc_open|preg_replace|call_user_func)[[:space:]]*[(]|[$]_(REQUEST|POST|GET|COOKIE)[[][^]]*[]][[:space:]]*[(]' 2>/dev/null | grep -E '[$]_(REQUEST|POST|GET|COOKIE|SERVER)|base64_decode|gzinflate|gzuncompress|str_rot13' | cut -c1-400 | head -n 300"
    sec uploads_exec \
      "if [ \"\$_FP\" = 1 ]; then find \"\$WEBROOT\" -maxdepth 8 \( __PRUNE_CODE__ \) -prune -o -type f \( -name '*.php*' -o -name '*.phtml' -o -name '*.phar' \) \( -path '*/uploads/*' -o -path '*/upload/*' -o -path '*/files/*' \) -printf '%P\\t%s\\t%T@\\n' | head -n 200; else find \"\$WEBROOT\" -maxdepth 8 \( __PRUNE_CODE__ \) -prune -o -type f \( -name '*.php*' -o -name '*.phtml' -o -name '*.phar' \) \( -path '*/uploads/*' -o -path '*/upload/*' -o -path '*/files/*' \) -print 2>/dev/null | head -n 200 | while IFS= read -r _p; do _s=\$(stat -c '%s' \"\$_p\" 2>/dev/null) || continue; _t=\$(stat -c '%Y' \"\$_p\" 2>/dev/null || echo 0); printf '%s\\t%s\\t%s\\n' \"\${_p#\"\$WEBROOT\"/}\" \"\$_s\" \"\$_t\"; done; fi"
    sec wp_core_hashes \
      "find \"\$WEBROOT\" -maxdepth 4 -type f -path '*/wp-includes/version.php' | head -n 5 | while IFS= read -r v; do r=\${v%/wp-includes/version.php}; echo \"@@wp \$r\"; (cd \"\$r\" && { find wp-admin wp-includes -type f -name '*.php' -print0 | xargs -0 -r md5sum; md5sum ./*.php 2>/dev/null; }); done"
    sec prepend_files \
      "find \"\$WEBROOT\" -maxdepth 6 -type f \( -name .user.ini -o -name .htaccess -o -name php.ini \) -print0 | xargs -0 -r grep -HnE 'auto_(prepend|append)_file|AddType|AddHandler|SetHandler' 2>/dev/null | cut -c1-300 | head -n 200"
    sec py_autostart \
      "find \"\$WEBROOT\" /usr/lib/python3* /usr/local/lib/python3* -maxdepth 7 -type f -path '*-packages/*' \( -name '*.pth' -o -name sitecustomize.py -o -name usercustomize.py \) 2>/dev/null | head -n 100 | while IFS= read -r f; do echo \"@@pth \$f\"; grep -E '^(import|exec|__import__)' \"\$f\" | cut -c1-300 | head -n 5; done"
    sec cms_components __CMS__
    sec installed_deps __DEPS__
    find "$WEBROOT" -maxdepth 6 \( __PRUNE_CODE__ \) -prune -o -type d \( __UPLOAD_DIRS__ \) -print 2>/dev/null </dev/null \
      | head -n 50 | while IFS= read -r d; do fetch "$d/.htaccess"; done
    find "$WEBROOT" -maxdepth __DEPTH__ \( __PRUNE__ \) -prune -o -type f \( __NAMES__ \) -print \
      2>/dev/null </dev/null | head -n __MAXFILES__ | while IFS= read -r f; do
        case "$f" in *.lock|*-lock.json|*-lock.yaml) FL=__LOCKLIMIT__;; *) FL=$FLIMIT;; esac
        fetch "$f"
      done
    for x in __EXTRA__; do fetch "$WEBROOT/$x"; done
  else
    printf '@@S webroot_tree\n@@R webroot_tree 2\n@@E webroot_tree\n'
    printf 'no such directory' | base64
  fi
fi
echo "@@END"
"""

REMOTE_COMMAND = "sh -c 'S=$(cat); eval \"$S\"'"
_MISSING = re.compile(r"not found|not been booted with systemd|Failed to connect to bus|No such file", re.I)
NEEDS_ROOT = frozenset(
    {"sshd", "sshd_public_root", "sshd_public_user", "root_pw", "sudoers", "firewall", "nginx", "user_crontabs"}
)  # fail without root for lack of rights
_DENIED = re.compile(
    r"permission denied|operation not permitted|must be (?:run as )?root|need to be root|are you root|"
    r"access denied|not allowed|only root|insufficient privileges|requires root|you must be root",
    re.I,
)


@dataclass
class Section:
    name: str
    rc: int | None = None
    out: bytes = b""
    err: str = ""
    as_root: bool = True

    @property
    def status(self) -> Literal["ok", "denied", "missing", "timeout", "truncated", "failed"]:
        if self.rc == 0:
            return "ok"
        if self.rc == 141 or len(self.out) >= SECTION_LIMIT:
            return "truncated"
        if self.rc == 124:
            return "timeout"
        if self.rc == 127 or _MISSING.search(self.err):
            return "missing"
        if _DENIED.search(self.err) or (not self.as_root and self.name in NEEDS_ROOT):
            return "denied"
        return "failed"

    @property
    def text(self) -> str:
        return self.out.decode("utf-8", "replace")


@dataclass
class RemoteFile:
    path: str
    size: int
    data: bytes
    rc: int | None = None

    @property
    def truncated(self) -> bool:
        return self.size > len(self.data)


@dataclass
class Collected:
    version: int | None = None
    uid: int | None = None
    sections: dict[str, Section] = field(default_factory=dict)
    files: dict[str, RemoteFile] = field(default_factory=dict)
    complete: bool = False  # @@END seen
    fatal: str | None = None
    web_root: str | None = None  # the directory the files were read from
    web_root_source: str | None = None  # "given" | "nginx"
    web_root_candidates: list[str] = field(default_factory=list)  # nginx `root` values when it was looked up
    app_dirs: dict[int, str] = field(default_factory=dict)  # loopback port behind proxy_pass -> working directory
    web_root_replaced: str | None = None  # a root from the project docs that nginx and the app did not confirm

    def tree(self) -> list[tuple[str, str, str, int, str]]:
        """Web root listing: (type, mode, owner:group, size, relative path)."""
        sec = self.sections.get("webroot_tree")
        if not sec:
            return []
        rows = []
        for rec in sec.out.split(b"\0"):
            parts = rec.decode("utf-8", "replace").split(" ", 5)
            if len(parts) == 6 and parts[5]:
                kind, mode, owner, size, _mtime, rel = parts
                rows.append((kind, mode, owner, int(size) if size.isdigit() else -1, rel))
        return rows

    def to_json(self) -> dict:
        return {
            "version": self.version,
            "uid": self.uid,
            "complete": self.complete,
            "sections": {n: {"status": s.status, "rc": s.rc, "bytes": len(s.out)} for n, s in self.sections.items()},
            "files": {p: {"size": f.size, "fetched": len(f.data)} for p, f in self.files.items()},
        }


def _shell_or(names: tuple[str, ...], flag: str) -> str:
    return " -o ".join(f"{flag} {shlex.quote(n)}" for n in names)


def build_script(web_root: str | None, sections: dict[str, str] | None = None, strict: bool = False) -> bytes:
    secs = "\n".join(f"sec {shlex.quote(n)} {shlex.quote(c)}" for n, c in (sections or SECTIONS).items())
    text = (
        _SCRIPT.replace("__SECTIONS__", secs)
        .replace("__LIMIT__", str(SECTION_LIMIT))
        .replace("__FLIMIT__", str(FILE_LIMIT))
        .replace("__TIMEOUT__", str(SECTION_TIMEOUT))
        .replace("__VERSION__", str(COLLECTOR_VERSION))
        .replace("__WEBROOT__", shlex.quote(web_root or ""))
        .replace("__STRICT__", "1" if strict else "0")
        .replace("__PRUNE__", _shell_or(PRUNE, "-name"))
        .replace("__PRUNE_CODE__", _shell_or(PRUNE_CODE, "-name"))
        .replace("__UPLOAD_DIRS__", _shell_or(UPLOAD_DIRS, "-name"))
        .replace("__DUMPS__", _shell_or(DUMP_MASKS, "-name"))
        .replace("__NAMES__", _shell_or(FETCH_NAMES, "-name"))
        .replace("__DEPTH__", str(FETCH_DEPTH))
        .replace("__MAXFILES__", str(MAX_FILES))
        .replace("__EXTRA__", " ".join(shlex.quote(x) for x in EXTRA_FILES))
        .replace("__CMS__", shlex.quote(cms.section_script(_shell_or(PRUNE, "-name"))))
        .replace("__DEPS__", shlex.quote(INSTALLED_DEPS))
        .replace("__LOCKLIMIT__", str(LOCK_LIMIT))
    )
    return text.encode("utf-8")


def _b64(lines: list[bytes]) -> bytes:
    try:
        return base64.b64decode(b"".join(lines), validate=False)
    except (binascii.Error, ValueError):
        return b""


def parse(output: bytes) -> Collected:
    c = Collected()
    mode: tuple[str, object] | None = None
    buf: list[bytes] = []

    def flush() -> None:
        nonlocal buf
        if mode is not None:
            kind, obj = mode
            data = _b64(buf)
            if kind == "out":
                obj.out = data  # type: ignore[attr-defined]
            elif kind == "err":
                obj.err = data.decode("utf-8", "replace")  # type: ignore[attr-defined]
            elif kind == "file":
                obj.data = data  # type: ignore[attr-defined]
        buf = []

    for raw in output.split(b"\n"):
        line = raw.rstrip(b"\r")
        if not line.startswith(b"@@"):
            if mode is not None:
                buf.append(line)
            continue
        flush()
        mode = None
        head = line.decode("utf-8", "replace").split()
        tag = head[0]
        if tag == "@@GUARD":
            kv = dict(p.split("=", 1) for p in head[1:] if "=" in p)
            c.version = int(kv["v"]) if kv.get("v", "").isdigit() else None
            c.uid = int(kv["uid"]) if kv.get("uid", "").isdigit() else None
        elif tag == "@@S" and len(head) > 1:
            sec = c.sections.setdefault(head[1], Section(head[1]))
            mode = ("out", sec)
        elif tag == "@@R" and len(head) > 2:
            sec = c.sections.setdefault(head[1], Section(head[1]))
            sec.rc = int(head[2]) if head[2].lstrip("-").isdigit() else None
        elif tag == "@@E" and len(head) > 1:
            mode = ("err", c.sections.setdefault(head[1], Section(head[1])))
        elif tag == "@@F" and len(head) > 2:
            path = _b64([head[1].encode()]).decode("utf-8", "replace")
            f = RemoteFile(path=path, size=int(head[2]) if head[2].lstrip("-").isdigit() else -1, data=b"")
            c.files[path] = f
            mode = ("file", f)
        elif tag == "@@FR":
            pass
        elif tag == "@@W":
            c.web_root_candidates = [_b64([h.encode()]).decode("utf-8", "replace") for h in head[1:]]
        elif tag == "@@APP" and len(head) > 2 and head[1].isdigit():
            c.app_dirs[int(head[1])] = _b64([head[2].encode()]).decode("utf-8", "replace")
        elif tag == "@@WRX" and len(head) > 1:
            c.web_root_replaced = _b64([head[1].encode()]).decode("utf-8", "replace")
        elif tag == "@@WR" and len(head) > 1:
            c.web_root_source = head[1]
            root = _b64([head[2].encode()]).decode("utf-8", "replace") if len(head) > 2 else ""
            c.web_root = root or None
        elif tag == "@@END":
            c.complete = True
        elif tag == "@@FATAL":
            c.fatal = " ".join(head[1:])
    flush()
    for sec in c.sections.values():
        sec.as_root = c.uid == 0
    return c


def remote_command(privilege: str | None) -> str:
    return f"sudo -n {REMOTE_COMMAND}" if privilege == "sudo" else REMOTE_COMMAND


async def collect(conn: ssh.Connection, privilege: str | None, web_root: str | None, strict: bool = False) -> Collected:
    """``strict``: the owner named the web root — never replace it by the app directory."""
    r = await conn.run(remote_command(privilege), stdin=build_script(web_root, strict=strict), timeout=TOTAL_TIMEOUT)
    c = parse(r.stdout)
    if not c.complete and c.fatal is None:
        c.fatal = tr(
            f"сборщик завершился без @@END (код {r.rc})",
            f"collector exited without @@END (exit code {r.rc})",
        )
    return c


# ------------------------------------------------------------------ for the engine


class RemoteSource:
    """:class:`brodefender.stack.FileSource` over collected data: names from the tree, text from fetched files."""

    def __init__(self, c: Collected, web_root: str) -> None:
        self.c = c
        self.root = web_root.rstrip("/")

    def files(self) -> list[str]:
        names = {rel for kind, _m, _o, _s, rel in self.c.tree() if kind == "f"}
        prefix = self.root + "/"
        names |= {p[len(prefix) :] for p in self.c.files if p.startswith(prefix)}
        return sorted(names)

    def read_text(self, rel: str) -> str | None:
        f = self.c.files.get(f"{self.root}/{rel}")
        return f.data.decode("utf-8", "replace") if f and not f.truncated else None


def _status_text(status: str) -> tuple[str, str | None]:
    return {
        "ok": ("checked", None),
        "truncated": (
            "checked",
            tr(f"вывод обрезан до {SECTION_LIMIT // 1024} КБ", f"output truncated to {SECTION_LIMIT // 1024} KB"),
        ),
        "denied": (
            "not_checked",
            tr("нет прав: нужен root или sudo без пароля", "permission denied: root or passwordless sudo required"),
        ),
        "missing": ("not_applicable", tr("нет на сервере", "not installed on server")),
        "timeout": ("not_checked", tr(f"таймаут {SECTION_TIMEOUT} с", f"timed out after {SECTION_TIMEOUT} s")),
        "failed": ("not_checked", tr("команда завершилась с ошибкой", "command failed")),
    }[status]


def coverage(c: Collected | None, web_root: str | None, failure: str | None = None) -> list:
    from brodefender.models import CoverageItem

    if c is None:
        return [
            CoverageItem(
                subject="server:collector",
                status="not_checked",
                reason=failure or tr("не запускался", "not run"),
            )
        ]
    items = []
    if c.fatal:
        items.append(CoverageItem(subject="server:collector", status="not_checked", reason=c.fatal))
    for name, sec in c.sections.items():
        status, reason = _status_text(sec.status)
        if sec.status == "failed" and sec.rc is not None:
            reason = tr(f"{reason} (код {sec.rc})", f"{reason} (exit code {sec.rc})")
        items.append(CoverageItem(subject=f"server:{name}", status=status, reason=reason))  # type: ignore[arg-type]
    root = web_root or c.web_root
    if not root:
        if len(c.web_root_candidates) > 1:
            cands = ", ".join(c.web_root_candidates[:10])
            reason = tr(
                f"каталог сайта не указан, в nginx несколько: {cands} — укажите web_root",
                f"site directory not specified, multiple found in nginx: {cands} — specify web_root",
            )
        else:
            reason = tr(
                "каталог сайта на сервере не указан и не найден в nginx — укажите web_root",
                "site directory on server not specified and not found in nginx — specify web_root",
            )
        items.append(CoverageItem(subject="server:webroot", status="not_checked", reason=reason))
    elif c.web_root_source == "nginx":
        items.append(
            CoverageItem(
                subject="server:webroot",
                status="checked",
                reason=tr(f"определён по nginx: {root}", f"detected from nginx: {root}"),
            )
        )
    elif c.web_root_source == "app":
        why = (
            tr(
                f"каталог из файлов проекта {c.web_root_replaced} не совпал ни с nginx, ни с приложением; ",
                f"directory from project files {c.web_root_replaced} matched neither nginx nor the app; ",
            )
            if c.web_root_replaced
            else ""
        )
        items.append(
            CoverageItem(
                subject="server:webroot",
                status="checked",
                reason=why
                + tr(
                    f"определён по процессу, на который nginx проксирует сайт — {c.web_root}",
                    f"detected from the process behind nginx proxy_pass — {c.web_root}",
                ),
            )
        )
    return items
