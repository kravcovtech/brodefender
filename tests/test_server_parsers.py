"""Stage 4 parsers: nginx -T with includes and location selection, the host firewall evaluator."""

from __future__ import annotations

import pytest

from brodefender.rules.server import firewall
from brodefender.rules.server.nginx import Config, find_location, handling

DUMP = """# configuration file /etc/nginx/nginx.conf:
user www-data;
http {
    log_format main '$remote_addr "$request"';  # comment with { brace
    include /etc/nginx/conf.d/*.conf;
    include sites-enabled/*;
}
# configuration file /etc/nginx/conf.d/a.conf:
access_log /var/log/nginx/a.log main;
# configuration file /etc/nginx/sites-enabled/site:
server {
    root /srv/site/public;
    location = /exact { return 200; }
    location / { try_files $uri /index.php; }
    location ^~ /static/ { location ~ \\.php$ { fastcgi_pass x; } }
    location /files/ {
        location ~ \\.php$ { deny all; }
    }
    location ~* \\.(PHP|phtml)$ { fastcgi_pass unix:/run/php.sock; }
    location ~ ^/admin { location ~ \\.php$ { fastcgi_pass y; } }
}
"""


def test_nginx_includes_and_tree() -> None:
    cfg = Config.from_dump(DUMP)
    assert next(iter(cfg.files)) == "/etc/nginx/nginx.conf" and cfg.prefix == "/etc/nginx"
    assert len(cfg.servers()) == 1  # relative include resolved against the prefix
    assert cfg.log_formats() == {"main": '$remote_addr "$request"'}
    assert [d.args for d in cfg.access_logs()] == [["/var/log/nginx/a.log", "main"]]


@pytest.mark.parametrize(
    ("uri", "chain", "kind"),
    [
        ("/exact", ["= /exact"], "static"),
        ("/index.php", ["~* \\.(PHP|phtml)$"], "php"),
        ("/static/x.php", ["^~ /static/", "~ \\.php$"], "php"),  # ^~ stops top-level regexes, nested still apply
        ("/files/x.php", ["/files/", "~ \\.php$"], "denied"),  # nested regex of the longest prefix wins first
        ("/files/x.txt", ["/files/"], "static"),
        ("/admin/x.php", ["~* \\.(PHP|phtml)$"], "php"),  # regexes in order of appearance
        ("/img/a.png", ["/"], "static"),
    ],
)
def test_nginx_location_selection(uri: str, chain: list[str], kind: str) -> None:
    server = Config.from_dump(DUMP).servers()[0]
    assert [" ".join(d.args) for d in find_location(server.block or [], uri)] == chain
    assert handling(server, uri).kind == kind


UFW = """*filter
:INPUT DROP [0:0]
:ufw-before-input - [0:0]
:ufw-user-input - [0:0]
:ufw-not-local - [0:0]
-A INPUT -j ufw-before-input
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -j ufw-user-input
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -m comment --comment "\\'dapp_OpenSSH\\'" -j ACCEPT
-A ufw-user-input -p tcp -m multiport --dports 80,443 -j ACCEPT
-A ufw-user-input -s 192.0.2.10/32 -p tcp -m tcp --dport 3306 -j ACCEPT
COMMIT
"""

NFT = """table inet filter {
	set admins {
		type ipv4_addr
		elements = { 192.0.2.10 }
	}
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif "lo" accept
		tcp dport { 22, 80, 443 } accept
		ip saddr @admins tcp dport 6379 accept
		tcp dport 8000-8100 counter packets 0 bytes 0 accept
	}
}
table ip nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
	}
}
"""


@pytest.mark.parametrize(
    ("text", "port", "verdict"),
    [
        (UFW, 22, "open"), (UFW, 443, "open"), (UFW, 3306, "restricted"), (UFW, 6379, "closed"),
        (NFT, 80, "open"), (NFT, 6379, "restricted"), (NFT, 8050, "open"), (NFT, 3306, "closed"),
        ("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n", 6379, "open"),
        ("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 6379 -m recent --update -j DROP\nCOMMIT\n", 6379,
         "unknown"),
        ("table inet f {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n"
         "\t\ttcp dport 6379 ct state vmap { new : drop }\n\t}\n}\n", 6379, "unknown"),
        ("", 6379, "open"),  # nft present, empty ruleset: nothing filters
    ],
)  # fmt: skip
def test_firewall_verdicts(text: str, port: int, verdict: str) -> None:
    assert firewall.verdict(text, port)[0] == verdict
