"""Is a TCP port open to the whole internet by the host firewall? (spec С7 п. 12)

Evaluates ``iptables-save`` (filter/INPUT) and ``nft list ruleset`` (every base chain on the input hook)
for one packet: a NEW TCP connection from an arbitrary internet address to the port, arriving on a
non-loopback interface. Verdicts:

* ``open`` — accepted for any source;
* ``restricted`` — dropped for an arbitrary source, but some rule accepts the port for listed sources;
* ``closed`` — dropped;
* ``unknown`` — a construct the evaluator does not model decided the outcome (never treated as open or closed).

IPv4 only: the owner's reachability probe goes to the target's IPv4 address.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from brodefender.i18n import tr

Verdict = str  # "open" | "restricted" | "closed" | "unknown"

_ANY = {"0.0.0.0/0", "0/0", "0.0.0.0"}


@dataclass
class _Result:
    action: str | None = None  # "accept" | "drop" | "return" | None (fell through)
    uncertain: list[str] = field(default_factory=list)
    allow_listed: bool = False  # an accept for this port limited to some sources exists


def _ports_match(spec: str, port: int) -> bool:
    for part in spec.replace(" ", "").strip("{}").split(","):
        if not part:
            continue
        lo, sep, hi = part.replace("-", ":").partition(":")
        try:
            if sep:
                if int(lo or 0) <= port <= int(hi or 65535):
                    return True
            elif int(lo) == port:
                return True
        except ValueError:
            continue
    return False


# ------------------------------------------------------------------ iptables-save


def parse_iptables(text: str) -> tuple[dict[str, str], dict[str, list[list[str]]]]:
    """filter table: (chain → policy, chain → rules as argv)."""
    policies: dict[str, str] = {}
    rules: dict[str, list[list[str]]] = {}
    table = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("*"):
            table = line[1:]
        elif table != "filter" or not line or line.startswith("#"):
            continue
        elif line.startswith(":"):
            name, policy = [*line[1:].split(), "-"][:2]
            policies[name] = policy
            rules.setdefault(name, [])
        elif line.startswith("-A "):
            try:
                argv = shlex.split(line)
            except ValueError:
                argv = line.split()
            rules.setdefault(argv[1], []).append(argv[2:])
    return policies, rules


def _ipt_rule(argv: list[str], port: int, res: _Result) -> tuple[bool, str | None]:
    """(matches the probe packet, target) for one iptables rule."""
    i, neg, matches, target = 0, False, True, None
    specific_source = False
    while i < len(argv):
        a = argv[i]
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if a == "!":
            neg = True
            i += 1
            continue
        if a in ("-p", "--protocol"):
            ok = val in ("tcp", "6", "all")
            matches &= ok != neg
            i += 2
        elif a in ("-s", "--source"):
            if val not in _ANY:
                if neg:
                    res.uncertain.append(f"! -s {val}")
                else:
                    specific_source = True
            i += 2
        elif a in ("-d", "--destination"):
            if val not in _ANY:
                if re.match(r"^(22[4-9]|23\d|255)\.", val):
                    matches &= neg
                else:
                    res.uncertain.append(f"-d {val}")
            i += 2
        elif a in ("-i", "--in-interface"):
            is_lo = val == "lo"
            matches &= (not is_lo) != neg
            i += 2
        elif a in ("--dport", "--destination-port", "--dports", "--destination-ports"):
            matches &= _ports_match(val, port) != neg
            i += 2
        elif a in ("--sport", "--source-port", "--sports"):
            matches &= neg  # the client's source port is arbitrary
            i += 2
        elif a in ("--state", "--ctstate"):
            matches &= ("NEW" in val.split(",")) != neg
            i += 2
        elif a == "--dst-type":
            matches &= (val == "LOCAL") != neg
            i += 2
        elif a == "--src-type":
            matches &= (val != "LOCAL") != neg
            i += 2
        elif a == "--match-set":
            specific_source = specific_source or "src" in (argv[i + 2] if i + 2 < len(argv) else "")
            i += 3
        elif a in ("-j", "--jump", "-g", "--goto"):
            target = val
            i += 2
        elif a == "-m":
            if val not in ("tcp", "udp", "multiport", "state", "conntrack", "comment", "limit", "addrtype", "set",
                           "hashlimit", "icmp", "icmp6"):  # fmt: skip
                res.uncertain.append(f"-m {val}")
            i += 2
        elif a in ("--comment", "--limit", "--limit-burst", "--hashlimit", "--hashlimit-name", "--hashlimit-mode",
                   "--hashlimit-upto", "--hashlimit-above", "--hashlimit-burst", "--reject-with", "--log-prefix",
                   "--log-level", "--tcp-flags", "--icmp-type"):  # fmt: skip
            i += 3 if a == "--tcp-flags" else 2
        elif a == "--syn":
            i += 1
        elif a.startswith("-"):
            res.uncertain.append(a)
            i += 2 if (val and not val.startswith("-")) else 1
        else:
            i += 1
        neg = False
    if matches and specific_source:
        if target == "ACCEPT":
            res.allow_listed = True
        return False, target
    return matches, target


def _ipt_chain(chain: str, rules: dict[str, list[list[str]]], port: int, res: _Result, depth: int = 0) -> str | None:
    if depth > 20:
        res.uncertain.append(tr("глубина переходов", "chain jump depth exceeded"))
        return None
    for argv in rules.get(chain, []):
        hit, target = _ipt_rule(argv, port, res)
        if not hit or target is None:
            continue
        if target == "ACCEPT":
            return "accept"
        if target in ("DROP", "REJECT"):
            return "drop"
        if target == "RETURN":
            return "return"
        if target in rules:
            sub = _ipt_chain(target, rules, port, res, depth + 1)
            if sub in ("accept", "drop"):
                return sub
        elif target not in ("LOG", "ULOG", "NFLOG", "MARK", "CONNMARK", "CT", "NOTRACK", "TRACE"):
            res.uncertain.append(f"-j {target}")
    return None


def iptables_verdict(text: str, port: int) -> tuple[Verdict, list[str]]:
    policies, rules = parse_iptables(text)
    if "INPUT" not in policies:
        return "unknown", [tr("нет цепочки INPUT в таблице filter", "no INPUT chain in filter table")]
    res = _Result()
    action = _ipt_chain("INPUT", rules, port, res)
    if action in (None, "return"):
        action = "accept" if policies["INPUT"] == "ACCEPT" else "drop"
    return _verdict(action, res)


def _verdict(action: str, res: _Result) -> tuple[Verdict, list[str]]:
    if res.uncertain:
        return "unknown", sorted(set(res.uncertain))
    if action == "accept":
        return "open", []
    return ("restricted" if res.allow_listed else "closed"), []


# ------------------------------------------------------------------ nftables


@dataclass
class _NftChain:
    family: str
    table: str
    name: str
    hook: str | None = None
    policy: str = "accept"
    rules: list[str] = field(default_factory=list)


def parse_nft(text: str) -> dict[tuple[str, str, str], _NftChain]:
    chains: dict[tuple[str, str, str], _NftChain] = {}
    family = table = None
    chain: _NftChain | None = None
    depth = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^table (\w+) (\S+) \{$", line)
        if m and depth == 0:
            family, table, depth = m.group(1), m.group(2), 1
            continue
        m = re.match(r"^chain (\S+) \{$", line)
        if m and depth == 1:
            chain = _NftChain(family or "", table or "", m.group(1))
            chains[(chain.family, chain.table, chain.name)] = chain
            depth = 2
            continue
        if line.endswith("{"):
            depth += 1  # set/map/flowtable bodies
            continue
        if line == "}":
            depth -= 1
            if depth <= 1:
                chain = None
            continue
        if chain is None or depth != 2:
            continue
        m = re.match(r"^type filter hook (\w+) .*?(?:policy (\w+);)?$", line)
        if m:
            chain.hook = m.group(1)
            chain.policy = m.group(2) or "accept"
            continue
        chain.rules.append(line)
    return chains


_NFT_SET = r"(\{[^}]*\}|\S+)"


def _nft_rule(rule: str, port: int, res: _Result) -> tuple[bool, str | None]:
    text = re.sub(r'comment "[^"]*"', "", rule)
    text = re.sub(r"\bcounter( packets \d+ bytes \d+)?", "", text)
    text = re.sub(r"\blimit rate [^a-z]*\S+( burst \d+ \w+)?", "", text)
    text = re.sub(r'\blog( prefix "[^"]*")?( level \w+)?', "", text)
    matches, specific = True, False

    def take(pattern: str) -> re.Match[str] | None:
        nonlocal text
        m = re.search(pattern, text)
        if m:
            text = text[: m.start()] + " " + text[m.end() :]
        return m

    if m := take(r"\b(?:ip|ip6|inet) (?:version|nexthdr) \S+"):
        matches &= "6" not in m.group(0) or "ip6" not in m.group(0)
    if m := take(r"\bmeta (?:l4proto|protocol) (!= )?" + _NFT_SET):
        matches &= ("tcp" in m.group(2) or m.group(2) == "ip") != bool(m.group(1))
    if m := take(r"\bip protocol (!= )?" + _NFT_SET):
        matches &= ("tcp" in m.group(2)) != bool(m.group(1))
    if take(r"\b(?:icmp|icmpv6|ip6) \S+ \S+"):
        matches = False
    if m := take(r"\b(udp|tcp|th) dport (!= )?" + _NFT_SET):
        hit = _ports_match(m.group(3), port) and m.group(1) != "udp"
        matches &= hit != bool(m.group(2))
    if m := take(r"\b(?:udp|tcp|th) sport (!= )?" + _NFT_SET):
        matches &= bool(m.group(1))
    if m := take(r"\bct state (!= )?" + _NFT_SET):
        matches &= ("new" in m.group(2)) != bool(m.group(1))
    if m := take(r"\b(?:iif|iifname) (!= )?" + _NFT_SET):
        is_lo = m.group(2).strip('"{} ') == "lo"
        matches &= (not is_lo) != bool(m.group(1))
    if m := take(r"\bip saddr (!= )?" + _NFT_SET):
        if m.group(2) in _ANY:
            pass
        elif m.group(1):
            res.uncertain.append(f"ip saddr != {m.group(2)}")
        else:
            specific = True
    if take(r"\bip6 saddr \S+"):
        matches = False
    if m := take(r"\bfib daddr type (!= )?(\S+)"):
        matches &= (m.group(2) == "local") != bool(m.group(1))
    if m := take(r"\bmeta pkttype (!= )?" + _NFT_SET):
        matches &= ("host" in m.group(2)) != bool(m.group(1))
    if take(r"\bip daddr \S+"):
        res.uncertain.append("ip daddr")
    verdict = None
    if m := take(r"\b(accept|drop|reject(?: with [\w-]+(?: type [\w-]+)?)?|return)\s*$"):
        verdict = m.group(1).split()[0]
    elif m := take(r"\b(jump|goto) (\S+)\s*$"):
        verdict = f"jump {m.group(2)}"
    leftover = text.strip()
    if leftover:
        res.uncertain.append(leftover[:60])
    if matches and specific:
        if verdict == "accept":
            res.allow_listed = True
        return False, verdict
    return matches, verdict


def _nft_chain(ch: _NftChain, chains: dict, port: int, res: _Result, depth: int = 0) -> str | None:
    if depth > 20:
        res.uncertain.append(tr("глубина переходов", "chain jump depth exceeded"))
        return None
    for rule in ch.rules:
        hit, verdict = _nft_rule(rule, port, res)
        if not hit or verdict is None:
            continue
        if verdict in ("accept", "drop", "return"):
            return verdict
        if verdict == "reject":
            return "drop"
        if verdict.startswith("jump "):
            sub = chains.get((ch.family, ch.table, verdict.split()[1]))
            if sub is None:
                res.uncertain.append(verdict)
                continue
            got = _nft_chain(sub, chains, port, res, depth + 1)
            if got in ("accept", "drop"):
                return got
    return None


def nft_verdict(text: str, port: int) -> tuple[Verdict, list[str]]:
    chains = parse_nft(text)
    bases = [c for c in chains.values() if c.hook == "input" and c.family in ("ip", "inet")]
    if not bases:
        return "open", []  # nftables present, nothing filters input: everything is accepted
    res = _Result()
    final = "accept"
    for base in bases:  # a packet must pass every base chain on the hook
        action = _nft_chain(base, chains, port, res)
        if action in (None, "return"):
            action = base.policy
        if action == "drop":
            final = "drop"
    return _verdict(final, res)


def verdict(firewall_text: str, port: int) -> tuple[Verdict, list[str]]:
    """Dispatch on the collector's ``firewall`` section (nft output or iptables-save)."""
    if re.search(r"^\*filter\b|^:INPUT ", firewall_text, re.M):
        return iptables_verdict(firewall_text, port)
    if re.search(r"^table ", firewall_text, re.M) or not firewall_text.strip():
        return nft_verdict(firewall_text, port)
    return "unknown", [tr("формат вывода firewall не распознан", "unrecognized firewall output format")]
