"""Conservative native TUN routing, with only session-scoped owned resources."""

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

from psiphon import config
from psiphon.supervisor import run


def active_route() -> dict[str, Any]:
    routes = json.loads(run(["ip", "-j", "-4", "route", "get", config.ROUTE_PROBE_IP]))
    if not routes or "dev" not in routes[0]:
        raise RuntimeError("No usable IPv4 route")
    return routes[0]


def strip_jsonc(text: str) -> str:
    """Remove // comments outside strings; JSONC is the KπX config standard."""
    lines = []
    for line in text.splitlines():
        out = []
        quoted = False
        escaped = False
        index = 0
        while index < len(line):
            char = line[index]
            if escaped:
                out.append(char)
                escaped = False
            elif char == "\\" and quoted:
                out.append(char)
                escaped = True
            elif char == '"':
                quoted = not quoted
                out.append(char)
            elif not quoted and char == "/" and line[index : index + 2] == "//":
                break
            else:
                out.append(char)
            index += 1
        lines.append("".join(out))
    return "\n".join(lines)


SELECTOR_KEYS = ("dst", "iface")
SKIP_PRIORITY = int(config.TUN_PRIORITY) + 1  # just past the owned catch-all


def parse_dst(raw: str) -> tuple[list[str], bool]:
    """'*' = all families; '!100.*' = bypass; globs and CIDR, v4 and v6."""
    negate = raw.startswith("!")
    value = raw.lstrip("!")
    if not value:
        raise ValueError(f"Invalid destination pattern: {raw}")
    if value == "*":
        return ["0.0.0.0/0", "::/0"], negate
    if "/" in value or ":" in value:
        return [str(ipaddress.ip_network(value, strict=False))], negate
    octets = value.split(".")
    fixed = 0
    for index, part in enumerate(octets):
        token = part.rstrip("*")
        if token and (not token.isdigit() or int(token) > 255):
            raise ValueError(f"Invalid destination pattern: {raw}")
        if token:
            fixed += 1
        if part.endswith("*") or index == 3:
            break
    while len(octets) < 4:
        octets.append("0")
    normalized = ".".join(part.rstrip("*") or "0" for part in octets[:4])
    return [
        str(ipaddress.ip_network(f"{normalized}/{8 * fixed}", strict=False))
    ], negate


def interface_prefixes(name: str) -> list[str]:
    """Resolve a device to its kernel routes/addresses; no tool-specific names."""
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name):
        raise ValueError(f"Invalid interface name: {name}")
    prefixes: set[str] = set()
    for family in ("-4", "-6"):
        for route in json.loads(
            run(["ip", "-j", family, "route", "show", "table", "all", "dev", name])
        ):
            dst = route.get("dst")
            if not dst or dst == "default":
                continue
            network = ipaddress.ip_network(dst, strict=False)
            if network.prefixlen:
                prefixes.add(str(network))
        for address in json.loads(
            run(["ip", "-j", family, "addr", "show", "dev", name])
        ):
            cidr = address.get("address")
            if cidr:
                prefixes.add(str(ipaddress.ip_network(cidr, strict=False)))
    return sorted(prefixes)


def load_policy() -> dict[str, Any]:
    """Read { rules: [{ dst | iface }] }; order is the only precedence, last wins."""
    path = (
        config.ROUTING_FILE if config.ROUTING_FILE.exists() else config.DEFAULT_ROUTING
    )
    payload = json.loads(strip_jsonc(path.read_text()))
    if not isinstance(payload, dict) or set(payload) != {"rules"}:
        raise ValueError(f"Routing policy must contain only 'rules' in {path}")
    rules = payload["rules"]
    if not isinstance(rules, list):
        raise TypeError("'rules' must be a list")
    for rule in rules:
        if not isinstance(rule, dict) or len(rule) != 1:
            raise ValueError("Every rule must contain exactly one selector")
        key, value = next(iter(rule.items()))
        if key not in SELECTOR_KEYS or not isinstance(value, str) or not value:
            raise ValueError(f"Unsupported selector: {key}")
        if key == "dst":
            parse_dst(value)
        else:
            raw = value.lstrip("!")
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", raw):
                raise ValueError(f"Invalid interface name: {value}")
    return payload


def policy_commands(policy: dict[str, Any]) -> list[tuple[list[str], list[str]]]:
    """Compile ordered rules: later JSON entries get lower pref and win.

    Handled destinations go into the owned tunnel table. Bypassed destinations
    use `goto` over the owned catch-all, so every other tool's rule (tables,
    interfaces, ranges) keeps working without this code knowing it exists.
    """
    commands: list[tuple[list[str], list[str]]] = []
    if policy["rules"]:
        # goto needs an existing rule at its target priority: without this
        # anchor the jump is [unresolved] and skipped. suppress_prefixlength 0
        # ignores the uplink default, then lets the kernel continue to other
        # tools' rules (Tailscale, Docker, ...) — fully tool-agnostic.
        for family in ("-4", "-6"):
            anchor = [
                "ip",
                family,
                "rule",
                "add",
                "priority",
                str(SKIP_PRIORITY),
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]
            undo = [
                "ip",
                family,
                "rule",
                "del",
                "priority",
                str(SKIP_PRIORITY),
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]
            commands.append((anchor, undo))
    for index, rule in enumerate(policy["rules"]):
        pref = int(config.POLICY_BASE) - index
        if pref <= 0:
            raise ValueError("Too many rules for the reserved priority window")
        key, raw = next(iter(rule.items()))
        negate = raw.startswith("!")
        if key == "dst":
            prefixes, negate = parse_dst(raw)
        else:
            prefixes = interface_prefixes(raw.lstrip("!"))
        action = (
            ["goto", str(SKIP_PRIORITY)] if negate else ["lookup", config.ROUTE_TABLE]
        )
        for prefix in prefixes:
            family = "-4" if ":" not in prefix else "-6"
            selector = ["to", prefix]
            add = [
                "ip",
                family,
                "rule",
                "add",
                "priority",
                str(pref),
                *selector,
                *action,
            ]
            undo = [
                "ip",
                family,
                "rule",
                "del",
                "priority",
                str(pref),
                *selector,
                *action,
            ]
            commands.append((add, undo))
    return commands


def table_routes(family: str) -> list[dict]:
    # Query by numeric ID directly: an rt_tables alias must not hide occupancy.
    result = subprocess.run(
        ["ip", "-j", family, "route", "show", "table", config.ROUTE_TABLE],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if result.returncode:
        if "FIB table does not exist" in result.stderr:
            return []
        raise RuntimeError(f"Cannot inspect reserved table: {result.stderr.strip()}")
    return json.loads(result.stdout)


def preflight(interface: str | None = None) -> str:
    for tool in ("ip", "resolvectl", "sysctl"):
        if not shutil.which(tool):
            raise RuntimeError(f"Required tool missing: {tool}")
    if not Path("/dev/net/tun").exists():
        raise RuntimeError("/dev/net/tun is missing")
    if Path("/etc/resolv.conf").resolve() != Path(
        "/run/systemd/resolve/stub-resolv.conf"
    ):
        raise RuntimeError(
            "Native DNS requires the systemd-resolved stub; refusing to rewrite resolv.conf"
        )
    # Specific global domains remain intact. Their resolver traffic follows the
    # TUN policy too; private names may be unavailable during the session.
    uplink = interface or str(active_route()["dev"])
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", uplink) or uplink in (
        "lo",
        config.TUN_NAME,
    ):
        raise ValueError("Invalid bypass interface")
    links = json.loads(run(["ip", "-j", "link", "show"]))
    names = {link["ifname"] for link in links}
    if uplink not in names or config.TUN_NAME in names:
        raise RuntimeError("Bypass interface missing or reserved TUN already exists")
    for family in ("-4", "-6"):
        rules = json.loads(run(["ip", "-j", family, "rule", "show"]))

        def conflicting(rule: dict) -> bool:
            priority = int(rule.get("priority", 0))
            owned = (
                priority in (int(config.BYPASS_PRIORITY), int(config.TUN_PRIORITY))
                or config.POLICY_MIN <= priority <= config.POLICY_BASE
            )
            return 0 < priority <= int(config.TUN_PRIORITY) and not owned

        if any(conflicting(rule) for rule in rules):
            raise RuntimeError(
                "Conflicting early policy rules; refusing to bypass them"
            )
        if table_routes(family):
            raise RuntimeError("Reserved policy routing table already occupied")
    return uplink


def check_user_binding(interface: str) -> None:
    """Local socket-only capability check; no connection or packet is sent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_BINDTODEVICE, (interface + "\0").encode()
            )
    except OSError as exc:
        raise RuntimeError(
            "Caller cannot bind a fresh transport socket to the uplink; refusing a root engine fallback"
        ) from exc


def connected_bridge_routes() -> list[dict]:
    """Keep directly-connected container/VM bridges local, not RFC1918 at large.

    Only existing unicast scope-link IPv4 routes on actual Linux bridges qualify.
    Never copy a default route, gateway, physical uplink or arbitrary policy table.
    """
    links = json.loads(run(["ip", "-j", "-d", "link", "show"]))
    bridges = {
        link["ifname"]
        for link in links
        if link.get("linkinfo", {}).get("info_kind") == "bridge"
    }
    routes = json.loads(
        run(["ip", "-j", "-4", "route", "show", "table", "main", "scope", "link"])
    )
    selected = []
    for route in routes:
        if (
            route.get("dev") not in bridges
            or route.get("gateway")
            or route.get("type", "unicast") != "unicast"
            # iproute2 omits "scope" in JSON when the scope=link filter is used.
            or route.get("scope", "link") != "link"
        ):
            continue
        network = ipaddress.ip_network(route.get("dst", "0.0.0.0/0"), strict=False)
        if network.version == 4 and network.prefixlen:
            selected.append({"dst": str(network), "dev": route["dev"]})
    return selected


def configure(
    owner, uplink: str, uid: int | None = None, policy: dict | None = None
) -> None:
    policy_rules = policy.get("rules", []) if policy else []
    tun = config.TUN_NAME
    owner.apply(
        [
            "ip",
            "tuntap",
            "add",
            "dev",
            tun,
            "mode",
            "tun",
            "user",
            str(os.getuid() if uid is None else uid),
        ],
        ["ip", "tuntap", "del", "dev", tun, "mode", "tun"],
    )
    owner.apply(
        ["ip", "address", "add", config.TUN_ADDRESS, "dev", tun],
        ["ip", "address", "del", config.TUN_ADDRESS, "dev", tun],
    )
    owner.apply(
        ["ip", "link", "set", "dev", tun, "mtu", str(config.TUN_MTU), "up"],
        ["ip", "link", "set", "dev", tun, "down"],
    )
    # Loose reverse-path validation on only these links, never a global sysctl.
    for interface in (uplink, tun):
        old = Path(f"/proc/sys/net/ipv4/conf/{interface}/rp_filter").read_text().strip()
        key = f"net/ipv4/conf/{interface}/rp_filter"
        owner.apply(["sysctl", "-w", f"{key}=2"], ["sysctl", "-w", f"{key}={old}"])
    for family in ("-4", "-6"):
        route = (
            ["default", "dev", tun] if family == "-4" else ["unreachable", "default"]
        )
        owner.apply(
            ["ip", family, "route", "add", *route, "table", config.ROUTE_TABLE],
            ["ip", family, "route", "del", *route, "table", config.ROUTE_TABLE],
        )
        if family == "-4":
            for local in connected_bridge_routes():
                direct = [
                    local["dst"],
                    "dev",
                    local["dev"],
                    "scope",
                    "link",
                    "table",
                    config.ROUTE_TABLE,
                ]
                owner.apply(
                    ["ip", "-4", "route", "add", *direct],
                    ["ip", "-4", "route", "del", *direct],
                )
        # Explicitly uplink-bound IPv4 sockets bypass (required by ConsoleClient).
        # IPv6 is blocked for all nonlocal traffic for this session.
        if family == "-4":
            bypass = [
                "priority",
                config.BYPASS_PRIORITY,
                "oif",
                uplink,
                "lookup",
                "main",
            ]
            owner.apply(
                ["ip", family, "rule", "add", *bypass],
                ["ip", family, "rule", "del", *bypass],
            )
        # With a declared policy, IPv4 traffic not handled by an explicit rule
        # must bypass the tunnel. goto lands just past this catch-all, where any
        # other tool's rules and the main table decide. IPv6 stays unreachable.
        action = (
            ["goto", str(SKIP_PRIORITY)]
            if family == "-4" and policy_rules
            else ["lookup", config.ROUTE_TABLE]
        )
        rule = ["priority", config.TUN_PRIORITY, *action]
        owner.apply(
            ["ip", family, "rule", "add", *rule], ["ip", family, "rule", "del", *rule]
        )
    # Ordered user policy: every entry is applied with an exact inverse, so a
    # Ctrl-C / supervisor pipe EOF removes all of it during rollback.
    for add, undo in policy_commands({"rules": policy_rules}):
        owner.apply(add, undo)
    # Temporarily suppress other links' routing/search domains so ~. is exclusive.
    # Existing private names are deliberately sent through the VPN during use.
    domains = run(["resolvectl", "domain"])
    for line in domains.splitlines():
        match = re.fullmatch(r"Link (\d+) \([^)]*\):\s*(.*)", line.strip())
        if match and match[2].strip():
            link, original = match[1], match[2].split()
            owner.apply(
                ["resolvectl", "domain", link, ""],
                ["resolvectl", "domain", link, *original],
            )
    # Revert precedes restoring other links and deleting the owned TUN.
    owner.apply(
        ["resolvectl", "dns", tun, config.TRANSPARENT_DNS],
        ["resolvectl", "revert", tun],
    )
    owner.apply(["resolvectl", "domain", tun, "~."], ["resolvectl", "revert", tun])
    owner.apply(
        ["resolvectl", "default-route", tun, "yes"], ["resolvectl", "revert", tun]
    )


def verify_route() -> None:
    if active_route().get("dev") != config.TUN_NAME:
        raise RuntimeError("IPv4 route is not the owned TUN; refusing CONNECTED")
