"""Single source of truth for TorVeil's nftables ruleset.

Both the unprivileged :class:`torveil.tunnel.TunnelManager` and the root
helper :mod:`torveil.tunnelctl` import this module, so the ruleset can never
drift between the two code paths.

Design notes (learned the hard way, all of these are load-bearing)
-------------------------------------------------------------------
1. ``redirect to :PORT`` is only legal *after* a transport-protocol match.
   ``ip daddr 10.192.0.0/10 redirect to :9040`` is a syntax error
   ("transport protocol mapping is only valid after transport protocol
   match"), so every redirect is prefixed with ``meta l4proto``.
2. Tor runs as *the same user* as the rest of the session, therefore a
   ``meta skuid <uid>`` exemption would exempt everything.  We exempt Tor's
   own sockets by cgroup v2 membership instead (Tor is launched inside the
   ``torveil-tor.scope`` systemd user scope).
3. The ``.onion`` automap range (10.192.0.0/10) sits *inside* 10.0.0.0/8, so
   its redirect must be evaluated **before** the RFC1918 exemption.
4. Tor's ``DNSPort`` is UDP-only.  Redirecting TCP/53 to it breaks DNS, so
   TCP/53 falls through to the TransPort, where Tor resolves the name at the
   exit node.
5. Never exempt "Tor's ports" by port number in the forwarded direction —
   that would be a trivial leak (any outbound TCP to :9040 would escape the
   tunnel).  Loopback is already exempt as a whole.
6. IPv6 cannot be routed through Tor's IPv4 TransPort, so with the tunnel on
   we *drop* outbound IPv6 (except loopback and link-local) instead of
   silently leaking it.
7. The optional strict/kill-switch chain must repeat the cgroup exemption,
   otherwise it drops Tor's own upstream traffic and the tunnel deadlocks.
8. Tor carries TCP only.  Non-DNS **UDP** (QUIC/HTTP3, WireGuard, games) is
   therefore *dropped* (`block_udp`) rather than allowed to escape with the
   real IP — this is what makes it a true full tunnel, not a TCP-only one.
   DNS was already redirected to loopback in `nat_output`, so it passes.
"""

from __future__ import annotations

TABLE = "torveil"

# RFC1918 + link-local + multicast + broadcast: reachable directly.
LAN_NETS = ("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,\n"
            "                    169.254.0.0/16, 224.0.0.0/4, 255.255.255.255")


def cgroup_level(path: str) -> int:
    """Number of path components, i.e. the ``level`` nft expects."""
    return len([p for p in path.split("/") if p])


def exempt_rule(cgroup: str = "", uid: int | None = None,
                indent: str = "        ") -> str:
    """Loop-prevention rule: never send Tor's own packets back into Tor.

    The **only** safe form for a same-user daemon is the cgroup match.  A uid
    match would exempt the whole user (i.e. the entire session) and silently
    disable the tunnel, so it is deliberately not produced here.  Callers that
    have no cgroup must fail closed before reaching this point.
    """
    if not cgroup:
        return ""
    return (f'{indent}socket cgroupv2 level {cgroup_level(cgroup)} '
            f'"{cgroup}" return\n')


def build_rules(*, trans_port: int, dns_port: int, cgroup: str = "",
                virtual_net: str = "10.192.0.0/10",
                uid: int | None = None,
                kill_switch: bool = False) -> str:
    """Return a complete ``nft -f`` script for the transparent tunnel."""
    exempt = exempt_rule(cgroup, uid)
    strict_exempt = exempt_rule(cgroup, uid, indent="        ")

    strict = ""
    if kill_switch:
        strict = f"""
    chain strict_filter {{
        type filter hook output priority 10; policy accept;
        # loopback & friends are always fine
        oif "lo" return
        ip daddr 127.0.0.0/8 return
        ip6 daddr ::1 return
        # Tor's own upstream connections must survive (cgroup v2 match)
{strict_exempt}        # the transparent/redirect ports are local only
        tcp dport {{ {trans_port}, {dns_port} }} ip daddr {{ 127.0.0.0/8 }} return
        drop
    }}"""

    return f"""# TorVeil transparent tunnel — generated, do not edit.
table inet {TABLE} {{
    chain nat_output {{
        type nat hook output priority -100; policy accept;

        # 1. loop prevention: Tor's own sockets never re-enter Tor
{exempt}
        # 2. DNS *first*: UDP/53 -> Tor's resolver.  This must precede both
        #    the RFC1918 and the loopback exemptions, otherwise the local
        #    router (or systemd-resolved's stub) answers directly and every
        #    hostname lookup leaks outside Tor.
        #    IPv4 only: Tor's DNSPort is bound to 127.0.0.1 and cannot answer
        #    an IPv6 packet, so redirecting IPv6 here would silently black-
        #    hole every AAAA lookup.  IPv6 is dropped by block_ipv6 instead.
        meta nfproto ipv4 meta l4proto udp udp dport 53 redirect to :{dns_port}

        # 3. .onion / automapped virtual addresses -> Tor (must precede the
        #    RFC1918 exemption, since the virtual net lives inside 10/8)
        meta nfproto ipv4 meta l4proto tcp ip daddr {virtual_net} redirect to :{trans_port}

        # 4. never touch loopback
        oif "lo" return
        ip daddr 127.0.0.0/8 return
        ip6 daddr ::1 return

        # 5. keep the local network directly reachable (DNS already handled)
        ip daddr {{ {LAN_NETS} }} return

        # 6. everything else TCP -> Tor TransPort (TCP/53 included: Tor
        #    performs the DNS lookup at the exit node).  IPv4 only — see above.
        meta nfproto ipv4 meta l4proto tcp redirect to :{trans_port}
    }}

    chain block_ipv6 {{
        type filter hook output priority -50; policy accept;
        meta nfproto != ipv6 return
        oif "lo" return
        ip6 daddr {{ ::1, fe80::/10, ff00::/8 }} return
{strict_exempt}        # Tor's Transport is IPv4-only: drop the rest instead of leaking
        drop
    }}

    chain block_udp {{
        # Tor cannot carry UDP (except its own resolver, which nat_output has
        # already redirected to 127.0.0.1:<dns>).  Anything else — QUIC/HTTP3,
        # WireGuard, game traffic — must **fail closed** instead of escaping
        # directly with your real IP.  This is what makes it a real full
        # tunnel rather than a TCP-only proxy.  Priority -50 runs after nat,
        # so the redirected DNS is already loopback and passes below.
        type filter hook output priority -50; policy accept;
        meta nfproto != ipv4 return
        meta l4proto != udp return
        oif "lo" return
        ip daddr 127.0.0.0/8 return
        # keep the local network reachable (DHCP renew, mDNS, …)
        ip daddr {{ {LAN_NETS} }} return
{strict_exempt}        drop
    }}{strict}
}}
"""