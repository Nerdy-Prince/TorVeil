# TorVeil — Implementation-Ready Technical Reference for Tor Transparent Proxying on Linux

> Audience: engineers writing production code for a Linux desktop app that routes traffic through Tor in **Mode A** (application/system SOCKS5 + HTTP CONNECT proxy) and **Mode B** (full system-wide transparent tunnel).
> Environment verified on: Ubuntu 26.04 ("resolute"), kernel 7.0.0-48-generic, nftables 1.1.6, iptables 1.8.11, cgroup v2 (`cgroup2fs`), Tor 0.4.9.x / Tor Expert Bundle 16.0.4 (tor 0.4.9.x).
> Every torrc option, nft/iptables rule and control-protocol command below is taken from authoritative sources (Tor `tor.1` man source, Tor control-spec, nftables man page/source, kernel `nft_socket.c`), each of which is cited inline.

---

## 0. Executive summary / architecture

| | Mode A — App/System proxy | Mode B — Transparent tunnel |
|---|---|---|
| Tor listeners | `SocksPort 9050`, `HTTPTunnelPort 8118` (optional), `ControlPort 9051` | + `TransPort 9040`, `DNSPort 5353` |
| Who is proxied | Apps that honour `ALL_PROXY`/`http_proxy` env or that are explicitly pointed at 9050/8118 | Every process, selected either by UID/GID or by **cgroup v2** (systemd scope) |
| Kernel involvement | none (userspace SOCKS/HTTP CONNECT) | `nat OUTPUT` REDIRECT (+ optional `filter OUTPUT` kill-switch), DNSPort for DNS |
| DNS leak risk | High unless the app resolves remotely (use `socks5h` / `rdns true`) | Low if `udp/tcp dport 53 → DNSPort` is enforced |
| Reversibility | trivial (stop the proxy) | needs rule self-revert / watchdog (Sec. 3) |

The **two hard problems** in Mode B are (1) loop prevention — Tor must be able to reach the outside world unfiltered — and (2) fail-safe reversion so a crash never leaves the machine with no network. Sections 1–3 solve these with exact syntax.

A single recommended architecture: a **separate nftables table** named after the app (e.g. `table ip torveil`), loaded atomically with `nft -f`, with an **independent teardown script** and a **`systemd` watchdog** so that the mode-2 state is always revertible. Prefer nftables over iptables (Ubuntu 26.04 ships `iptables` as the `nf_tables` shim anyway — `iptables v1.8.11 (nf_tables)`).

---

## 1. Tor daemon configuration (torrc)

### 1.1 The exact option semantics (from the official `tor.1.txt` source)

**`TransPort`** — *"Open this port to listen for transparent proxy connections. Set this to 0 if you don't want to allow transparent proxy connections. Set the port to `auto` to have Tor pick a port for you. This directive can be specified multiple times to bind to multiple addresses/ports. … TransPort requires OS support for transparent proxies, such as BSDs' pf or Linux's IPTables. If you're planning to use Tor as a transparent proxy for a network, you'll want to examine and change VirtualAddrNetwork from the default setting. (Default: 0)"*

**`TransProxyType`** — *"`TransProxyType` may only be enabled when there is transparent proxy listener enabled. Set this to `TPROXY` if you wish to be able to use the TPROXY Linux module to transparently proxy connections that are configured using the TransPort option. … Set this to `default`, or leave it unconfigured, to use regular IPTables on Linux, or to use pf `rdr-to` rules on *BSD systems. (Default: \"default\")"*
Accepted values (confirmed in `src/app/config/config.c`): `default`, `pf-divert` (OpenBSD/Darwin only), `tproxy` (Linux only), `ipfw` (FreeBSD/Darwin only). Case-insensitive.

> **Crucial distinction.** With the **default** TransProxyType you use `nat`-table **REDIRECT** rules, and the *destination address is rewritten* to `127.0.0.1:9040`. Tor then reads the original destination via `SO_ORIGINAL_DST`. With **`TPROXY`**, the packet header is *not* modified; you use `filter`-table `mangle`-priority chains with the `tproxy to :9040` statement and a policy-routing rule (`ip rule add fwmark …`). TPROXY lets you preserve the original source address and works in the `prerouting` hook for forwarded/containers. **For a single desktop, the default REDIRECT approach is simpler and is what every tool in Sec. 4 uses.** This report gives both; you do not need both.

**`DNSPort`** — *"If non-zero, open this port to listen for UDP DNS requests, and resolve them anonymously. This port only handles A, AAAA, and PTR requests---it doesn't handle arbitrary DNS request types. … This directive can be specified multiple times. (Default: 0)"*
⚠️ **`DNSPort` is UDP-only.** Do not add a TCP 53 REDIRECT to it (a common bug). For TCP DNS, either let it fall through to TransPort (Tor will still resolve at the exit) or point `resolv.conf` at 127.0.0.1 and rely on the resolver's UDP path.

**`VirtualAddrNetworkIPv4`** — *"When Tor needs to assign a virtual (unused) address because of a MAPADDRESS command from the controller or the AutomapHostsOnResolve feature, Tor picks an unassigned address from this range. (Default: 127.192.0.0/10 …) … For local use, no change to the default VirtualAddrNetwork setting is needed."*
Default `127.192.0.0/10`; AnonSurf uses `10.192.0.0/10`. The range **must not** overlap your LAN. Note: with default `127.192.0.0/10` the automapped addresses already route to loopback, which is convenient.

**`AutomapHostsOnResolve`** — *"When enabled, and we get a request to resolve an address that ends with one of the suffixes in AutomapHostsSuffixes, we map an unused virtual address to that address, and return the new virtual address. This is handy for making \".onion\" addresses work with applications that resolve an address and then connect to it. (Default: 0)"*
**`AutomapHostsSuffixes`** — *"A comma-separated list of suffixes to use with AutomapHostsOnResolve. The \".\" suffix is equivalent to \"all addresses.\" (Default: `.exit,.onion`)."*

**`SocksPort`** — default `9050`. *"NOTE: Although this option allows you to specify an IP address other than localhost, you should do so only with extreme caution. The SOCKS protocol is unencrypted and (as we use it) unauthenticated…"* Isolation flags available: `IsolateClientAddr` (on by default), `IsolateSOCKSAuth` (on by default), `IsolateClientProtocol`, `IsolateDestPort`, `IsolateDestAddr`.

**`ControlPort`** — *"If set, Tor will accept connections on this port … unless you also specify one or more of HashedControlPassword or CookieAuthentication, setting this option will cause Tor to allow any process on the local host to control it. … This option is required for many Tor controllers; most use the value of 9051."* Also supports `unix:` paths and `auto`. Flags: `GroupWritable`, `WorldWritable`, `RelaxDirModeCheck`.

**`CookieAuthentication`** — *"If set to 1, allow connections on the control port when the connecting process knows the contents of a file named \"control_auth_cookie\", which Tor will create in its data directory. … (Default: 0)"* Companion: **`CookieAuthFile Path`** overrides the cookie location; **`CookieAuthFileGroupReadable 0|1`**.

**`HashedControlPassword`** — *"Allow connections on the control port if they present the password whose one-way hash is hashed_password."* Generate with `tor --hash-password "secret"`. (In Tor 0.4.x the `tor-gencert`/password hashing is also available via `tor --hash-password`.)

**`ClientOnly 1`** — *"If set to 1, Tor will not run as a relay or serve directory requests, even if the ORPort, ExtORPort, or DirPort options are set. … The current behavior is simply that Tor is a client unless ORPort, ExtORPort, or DirPort are configured. (Default: 0)."* Belt-and-braces for a client-only app.

**`ExcludeExitNodes`** — *"A list of identity fingerprints, country codes, and address patterns of nodes to never use when picking an exit node… This option can appear multiple times: the values from multiple lines are spliced together."*
**`StrictNodes`** — *"If StrictNodes is set to 1, Tor will treat solely the ExcludeNodes option as a requirement to follow for all the circuits you generate, even if doing so will break functionality for you (StrictNodes does not apply to ExcludeExitNodes, ExitNodes, MiddleNodes, or MapAddress). … (Default: 0)"*
⚠️ **Gotcha: `StrictNodes` does NOT apply to `ExcludeExitNodes`.** If you *must* hard-exclude certain exits, you must use `ExcludeNodes` + `StrictNodes 1`, not `ExcludeExitNodes`. If you use `ExcludeExitNodes`, Tor will still fall back to an excluded exit when necessary.

**`MaxCircuitDirtiness NUM`** — *"Feel free to reuse a circuit that was first used at most NUM seconds ago, but never attach a new stream to a circuit that is too old. (Default: 10 minutes)."*
**`NewCircuitPeriod NUM`** — *"Every NUM seconds consider whether to build a new circuit. (Default: 30 seconds)."*

Other useful ones: **`ClientRejectInternalAddresses 1`**, **`ClientDNSRejectInternalAddresses 1`**, **`TestSocks 1`**, **`AllowNonRFC953Hostnames 0`**, **`HardwareAccel 1`**, **`Sandbox 0|1`**, **`DataDirectory`** (Sec. 7).

### 1.2 Recommended torrc — client-only transparent proxy

This is a production-ready base. It mirrors what AnonSurf generates (verified from `ParrotSec/anonsurf` `internal/tor/assets/torrc.base`) plus modern hardening.

```conf
## ---------------------------------------------------------------------------
## TorVeil — client-only transparent-proxy torrc
## ---------------------------------------------------------------------------

# --- Client-only / circuit policy -----------------------------------------
ClientOnly 1
SocksPort 127.0.0.1:9050
SocksPort 127.0.0.1:9063 IsolateClientAddr IsolateSOCKSAuth OnionTrafficOnly
HTTPTunnelPort 127.0.0.1:8118          # optional: HTTP CONNECT proxy

# --- Transparent proxying --------------------------------------------------
VirtualAddrNetworkIPv4 10.192.0.0/10   # MUST NOT overlap your LAN
AutomapHostsOnResolve 1
AutomapHostsSuffixes .onion,.exit,.i2p
TransPort 127.0.0.1:9040 IsolateClientAddr IsolateSOCKSAuth IsolateClientProtocol IsolateDestPort IsolateDestAddr
DNSPort 127.0.0.1:5353                  # UDP only; bind to 53 only if nothing else uses it

# --- Control port (for circuit rotation / status) --------------------------
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFile /run/torveil/control_auth_cookie
CookieAuthFileGroupReadable 0
# Alternatively (pick ONE auth method, or both to allow either):
# HashedControlPassword 16:....   # produce with: tor --hash-password 'secret'

# --- DNS / internal-address safety -----------------------------------------
ClientDNSRejectInternalAddresses 1
ClientRejectInternalAddresses 1
TestSocks 1
AllowNonRFC953Hostnames 0

# --- Circuit timing ---------------------------------------------------------
NewCircuitPeriod 30
MaxCircuitDirtiness 600
MaxClientCircuitsPending 48
UseEntryGuards 1
EnforceDistinctSubnets 1

# --- Kill-switch for mandatory exits (see StrictNodes gotcha above) --------
# ExcludeNodes {ru},{cn}      # requires StrictNodes 1 to be enforced
# ExcludeExitNodes {ru},{cn}  # advisory only; Tor may override
# StrictNodes 1

# --- Logging & data ---------------------------------------------------------
Log notice file /var/log/torveil/notices.log
DataDirectory /var/lib/torveil
User torveil
HardwareAccel 1
```

> **Why `Isolate*` on TransPort?** Without isolation, every app's streams may share one circuit, which weakens per-app privacy. With them, streams from different destinations/ports don't share circuits. Cost: more circuits. Make it configurable in the UI ("strict isolation" vs "performance").
>
> **Why bind to `127.0.0.1`?** These ports must never be exposed on a non-loopback interface; a public SOCKS port is an open proxy. If Mode B's REDIRECT is in place, `127.0.0.1:9040` is reached anyway.

### 1.3 Mode A note (SOCKS5 / HTTP CONNECT)

- Userspace apps: set `ALL_PROXY=socks5h://127.0.0.1:9050` (the **`h`** is important — it makes the *name* resolve at the exit, avoiding a DNS leak). For HTTP: `http_proxy=http://127.0.0.1:8118`.
- Prefer `socks5h://` over `socks5://` everywhere. `socks5://` resolves locally → **DNS leak**.
- To force an app that does not read env vars: launch it with `torsocks <app>` (torsocks injects an `LD_PRELOAD` shim that intercepts `connect()`/`getaddrinfo()`). This is the userspace equivalent of Mode B for a single process and is the safest "proxy only these apps" method for non-graphical apps.

---

## 2. nftables / iptables rules for transparent Tor proxying

### 2.1 The canonical iptables rule set (you will see this everywhere)

This is the historical "TransparentProxy" rule set used by torghost, toriptables2, Nipe and AnonSurf. Verbatim from `SusmithKrishnan/torghost`:

```bash
TOR_UID=$(id -ur debian-tor)   # or your tor user
NON_TOR="192.168.1.0/24 192.168.0.0/24"
TRANS_PORT="9040"

iptables -F
iptables -t nat -F

# 1. Tor's own traffic must escape the NAT table
iptables -t nat -A OUTPUT -m owner --uid-owner $TOR_UID -j RETURN

# 2. DNS
iptables -t nat -A OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 5353

# 3. LAN must remain direct
for NET in $NON_TOR 127.0.0.0/9 127.128.0.0/10; do
  iptables -t nat -A OUTPUT -d $NET -j RETURN
done

# 4. Everything else TCP goes to TransPort
iptables -t nat -A OUTPUT -p tcp --syn -j REDIRECT --to-ports $TRANS_PORT

# 5. filter table kill-switch
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
for NET in $NON_TOR 127.0.0.0/8; do
  iptables -A OUTPUT -d $NET -j ACCEPT
done
iptables -A OUTPUT -m owner --uid-owner $TOR_UID -j ACCEPT
iptables -A OUTPUT -j REJECT
```

Its known problems (see Sec. 4): (a) `-j REJECT` (not DROP) leaks via ICMP; (b) the `--syn` match means non-SYN packets of a connection opened *before* Tor started are handled by conntrack; (c) IPv6 is untouched; (d) no loop protection for the `nat` table besides uid-owner; (e) these are hand-flushed with `iptables -F`, destroying any other firewall the user had.

### 2.2 The canonical **nftables** rule set (recommended)

Key facts from `nft(8)`:
- The **`nat` chain type is only valid in families `ip, ip6, inet`** and hooks **`prerouting, input, output, postrouting`**. *"Only the first packet of a connection actually traverses this chain - its rules usually define details of the created conntrack entry (NAT statements for instance)."*
- These are the standard hook priorities: `dstnat = -100` (prerouting), `srcnat = 100` (postrouting). In the `output` hook of the `ip` family, NAT is at priority `-100` (same numeric slot).
- `redirect` *"only makes sense in prerouting and output chains of NAT type"* (nftables wiki, NAT page). For **locally generated** traffic you use the **`output` hook**.
- `redirect to <port>` is "a special case of DNAT where the destination is the current machine" — exactly what TransPort needs.

#### 2.2.1 Mode B, owner-based (uid/gid) — the torghost/AnonSurf equivalent in nft

```nft
#!/usr/sbin/nft -f
# /etc/torveil/torveil.nft  — owner-based transparent proxy

# ---------- NAT: send traffic into Tor ----------
table ip torveil_nat {
  chain output {
    type nat hook output priority -100; policy accept;

    # (0) Tor's own sockets must NOT be redirected (loop prevention)
    meta skuid "torveil" return

    # (1) donor: never touch loopback / LAN / multicast / link-local
    ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12,
               192.168.0.0/16, 169.254.0.0/16,
               224.0.0.0/4, 255.255.255.255/32 } return

    # (2) DNS: UDP 53 → DNSPort
    meta l4proto udp udp dport 53 redirect to :5353

    # (3) everything else TCP → TransPort
    meta l4proto tcp tcp dport != 9040 redirect to :9040

    # (4) optional: UDP (non-53) → TransPort is WRONG (Tor TransPort is TCP only);
    #     leave unhandled so the kill-switch drops it (see filter table).
  }
}

# ---------- filter: kill-switch + loop exemptions ----------
table ip torveil_filter {
  chain output {
    type filter hook output priority 0; policy drop;

    # permit the proxy's own traffic and its listeners
    meta skuid "torveil" accept
    oifname "lo" accept
    ip daddr 127.0.0.0/8 accept

    # permit LAN / link-local so local services keep working
    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept

    # permit the redirected traffic reaching Tor's listeners (already dst 127.0.0.1)
    tcp dport 9040 accept
    udp dport 5353 accept

    # established/related outbound
    ct state established,related accept

    # DHCP (dnsmasq / NetworkManager)
    udp sport 68 udp dport 67 accept
  }
}
```

> ⚠️ **Do NOT put a `policy drop` base chain in `filter output` unless you have also exempted everything Tor needs.** In particular, the `filter` chain must run at a priority *after* NAT has rewritten the destination (priority 0 > -100, so that's correct), and must accept `ct state established,related`.

#### 2.2.2 Mode B, cgroup v2-based — "proxy only these apps" (the important modern approach)

This is what makes TorVeil a *desktop* app rather than a `torify` wrapper: put the apps you want to anonymize into a **systemd scope/slice** (a cgroup v2 subtree), then match that cgroup in nftables. Everything else stays on the direct route.

**Precise nftables syntax** (from `nft(8)` "SOCKET EXPRESSION"):

```
socket { transparent | mark | wildcard }
socket cgroupv2 level NUM
```

with the man-page example:

```nft
# Count packets for cgroupv2 "user.slice" at level 1
table inet x {
  chain y {
    type filter hook input priority filter; policy accept;
    socket cgroupv2 level 1 "user.slice" counter
  }
}
```

So the concrete form for "only traffic from the `torveil` cgroup subtree" is:

```nft
meta mark set 0x…   # not needed
socket cgroupv2 level 4 "torveil.slice" return
```

**How `level` works (the critical gotcha).** From `nft(8)`:
> *"You can also use it to match on the socket cgroupv2 at a given ancestor level, e.g. if the socket belongs to cgroupv2 `a/b`, ancestor level 1 checks for a matching on cgroup `a` and ancestor level 2 checks for a matching on cgroup `b`."*

And from the kernel source (`net/netfilter/nft_socket.c`, function `nft_socket_cgroup_subtree_level()`):
> *"... obtains the level of the cgroup root, then `cgroup_ancestor(sock_cgroup_ptr(&sk->sk_cgrp_data), level)` is called with `level = level_user + root_level`."*

Consequences you must encode in your code:

1. **`level` is 1-based and counts ancestors from the cgroup mount root**, **not** from your slice. `socket cgroupv2 level N "name"` matches when the process's cgroup's **N-th ancestor** has basename `name`.
2. The kernel **adds the root cgroup level automatically**, so you specify the *logical* level. On systemd the root is `/sys/fs/cgroup`; a process in `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/torveil.scope` is matched by `level 5 "torveil.scope"` (levels: 1=`user.slice`, 2=`user-1000.slice`, 3=`user@1000.service`, 4=`app.slice`, 5=`torveil.scope`).
3. **You cannot match by full path** — only by the **single path component at a given level**. If two different branches both contain a component named `torveil.scope`, both match. Use a unique slice name (e.g. `torveil.slice`) to be safe.
4. The `nft` userland verifies the path exists at **rule-load time** — the error string in `libnftables` is `"cgroupv2 path fails: %s"`. **The cgroup/slice must already exist when you load the ruleset**, or `nft -f` fails. Create the slice first (or use `level` + component name for a pre-existing systemd slice such as `user.slice`).
5. `socket cgroupv2` only works in `ip`, `ip6`, `inet` families (`nft_socket.c` returns `-EOPNOTSUPP` otherwise), and the `nf_socket` kernel module must be present (`/lib/modules/$(uname -r)/kernel/net/netfilter/nft_socket.ko.zst` — present here).
6. `socket` lookup only finds an **established or non-zero-bound listening socket**; a packet without a matching socket **breaks** out of the rule (does not match). That's why cgroup matching is meaningful mainly in `output` (locally-generated) hooks, where a socket always exists.

**How to get the right cgroup path/level programmatically:**

```bash
# 1. Launch the target app in its own scope:
systemd-run --user --scope --unit=torveil-chrome \
  --slice=torveil.slice \
  /usr/bin/google-chrome

# 2. Find its cgroup:
cat /proc/$(pgrep -n chrome)/cgroup
#   0::/user.slice/user-1000.slice/user@1000.service/app.slice/torveil.slice/torveil-chrome.scope

# 3. The unique component is "torveil.slice" at ancestor level 4:
#    (1 user.slice) (2 user-1000.slice) (3 user@1000.service) (4 app.slice)
#    -> wait, torveil.slice is level 5 here:
#    1 user.slice, 2 user-1000.slice, 3 user@1000.service, 4 app.slice,
#    5 torveil.slice, 6 torveil-chrome.scope
#    So match level 5 "torveil.slice" (or level 6 "torveil-chrome.scope").
```

(Always verify empirically with `nft list ruleset` counters / `nft monitor` after loading — the level-to-name mapping depends on how systemd nests the slices, which can differ between a `--user` manager and a system manager.)

**Full cgroup-based Mode B ruleset:**

```nft
table ip torveil_cg_nat {
  chain output {
    type nat hook output priority -100; policy accept;

    # Tor itself is never redirected
    meta skuid "torveil" return

    # LAN / loopback / multicast stay direct
    ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12,
               192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4 } return

    # Only sockets belonging to the torveil.slice subtree get proxied
    socket cgroupv2 level 5 "torveil.slice" meta l4proto udp udp dport 53 redirect to :5353
    socket cgroupv2 level 5 "torveil.slice" meta l4proto tcp redirect to :9040
  }
}

table ip torveil_cg_filter {
  chain output {
    type filter hook output priority 0; policy accept;   # NOT drop — see note
    # (optional) kill-switch for the cgroup only:
    # socket cgroupv2 level 5 "torveil.slice" meta l4proto udp udp dport != 53 drop
    # socket cgroupv2 level 5 "torveil.slice" meta l4proto != tcp drop
  }
}
```

> **Note on combining `socket` with NAT.** In the `nat output` chain the packet still has its socket, so `socket cgroupv2` works. If a rule's `socket` lookup fails (e.g. kernel thread), the rule does **not** match and the packet falls through — which is exactly the desired "don't touch what we don't understand" behaviour.

### 2.3 Loop prevention — the complete checklist

A packet created by Tor must never be re-captured by the REDIRECT rules, or you get an infinite loop and Tor dies. The canonical exemptions:

1. **Exempt the Tor process by uid/gid**: `meta skuid "torveil" return` in `nat output` (nft) / `-m owner --uid-owner torveil -j RETURN` (iptables). This is the primary mechanism.
2. **Exempt loopback / `127.0.0.0/8`** (and `::1/128`): traffic to `127.0.0.1:9040` after REDIRECT is loopback; without an exemption some setups re-redirect it.
3. **Exempt the TransPort and DNSPort themselves**: `meta l4proto tcp tcp dport 9040 return` / `udp dport 5353 return` (before the capture rules). This protects a client explicitly connecting to the TransPort.
4. **Exempt your LAN ranges** so local devices and services remain reachable.
5. **Exempt multicast / broadcast / link-local** (`224.0.0.0/4`, `169.254.0.0/16`, `255.255.255.255`) — otherwise mDNS/SSDP/UPnP get swallowed.
6. **Do not send UDP (other than 53) into TransPort.** Tor's TransPort is TCP-only. A rule like AnonSurf's
   `iptables -t nat -A OUTPUT -p udp -j REDIRECT --to-ports 9040` is wrong: it makes QUIC/VoIP/WebRTC appear to work but they'll fail mysteriously (Tor drops the UDP). Either *drop* non-DNS UDP (kill-switch) or explicitly `return` it. The canonical torghost set correctly only redirects `udp --dport 53`.
7. **The `nat` table `OUTPUT` chain is the right place for locally-generated traffic**; `postrouting` is wrong for `redirect` (the man says redirect only makes sense in `prerouting`/`output`). For a *router* forwarding a network's traffic you'd use `prerouting` (dstnat) instead.

### 2.4 IPv6 handling

There are two acceptable strategies:

**(a) Block IPv6 entirely while in Mode B** (simplest, what AnonSurf does). Verified in `ParrotSec/anonsurf` `internal/ipv6/manager.go`: it writes `net.ipv6.conf.all.disable_ipv6=1` and `net.ipv6.conf.default.disable_ipv6=1` and *saves the previous per-interface values to `/run/anonsurf/ipv6.state`* so it can restore them.

```bash
sysctl -w net.ipv6.conf.all.disable_ipv6=1
sysctl -w net.ipv6.conf.default.disable_ipv6=1
```

**(b) Route IPv6 through Tor too.** Tor supports IPv6 (VirtualAddrNetworkIPv6 default `[FE80::]/10`), but REDIRECT for IPv6 requires the `ip6` family rules and is less well-trodden. If you don't explicitly want it, **blocking is the safer default** — the #1 reported leak in these tools is IPv6 traffic bypassing the IPv4-only rules.

Add an explicit `ip6` kill-switch as a belt-and-braces measure even if you use strategy (a):

```nft
table ip6 torveil_kill6 {
  chain output {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    meta skuid "torveil" accept          # if you later route v6 via Tor, put rules here
    ip6 daddr fe80::/10 accept           # link-local
    ip6 daddr fc00::/7 accept            # ULA / LAN
    ct state established,related accept
  }
}
```

> **DHCPv6 / SLAAC**: dropping all of `output` v6 can break IPv6 auto-config. That's fine while mode B is active, but must be reverted cleanly (Sec. 3).

### 2.4b UDP handling — fail closed

Tor's `TransPort` is **TCP-only**; it cannot carry UDP (its `DNSPort` is the one
exception, and Tor itself forwards the query over its own TCP circuits).  A
naïve ruleset that only redirects TCP therefore lets **all other UDP escape
directly** — QUIC/HTTP3 (which browsers use aggressively), WireGuard, DNS over
varies, game and VoIP traffic — leaking the real IP even though the app says
"Protected".

TorVeil therefore adds a `block_udp` chain that **drops** every outbound IPv4
UDP packet except:

* loopback (so Tor's already-redirected DNS to `127.0.0.1:<dns>` passes), and
* the local network (`10/8`, `172.16/12`, `192.168/16`, link-local, multicast)
  so DHCP renewal and mDNS keep working.

It runs at `priority -50` (after `nat_output`'s `-100`), so the DNS redirect has
already happened by the time it looks.  The chain is idempotent, lives in the
same `inet torveil` table, and is removed with the rest on Disconnect.  This is
what turns the tunnel from a *TCP proxy* into a genuine **full tunnel**: the
only traffic that leaves is TCP through Tor.


### 2.5 conntrack / state and chain placement

- Use `ct state established,related accept` in the **filter** chain so replies to allowed flows return. Do **not** try to do connection-state matching in the `nat` chain for the *first* packet — NAT only sees the first packet by definition (nft man: *"Only the first packet of a connection actually traverses this chain"*).
- Placement summary:
  - **`nat output priority -100`** (dstnat): perform REDIRECT to 9040/5353.
  - **`filter output priority 0`**: kill-switch / accept-break-drop decisions. This runs *after* NAT has rewritten the destination, so `tcp dport 9040` matches correctly.
  - **`ip6 filter output`**: IPv6 kill-switch.
  - If you use TPROXY (not default), the statement lives in **`filter prerouting priority mangle (-150)`** and requires `ip rule add fwmark 0x… lookup 100` + a routing table — more moving parts; avoid for a desktop unless you need forwarded traffic.
- `redirect` must not be used in `postrouting`. If you need SNAT/masquerade (e.g. an AP hotspot), that's a *different* chain (`nat postrouting priority 100`).
- **`notrack`** (nft wiki, NAT page): *"You have to disable connection tracking for modified packets… the use of a hook at or below priority raw is required."* Not needed for a standard REDIRECT setup, but relevant if you build a TPROXY variant.

### 2.6 DNS-leak prevention

Leaks happen through four channels: (1) local resolver uses UDP/53 to the router/ISP; (2) TCP/53 fallback; (3) DoH/DoT to a public resolver; (4) IPv6 DNS. Mitigations:

```nft
# 1+2: capture ALL port 53 to DNSPort (both UDP and TCP)
table ip torveil_dns {
  chain output {
    type nat hook output priority -100; policy accept;
    meta skuid "torveil" return
    meta l4proto { tcp, udp } th dport 53 redirect to :5353   # UDP is the one Tor answers
  }
}
```

But note DNSPort is **UDP-only**, so redirecting **TCP/53** to 5353 will fail. Two correct options:
- Redirect only **UDP/53** to DNSPort, and let **TCP/53** be captured by the TCP→TransPort rule (Tor will do the resolution at the exit for the stream). This is what AnonSurf's `natRules` does: it redirects `udp --dport 53` to DNSPort, and `tcp --syn` to TransPort (so TCP/53 goes to TransPort).
- **Or** drop TCP/53 entirely (`tcp dport 53 drop`) to force the app onto UDP/53→DNSPort.

**Kill-switch / no-leak filter rules:**

```nft
chain output {
  type filter hook output priority 0; policy drop;
  meta skuid "torveil" accept
  oifname "lo" accept
  ip daddr 127.0.0.0/8 accept
  ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept
  udp dport 67 accept                # DHCP
  tcp dport 9040 accept
  udp dport 5353 accept
  ct state established,related accept
  # anything else — including direct DNS to the ISP — is dropped
}
```

**DoH / DoT caveats (must be handled in the UI):**
- **DoH (HTTPS:443 to a public resolver, e.g. Cloudflare/Google)** looks like ordinary HTTPS to port 443. Your REDIRECT will send it through Tor, so it does **not leak** — but the resolver identity is visible to the exit. That's fine for privacy-from-ISP.
- **DoT (TCP/853)** likewise gets redirected to TransPort → goes through Tor. Fine.
- The real leak is when an app is **exempted** from the capture (owner/cgroup rule) but still uses DoH. Then DNS + everything bypasses Tor. Your filter kill-switch should therefore NOT have a broad "allow 443" exemption.
- **`resolv.conf`**: if you also run a local stub resolver (systemd-resolved on `127.0.0.53`), you must ensure `127.0.0.53:53` is itself redirected to DNSPort, or point `resolv.conf` at `127.0.0.1` directly. systemd-resolved is a common source of leaks because it caches and re-queries over the network. The simplest robust approach: set `resolv.conf` `nameserver 127.0.0.1` (with DNSPort bound to `127.0.0.1:53`), and back up the original (torghost saves `/etc/resolv.conf.bak`; AnonSurf has a dedicated `internal/dns` package).

### 2.7 Kill-switch semantics

- **Drop, never REJECT, when Tor is down.** `REJECT` emits an ICMP/ TCP-RST that (a) tells the local app immediately and (b) can itself be a fingerprint/leak. Every tool that uses `-j REJECT` (torghost, toriptables2, Nipe) has this smell. Use `drop`.
- Default policy should be `drop` on the `filter output` chain while Mode B is active, with explicit `accept`s for Tor + LAN + loopback.
- The NAT REDIRECT alone is **not** a kill-switch: if Tor dies, packets are redirected to `127.0.0.1:9040` where nothing listens → connection refused. That's *effectively* a drop for TCP, but it is not deterministic and doesn't cover UDP. Pair it with the `filter` `policy drop`.
- For a *tor-toggle* experience, the best semantics are: while "enabled", `filter output = drop` except through Tor; while "disabled", no rules at all (ruleset removed). There is no safe "half on" state.

---

## 3. Safety / fail-safe — never brick the user's network

The classic failure: the app crashes (or is killed) after installing `output policy drop` rules, leaving the machine with no internet and the user unable to reach the Internet to reinstall / bug-report. Every mature tool handles this; here is the full toolbox, with exact commands.

### 3.1 Keep the state **out of the main ruleset**

Never `nft flush ruleset`. Load your rules into a **dedicated table** so teardown is exactly `nft delete table …`:

```bash
nft -f /run/torveil/torveil.nft     # atomic load (single transaction)
# teardown:
nft delete table ip torveil_nat 2>/dev/null || true
nft delete table ip torveil_filter 2>/dev/null || true
nft delete table ip6 torveil_kill6 2>/dev/null || true
```

`nft -f` applies the whole file as **one atomic transaction** — either all rules land or none do. This is the single biggest advantage over `iptables -A` loops. (AnonSurf uses `iptables-save`/`iptables-restore` with a 0600 backup at `/run/anonsurf/iptables.rules` for the same reason.)

### 3.2 Back up & restore the user's pre-existing firewall

AnonSurf's pattern (verified source): `iptables-save > /run/anonsurf/iptables.rules` (mode 0600, dir 0700) before touching anything; on stop, `iptables-restore < backup` then delete the backup. The nft equivalent:

```bash
# save the pre-existing ruleset(s) once
nft list ruleset > /run/torveil/pre.ruleset   2>/dev/null
ip6tables-save  > /run/torveil/pre.ip6.v4     2>/dev/null || true
# restore:
nft -f /run/torveil/pre.ruleset
```

Caveat: `nft list ruleset` can't restore *all* state perfectly (counters, some objects), but for a desktop firewall it is adequate. Note whether the user uses `ufw`/`firewalld`/NetworkManager and prefer to *coexist* rather than clobber — put your rules in their own table and use higher-priority hooks only where needed.

### 3.3 Rule-level **timeout** via nftables sets (self-expiring state)

nftables **sets** can carry a `timeout`, and elements can be added with a timeout from the packet path (`flags dynamic`). This is the mechanism for "auto-expire the killer rule after N seconds unless refreshed":

```nft
table ip torveil_guard {
  set heartbeat {
    type ipv4_addr
    flags dynamic
    timeout 60s          # element is auto-removed 60s after last refresh
  }
  chain output {
    type filter hook output priority 0; policy accept;
    # a process must refresh this element every <60s or the switch flips
    ip saddr 127.0.0.1 add @heartbeat { ip saddr timeout 60s }
  }
}
```

From the nft man page: `timeout` — *"time an element stays in the set, mandatory if set is added to from the packet path."* And the nftables wiki (Sets): *"These commands create a table named filter and add a set named ports … where elements are deleted after 3 hours and 45 seconds of being added."*

**Important limitation:** nftables does **not** support a `timeout` on *rules* themselves (there is no "this rule expires in 30s"). You build self-expiry from a **dynamic set + timeout** and a rule that tests membership of that set. The standard idiom is:

```nft
# If the heartbeat element is absent, the fail-closed rule below cannot accept;
# when present, traffic is allowed through Tor.
socket cgroupv2 level 5 "torveil.slice" ip daddr @allowed accept
```

### 3.4 Watchdog (recommended primary mechanism)

A small daemon that:
1. Refreshes a "tor alive" mark (e.g. via the control port `GETINFO status/circuit-established`, Sec. 5) and
2. On Tor death, **removes the drop rules / switches to direct routing** (or keeps them, depending on user preference: "kill-switch on Tor failure" vs "revert to direct").

```bash
#!/bin/bash
# /usr/lib/torveil/watchdog.sh
set -e
CONTROL=127.0.0.1:9051
COOKIE=/run/torveil/control_auth_cookie
while true; do
  ok=$(printf 'AUTHENTICATE %s\r\nGETINFO status/circuit-established\r\nQUIT\r\n' \
        "$(xxd -p -c 64 "$COOKIE")" \
        | timeout 3 nc "$CONTROL_HOST" "$CONTROL_PORT" \
        | grep -c 'circuit-established=1' || true)
  if [ "$ok" != "1" ]; then
    # Tor is down. Either fail closed (keep drop) or fail open (delete rules):
    if [ "$TORVEIL_FAILSAFE" = "open" ]; then
      nft delete table ip torveil_filter 2>/dev/null || true
      nft delete table ip torveil_nat     2>/dev/null || true
    fi
    logger -t torveil "Tor down: failsafe=$TORVEIL_FAILSAFE"
  fi
  sleep 10
done
```

### 3.5 systemd transient units / `systemd-run`

Because Mode B depends on a cgroup for scope-based selection anyway, tie the *lifetime of the firewall* to the *lifetime of a unit*:

```bash
# Start Tor + rules as a transient service; rules are torn down when it stops.
systemd-run --unit=torveil-tor --collect \
  -p ExecStopPost='/usr/lib/torveil/teardown.sh' \
  /usr/bin/tor -f /etc/torveil/torrc
```

Better: a proper `torveil.service` with `ExecStopPost=` teardown, `KillMode=mixed`, and `Restart=on-failure`. `--collect` removes the unit on failure so a second start isn't blocked. Use an `app.slice`/`torveil.slice` slice so the cgroup path is stable and predictable (see Sec 2.2.2).

### 3.6 Compare the revert strategies

| Mechanism | Self-heals if app is SIGKILLed? | Complexity | Notes |
|---|---|---|---|
| Teardown script on clean exit | ❌ | low | Doesn't run on SIGKILL/power loss. |
| `systemd ExecStopPost=` | ❌ (SIGKILL by `systemctl kill` still runs it? No — only if the manager stops it) | low | Runs on normal stop and `systemctl`-initiated stop. Not on crash/power loss. |
| Watchdog daemon | ✅ (as long as it's running) | medium | The real answer. Must itself be supervised. |
| nftables set `timeout` + heartbeat | ✅ (rules fail closed/open automatically) | medium | Only for set-based gating, not whole-table removal. |
| `nft -f` with a separate table | n/a (a technique) | low | Makes removal trivial. |
| A second "safety" timer that removes the rules after N min unless refreshed | ✅ | medium | Combination of 3.4 + 3.3. |
| Boot-time cleanup (a oneshot at boot that deletes the tables) | ✅ (recovers after power loss) | low | **Essential.** Prevents a hard-crash from persisting across reboot. |

**Minimum viable fail-safe for TorVeil:** a dedicated table + a boot-time `torveil-cleanup.service` (`Before=network-pre.target`) that deletes the tables, **plus** a watchdog, **plus** `ExecStopPost` teardown. That covers crash, SIGKILL, and reboot.

### 3.7 Gateway mode — lifetime binding without root

Gateway mode exposes Tor's SOCKS/HTTP listeners (optionally on the LAN) but
takes **no** root. Firewall-based cleanup is therefore unavailable, so the
security property "the open port dies with the app" is enforced with a
**parent-death watcher** instead:

```python
# torveil/tor_manager.py — the wrapper Tor is actually exec'd under
WATCHER = """
import os, signal, subprocess, sys, threading, time
ppid = int(os.environ['TORVEIL_PARENT_PID'])
child = subprocess.Popen(sys.argv[1:])
# forward stop signals, then poll /proc/<app-pid>
"""
```

Why a watcher and *not* `prctl(PR_SET_PDEATHSIG)`:

- `PR_SET_PDEATHSIG` binds to the **creating thread**, not the process.
  Tor is launched from a worker thread, so setting the flag in a `preexec_fn`
  made the kernel signal Tor the instant the worker thread's tid vanished.
- In **tunnel** mode Tor is started through `systemd-run --user --scope`, so
  the direct parent is `systemd-run`, not the app — the flag never fired there.

The watcher runs *inside* the child, spawns the real Tor, forwards
SIGTERM/INT/HUP, and polls `os.path.exists('/proc/<app-pid>')` once a second.
When the app is gone (clean exit, crash, or SIGKILL) it terminates Tor, which
closes every listener. Verified:

```
$ kill -9 <app-pid>; sleep 2; kill -0 <tor-pid>  →  PLAIN_DIED / SCOPE_DIED
```

This is what makes LAN-exposed gateway ports safe to offer without root.

### 3.8 Crash-proof tunnel — the detached root supervisor

The in-app watchdog is not enough for the *transparent tunnel*. It runs as the
unprivileged app, so if the app is killed (crash, `SIGKILL`, logout, power
loss) the watchdog dies with it and the `inet torveil` table stays — leaving
the machine **completely black-holed**. Worse, the in-app watchdog could not
even revert by itself: reverting needs `nft delete table` as root, which would
raise a password prompt from a background thread.

TorVeil therefore applies the tunnel through a **supervising helper**:

```
pkexec python3 -c '…tunnelctl.main…' supervise \
    --app-pid <pid> --tor-pid <pid> --cgroup <cgroup> …
```

`supervise` (in `torveil/tunnelctl.py`, the only root code path) does three
things:

1. applies the ruleset atomically (`nft -f -`),
2. **double-forks** a detached monitor that is reparented to `init` and so
   survives the app's death,
3. that monitor polls once a second and, when *either* the app or Tor is gone,
   deletes the table and the state files.

It also **self-heals**: if the table vanishes while the app is still running —
e.g. a second VPN flushes nftables, or a `nft flush ruleset` — the monitor
re-applies it from the pre-built ruleset. Re-applying only ever touches
`inet torveil`.

Lifecycle guarantees, all verified by test:

| Event | Result |
|---|---|
| Clean Disconnect | app writes `tunnel_stop`; monitor sees it, removes table in ≤1 s, no password needed |
| App crash / `SIGKILL` | monitor sees the pid gone, removes table in ≤1 s |
| Tor dies | monitor sees Tor gone, removes table in ≤1 s |
| Another tool deletes the table | monitor re-applies it |
| Reboot after power loss | `torveil-cleanup.service` (installed by `install.sh`) deletes any leftover table before the network comes up |
| App relaunch after a crash | `app.py` also cleans up a leftover table/state in the background |

Why a monitor process and not `prctl(PR_SET_PDEATHSIG)`? The flag binds to the
*creating thread*, and Tor is launched from a worker thread through
`systemd-run`, so it never fires reliably (see 3.7 for the same reasoning).

### 3.9 Exit-country selection

Tor restricts its exits with `ExitNodes {CC}` + `StrictNodes 1`, but that only
works if Tor has a **GeoIP database** to turn a country code into relay
identities.  TorVeil:

* finds a `geoip` file locally (`tor-geoipdb`'s `/usr/share/tor/geoip`, or a
  Tor Browser bundle) — no download, no network;
* writes `GeoIPFile <path>` + `ExitNodes {CC}` + `StrictNodes 1`, and
  **fails loudly** if a country was requested but no database exists (silently
  ignoring the request would be a surprise leak);
* after connecting, asks **Tor itself** for the exit's country
  (`GETINFO ip-to-country/<exit-ip>`) instead of trusting an external
  geolocation API.  That is the same database Tor used to honour `ExitNodes`,
  so it is authoritative and needs no network round-trip.

`StrictNodes 1` means Tor will not silently fall back to another country; if no
exit in the chosen country is reachable the circuit simply does not build,
which is the honest behaviour.

#### 3.9b Excluding anti-bot-flagged exit operators

Exit IPs are shared and abused, so they are pre-flagged by every WAF.  Some
operators are far worse than others: **AS60729 "Stiftung Erneuerbare Freiheit"
(DFRI)** runs `185.220.100.0/22` (reverse-DNS `tor-exit-*.…`), the single
most-blocked range and ~67% of all German exits.

Tor accepts IP ranges in `ExcludeExitNodes` (it does **not** accept AS numbers —
verified: `{AS60729}` ⇒ *Invalid router list*).  TorVeil therefore always emits

```
ExcludeExitNodes 185.220.100.0/22,171.25.193.0/24,23.129.64.0/24,192.42.116.0/24
```

from `geoip.BAD_EXIT_RANGES` (even with no country pinned).  Note Tor's own
caveat: `ExcludeExitNodes` is *advisory* under `StrictNodes` — Tor may still fall
back to an excluded exit if nothing else works.  That is fine here: the goal is
to *prefer* cleaner exits, not to guarantee one.

The exit-country menu also marks countries whose pool is dominated by one
flagged operator (`geoip.FLAGGED_COUNTRIES`: DE, SE, AT, NL, NO); **France** is
the most diverse large pool and the suggested default.

### 3.10 One password for the whole session — the root helper daemon

The original design asked for admin rights **twice** (once at launch, once more
when Full-tunnel was applied), and worsening it, the dialog often **never
appeared at all**.

Root cause of "the password window never opens": TorVeil called
``pkexec --action <id> <program>``.  That is not a real ``pkexec`` option — not
in polkit 127, which Ubuntu 26.04 ships.  ``pkexec`` interpreted ``--action`` as
the **program to run** and exited immediately with
``Cannot run program --action: No such file or directory`` (rc 127), which the
caller mis-reported as "authentication cancelled".  The prompt was never
attempted.

The fix and the redesign, in order:

1. **Never pass ``--action``.**  ``pkexec`` selects the branded action on its own
   by matching the program against an action's
   ``org.freedesktop.policykit.exec.path`` annotation.  TorVeil's ``.policy``
   annotates ``/usr/bin/python3`` (the interpreter every helper runs under), so
   running ``pkexec /usr/bin/python3 …`` shows the TorVeil-branded dialog
   automatically.  ``polkit.pkexec_supports_action_flag()`` probes ``--help`` and
   only adds the flag on a ``pkexec`` that genuinely supports it.
2. **Ask once.**  At launch the app runs ``polkit.ensure_helperd()``, which
   authenticates once and starts ``torveil.helperd`` — a small **root daemon**
   that owns a UNIX-domain socket in the state dir (mode ``0600``, owned by the
   user).  Every caller is checked with ``SO_PEERCRED``, and the daemon does
   *only* the two privileged jobs TorVeil already had: the ``inet torveil``
   firewall table (via ``tunnelctl``) and the Chrome/Firefox proxy policy (via
   ``policyctl``).  Nothing else.
3. **Reuse it.**  ``TunnelManager.apply()`` and the browser-policy path call the
   helper first; only if it is absent do they fall back to one-shot ``pkexec``.
   So Full-tunnel no longer prompts mid-connect.
4. **Manual path.**  A **Grant administrator rights** button in the window (and
   an ``Adw.Banner`` shown while rights are missing) retries the prompt; the ⋮
   menu has **Relinquish admin rights** to stop the daemon immediately.

Lifecycle of the helper itself:

| Event | Result |
|---|---|
| App closes normally | ``_on_close`` sends ``shutdown``; the daemon stops, removing its socket/pid file |
| App crashes / `SIGKILL` | the daemon watches the app pid (with a start-time guard) and exits on its own; before exiting it reverts the tunnel |
| Logout | the daemon is in the user session's state dir; a stale socket is replaced on next start |

Because the helper is a pure optimisation, **if it is not running everything
still works** — the app just falls back to one-shot ``pkexec`` prompts.

### 3.11 The Arman-style TUN backend — why redirect rules were not enough

A firewall ``redirect`` tunnel is, at heart, a **TCP proxy**.  It cannot express
fake-IP DNS, it cannot carry the traffic of programs that pin their own
resolver, and IPv6/UDP either leak or have to be hand-rolled.  The user's
9Router flow exposed exactly this: it worked through **Arman VPN** but not
through TorVeil's redirect tunnel.

Reading Arman VPN's source (``github.com/armanlife/arman-vpn-client``,
``core/go.mod``) shows what it does instead:

* ``core/internal/tunstack/tunstack.go`` builds a **TUN adapter** through
  ``github.com/sagernet/sing-tun`` with ``AutoRoute: true`` and
  ``DNSMode: DNSModeHijack``, on top of ``github.com/sagernet/gvisor`` — a
  **userspace TCP/IP stack**;
* ``core/internal/tunstack/options_linux.go`` puts the routes in their **own
  table** (``routeTable = 2026``) reached by **policy rules** (``ruleIndex =
  9100``) — the exact ``ip rule`` set visible on a live machine:

  ```text
  9100: from all to 198.18.0.0/30 lookup 2026
  9101: from all lookup 2026 suppress_prefixlength 0
  9102: not from all dport 53 lookup main suppress_prefixlength 0
  9102: from all iif arman-vpn goto 9110
  9103: not from all iif lo lookup 2026
  9103: from 0.0.0.0 iif lo lookup 2026
  ```

* and it resolves names with **fake-IP DNS**: on this machine
  ``getent ahosts integrate.api.nvidia.com`` returns ``198.18.0.20`` — a fake
  address; the real name is resolved at the proxy.

Tor is *not* the problem: through Tor's SOCKS5 the providers answer real API
responses (NVIDIA returned ``200``/``410`` in 0.8–4.4 s, and
``check.torproject.org`` reported ``IsTor:true``).  The gap was purely the
mechanism.

TorVeil therefore vendors **sing-box** (SagerNet) and drives it from
``torveil/tunmode.py``:

* a **TUN inbound** (``torveil0``, ``198.18.0.2/30``) with ``stack: gvisor``,
  ``auto_route``, ``strict_route``;
* **fake-IP DNS** (``198.19.0.0/15``) with A/AAAA answered by fakeip and every
  other query sent to Tor;
* a single **SOCKS5 outbound** to our userspace Tor (``127.0.0.1:9050``,
  ``network: tcp``) — so TCP and DNS both leave through Tor, and UDP has no
  route out (fail-closed);
* its **own** route table ``2027`` / rule priority ``8000`` so it coexists with
  Arman's ``2026``/``9100``;
* a ``process_name: [tor]`` route rule so **Tor's own upstream** is never
  captured by the tunnel (loop prevention) — the sing-box equivalent of the
  cgroup rule used by the firewall fallback.

sing-box runs as root through ``torveil.helperd`` (the single launch-time
authorisation), is supervised, and is killed with the app — the TUN device, its
routes and the policy rules all vanish together, so the machine cannot be left
black-holed.  If sing-box is absent, Full tunnel falls back to the nftables
design in 3.8.

---


## 4. Well-known existing tools — how they do it, and their pitfalls

| Tool | Language / repo | Transparent-proxy approach | Revert mechanism | Notable issues |
|---|---|---|---|---|
| **torghost** | Python (`SusmithKrishnan/torghost`) | `iptables` nat OUTPUT: uid RETURN, UDP 53→5353, LAN RETURN, TCP `--syn`→9040; filter: ESTABLISHED, LAN, uid ACCEPT, else **REJECT** | `stop` flushes all tables with `iptables -F/-X`, restores `resolv.conf` from `.bak`, restarts NetworkManager | REJECT (not DROP); no IPv6; flushes *all* tables (clobbers user firewall); `systemctl stop tor` + `fuser -k 9051/tcp`; uses `debian-tor` user assumption; pip/`stem` dependency |
| **Nipe** (htrgouvea/nipe) | Perl | same canonical iptables set; requires an **unmodified `/etc/resolv.conf`** | `nipe stop`; deletes torrc block | Fragile around `resolv.conf` and systemd-resolved; IPv6 leak; the "unmodified resolv.conf" requirement breaks on modern Ubuntu |
| **AnonSurf (ParrotSec)** | Go + C++/Qt GUI | `iptables-save`/`iptables-restore`; nat OUTPUT (uid RETURN, UDP 53→DNSPort, TCP `--syn`→TransPort); filter with **DROP** (INPUT/FORWARD drop, OUTPUT REJECT); disables IPv6 via sysctl with saved state | Explicit `rollback.go` saves `startTransition{}` bool flags (`torWasActive`, `firewallTouched`, `ipv6Touched`, `dnsTouched`, `torrcGenerated`) and unwinds in order; state files `/run/anonsurf/{iptables.rules,ipv6.state}` | Still uses REJECT in OUTPUT; the canonical ruleset; GUI via systemd client; DNSPort bound to `127.0.0.1:53` can conflict with systemd-resolved |
| **kali-anonsurf (Und3rf10w)** | Bash | iptables (ported from Parrot) | `anonsurf stop` | Known to break DNS with systemd-resolved; no cgroup selection |
| **toriptables2 (ruped24)** | Python | canonical iptables; adds the `ACK/FIN`+`ACK/RST` DROP pair for leak prevention | `-f` flush | REJECT; IPv6 untouched; needs manual torrc edits |
| **tortilla** | the name collides with an unrelated project; the Tor helper is a thin `torsocks`/iptables wrapper | userspace `torsocks` | process exit | DNS leak if `socks5://` instead of `socks5h://` |
| **ttor / Nyx** | nyx = terminal Tor controller (monitoring), not a transparent proxy | n/a | n/a | Nyx connects to the **control port** and is used for status/rotation, not routing |

**Cross-cutting pitfalls people report repeatedly:**
1. **DNS leaks** — the #1 issue. Culprits: `socks5://` instead of `socks5h://`; systemd-resolved re-querying; DoH in the browser bypassing the local stub; not redirecting `127.0.0.53:53`.
2. **Rules not reverting** — crash/`SIGKILL`/power loss leaves `policy drop`. Almost no tool has a boot-time cleanup.
3. **IPv6 leaks** — tools that only install `ip` (v4) rules leak all v6 traffic.
4. **`--syn` vs stateful leaks** — using `-p tcp --syn` means packets of pre-existing connections can slip past; using conntrack correctly is safer.
5. **Clobbering the user's firewall** — `iptables -F`/`-X` and `nft flush ruleset` destroy unrelated rules.
6. **REJECT vs DROP** — REJECT can be used to probe and tells the app the truth.
7. **Hard-coded `debian-tor`** user/`192.168.1.0/24` LAN assumptions break on other distros/subnets.
8. **TCP/53 redirected to a UDP-only DNSPort** → broken TCP DNS.
9. **Non-Tor LAN traffic** is often *allowed through* (RETURN) — which is correct for local devices but means a LAN attacker's DNS still resolves locally; users often don't realise LAN is excluded.
10. **Binding DNSPort to port 53** conflicts with systemd-resolved (`127.0.0.53`).

**TorVeil's differentiators should be:** nftables-native, **cgroup v2 scope-based selection** (anonymize only chosen graphical apps), atomic `nft -f` transactions, a **boot-time + watchdog + unit-stop** triple fail-safe, correct `drop` semantics, and systematic IPv6 handling.

---

## 5. Tor control protocol (rotation + status)

All of this is from the official Tor **control-spec** (`control-spec.txt`, torspec). Connection: TCP `127.0.0.1:9051` or a Unix socket. **Before authentication, only `PROTOCOLINFO`, `AUTHCHALLENGE`, `AUTHENTICATE`, `QUIT` are valid;** anything else closes the connection.

### 5.1 Discover the auth method — `PROTOCOLINFO`

```
C: PROTOCOLINFO 1\r\n
S: 250-PROTOCOLINFO 1\r\n
S: 250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/run/torveil/control_auth_cookie"\r\n
S: 250-VERSION Tor="0.4.9.11"\r\n
S: 250 OK\r\n
```
(`AuthMethod = "NULL" / "HASHEDPASSWORD" / "COOKIE" / "SAFECOOKIE"`. All cookies are **32 bytes**. `COOKIE` is deprecated; prefer `SAFECOOKIE`.)

### 5.2 Cookie authentication

- `AUTHENTICATE <hex-of-cookie-contents>` — *"The contents of the cookie file, formatted in hexadecimal."*
- Safe variant: `AUTHCHALLENGE SAFECOOKIE <32-byte-client-nonce-hex>` → server returns `250 AUTHCHALLENGE SERVERHASH=… SERVERNONCE=…`; then `AUTHENTICATE <hex HMAC>`.
- Password variant: `AUTHENTICATE "<password>"` (for `HASHEDPASSWORD`).
- On success the server replies `250 OK`; on failure `515 Bad authentication` and **closes the connection**.
- `AUTHENTICATE` is required **even when auth is disabled** — send a bare `AUTHENTICATE\r\n`.

Shell one-liner to rotate the circuit using cookie auth:

```bash
COOKIE=/run/torveil/control_auth_cookie
{ printf 'AUTHENTICATE %s\r\n' "$(xxd -p -c 64 "$COOKIE")"
  printf 'SIGNAL NEWNYM\r\n'
  printf 'QUIT\r\n'; } | nc 127.0.0.1 9051
```

### 5.3 Rotation — `SIGNAL NEWNYM`

```
C: SIGNAL NEWNYM\r\n
S: 250 OK\r\n
```
Spec: *"NEWNYM -- Switch to clean circuits, so new application requests don't share any circuits with old ones. Also clears the client-side DNS cache. (Tor MAY rate-limit its response to this signal.)"*
Other useful signals: `CLEARDNSCACHE`, `RELOAD`, `HUP`, `SHUTDOWN`, `HALT`, `DUMP`, `DEBUG`, `HEARTBEAT`, `DORMANT`, `ACTIVE`. (Not all have POSIX equivalents.)

> **Rate limiting:** Tor rate-limits `NEWNYM`. Don't offer a "new identity" button that fires more than ~once every 10 s. New circuits also won't complete instantly; expect a few seconds.

### 5.4 Status — `GETINFO`

```
C: GETINFO status/bootstrap-phase\r\n
S: 250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done \
     SUMMARY="Done"\r\n
S: 250 OK\r\n
```
Spec: *"Returns the most recent bootstrap phase status event sent. Specifically, it returns a string starting with either \"NOTICE BOOTSTRAP ...\" or \"WARN BOOTSTRAP ...\". Controllers should use this getinfo when they connect or attach to Tor to learn its current bootstrap state."* Fields: `PROGRESS=0..100`, `TAG=…`, `SUMMARY=…`, optional `WARNING/REASON/COUNT/RECOMMENDATION`.

```
C: GETINFO circuit-status\r\n
S: 250+circuit-status=\r\n
S: 1 BUILT $AAAAAAAA…,$BBBBBBBB…,$CCCCCCCC… PURPOSE=GENERAL \
     TIME_CREATED=2026-12-12T05:00:00.000000\r\n
S: .\r\n
S: 250 OK\r\n
```
Spec: *"A series of lines as for a circuit status event. Each line is of the form described in section 4.1.1, omitting the initial \"650 CIRC \"."* The CIRC event syntax:

```
"650" SP "CIRC" SP CircuitID SP CircStatus [SP Path]
     [SP "BUILD_FLAGS=" BuildFlags] [SP "PURPOSE=" Purpose]
     [SP "TIME_CREATED=" TimeCreated] [SP "REASON=" Reason] …
CircStatus = "LAUNCHED" / "BUILT" / "GUARD_WAIT" / "EXTENDED" / "FAILED" / "CLOSED"
Path = LongName *("," LongName)   ; LongName = $FINGERPRINT~Nickname
```
The exit node is the **last** `LongName` in `Path` of a `BUILT` circuit.

Other useful `GETINFO` keys (from control-spec): `version`, `address/v4` and `address/v6` (*"the best guess at our respective external IPv4 or IPv6 address"*), `fingerprint`, `stream-status`, `entry-guards`, `traffic/read`, `traffic/written`, `uptime`, `status/circuit-established`, `status/enough-dir-info`, `net/listeners/*` (e.g. `"127.0.0.1:9050" "127.0.0.1:9051"`), `status/version/recommended`, `status/version/current`.

```
C: GETCONF SocksPort MaxCircuitDirtiness
S: 250 SocksPort=9050
S: 250 MaxCircuitDirtiness=600
S: 250 OK
```
`GETCONF` reads current config values (see `control-spec` §3.x); `SETCONF` writes them; `SAVECONF` persists to torrc.

### 5.5 How Nyx / Stem connect

- **Stem** — Python controller library. `stem.connection.connect(control_port=('127.0.0.1','default'), control_socket='/var/run/tor/control', password=None, …)`. It tries auth methods in order `NONE, PASSWORD, SAFECOOKIE, COOKIE` and **handles `AUTHCHALLENGE`/`SAFECOOKIE` automatically** (source: `stem/connection.py`, functions `connect`, `_connect_auth`, `authenticate`, `authenticate_safecookie`). Typical usage: `with Controller.from_port(port=9051) as c: c.authenticate(); c.signal(Signal.NEWNYM)`.
- **Nyx** — the terminal monitor (successor to arm). It uses stem to connect to the control port, discovers the auth method, and displays bandwidth/circuits/logs. It is **not** a proxy; useful for your "status" tab. (Its `nyxrc` can pin the control port.)

**Practical TorVeil recommendation:** implement the control client **natively** (a tiny TCP client + `PROTOCOLINFO` → `AUTHCHALLENGE SAFECOOKIE` → `AUTHENTICATE` → event subscription) rather than shelling out; or bundle Stem if Python is acceptable. Use `SETEVENTS STATUS_CLIENT CIRC` and consume the async events for a live UI, and fall back to `GETINFO status/bootstrap-phase` on connect.

---

## 6. Detecting whether traffic actually goes through Tor

### 6.1 The official check endpoint

```
GET https://check.torproject.org/api/ip        ->  {"IsTor":true,"IP":"203.0.113.5"}
GET https://check.torproject.org/api/ip        ->  {"IsTor":false,"IP":"63.245.219.115"}
```
(Versions of this endpoint have used `{"IsTor":bool,"IP":"…"}` and historically `{"IsTor":"true"|"false"}` — be tolerant of string-vs-bool. The web page lives at `https://check.torproject.org/`.)

**Verified live** from this machine: direct connection returned `{"IsTor":false,"IP":"63.245.219.115"}`; a connection via a local SOCKS proxy returned `{"IsTor":true,"IP":"203.55.81.2"}`. So the API works and correctly distinguishes.

- Request it **through your proxy** (`socks5h://127.0.0.1:9050`) and also **directly**, and compare:
  - both `IsTor:true` → good.
  - proxied `IsTor:false` → the proxy is not Tor, or DNS/route leaked.
  - direct `IsTor:true` → **bad**: something local is already tunnelling (or a system-wide VPN).
- **Important:** Tor exits that are also VPN/relay nodes, or exits in some ranges, can occasionally return `IsTor:false`; retry and cross-check the IP against `GETINFO circuit-status`.

### 6.2 Alternative endpoints (for cross-checking the exit IP)

| Purpose | Endpoint | Format |
|---|---|---|
| Tor check (primary) | `https://check.torproject.org/api/ip` | JSON `{"IsTor":bool,"IP":"…"}` |
| Plain IP echo (v4) | `https://api.ipify.org` | text |
| Plain IP | `https://ipinfo.io/ip` | text |
| Plain IP (v4/v6) | `https://ifconfig.me/ip` | text |
| Reverse DNS/ASN | `https://ipinfo.io/<ip>/json` | JSON |

**Verified:** `api.ipify.org` and `ipinfo.io/ip` both returned the same v4 as the Tor-check endpoint on a direct connection; `ifconfig.me/ip` preferred IPv6 (`2a00:…`) — evidence for why you must pin the address family when checking (a v6 leak shows up here). Query the check endpoints **with the same address family** you are testing.

### 6.3 Programmatic verification recipe

```bash
# Direct (no proxy) — must be IsTor:false, and its IP must DIFFER from the Tor IP
curl -s --max-time 10 https://check.torproject.org/api/ip

# Through Tor SOCKS (note socks5h — remote DNS)
curl -s --max-time 20 -x socks5h://127.0.0.1:9050 https://check.torproject.org/api/ip

# Exit IP straight from the control port (no third party involved)
{ printf 'AUTHENTICATE %s\r\n' "$(xxd -p -c 64 /run/torveil/control_auth_cookie)"
  printf 'GETINFO circuit-status\r\nQUIT\r\n'; } | nc 127.0.0.1 9051 \
  | grep '^250+1 BUILT'        # last LongName on the line = exit fingerprint
```

For a truly local, third-party-free check, also compare `GETINFO address/v4` and the exit fingerprints in `GETINFO circuit-status`. `GETINFO net/listeners/socks` confirms which port Tor is actually listening on.

**Caveat:** the Tor-check API is operated by the Tor Project; treating its response as authoritative is fine, but for an offline/robust app also parse `circuit-status` locally.

---

## 7. Packaging userspace Tor

### 7.1 Distro package vs Tor Expert Bundle

| | Distro `tor` (Ubuntu 26.04) | Tor Expert Bundle (16.0.4, tor 0.4.9.x) |
|---|---|---|
| Package | `tor` `0.4.9.11-0ubuntu0.26.04.1` (universe, resolute-updates) | tarball `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz` (≈33 MB) from `https://dist.torproject.org/torbrowser/16.0.4/` |
| Runs from | system paths, `debian-tor` user, `/etc/tor/torrc`, `/var/lib/tor` | **fully userspace**: `tor/tor` + bundled `libevent-2.1.so.7`, `libssl.so.3`, `libcrypto.so.3`; `data/`, `tor/pluggable_transports/` |
| Pluggable transports | separate `obfs4proxy 0.0.14-2build1`, `snowflake-client 2.10.1-1` packages | bundled **`lyrebird`** (obfs2/3/4, scramblesuit, meek_lite, webtunnel + snowflake in newer layout) and `conjure-client`; config `tor/pluggable_transports/pt_config.json` |
| Root needed? | No (the package drops to `debian-tor`, but the *service* is system-managed) | **No** — run as your own user with `--DataDirectory`, custom torrc, high ports |
| Install footprint | touches system dirs, adds a service | self-contained directory, no system changes |
| Updates | via apt | app-managed (download + verify signature) |

**Bundle contents verified by extracting the actual tarball:**
```
tor/tor                        # the daemon
tor/libcrypto.so.3, libevent-2.1.so.7, libssl.so.3   # bundled deps
tor/pluggable_transports/{lyrebird,conjure-client,pt_config.json,README.CONJURE.md}
data/{geoip,geoip6,torrc-defaults}
docs/{tor.txt,libevent.txt,openssl.txt,lyrebird.txt,conjure.txt}
```
`data/torrc-defaults` (the bundle's default config) contains:
```
AvoidDiskWrites 1
Log notice stdout
CookieAuthentication 1
DormantCanceledByStartup 1
ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec ./TorBrowser/Tor/PluggableTransports/lyrebird
ClientTransportPlugin snowflake exec ./TorBrowser/Tor/PluggableTransports/lyrebird
ClientTransportPlugin conjure exec ./TorBrowser/Tor/PluggableTransports/conjure-client -registerURL https://registration.refraction.network/api
```
and `pt_config.json` lists the recommended defaults and bundled obfs4/snowflake/meek bridges (recommended default transport: `obfs4`).

### 7.2 Running fully in userspace (non-root)

```bash
# 1. unpack
mkdir -p ~/.local/share/torveil && cd ~/.local/share/torveil
tar xzf tor-expert-bundle-linux-x86_64-16.0.4.tar.gz

# 2. custom torrc
mkdir -p ~/.config/torveil ~/.local/share/torveil/data
cat > ~/.config/torveil/torrc <<'EOF'
ClientOnly 1
SocksPort 127.0.0.1:9050
HTTPTunnelPort 127.0.0.1:8118
TransPort 127.0.0.1:9040
DNSPort 127.0.0.1:5353
VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1
AutomapHostsSuffixes .onion,.exit
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFile /home/USER/.local/share/torveil/data/control_auth_cookie
DataDirectory /home/USER/.local/share/torveil/data
Log notice file /home/USER/.local/state/torveil/notices.log

# bridges (optional), using the bundled lyrebird:
UseBridges 1
ClientTransportPlugin obfs4,snowflake exec /home/USER/.local/share/torveil/tor/pluggable_transports/lyrebird
Bridge obfs4 37.218.245.14:38224 D9A82D2F9C2F65A18407B1D2B764F130847F8B5D cert=… iat-mode=0
EOF

# 3. run (no root)
cd ~/.local/share/torveil
LD_LIBRARY_PATH="$PWD/tor" ./tor/tor -f ~/.config/torveil/torrc
```

Key points:
- **TransPort/DNSPort/SocksPort all ≥1024** so no root/capability needed for *listening*. **However**, installing the **nftables REDIRECT rules in Mode B does require root/CAP_NET_ADMIN**. A userspace bundle removes the tor root requirement, not the firewall requirement. Package the firewall step via `pkexec`/a privileged helper (a small setuid-free polkit helper is the clean way).
- **`SocksPort`/`TransPort`/`DNSPort` benefit from `Isolate*`** and loopback binding as above.
- If you need the **TransPort default (`TransProxyType default`)**, note the kernel must allow `SO_ORIGINAL_DST`; on modern kernels this works. If you'd rather not touch `nat`, the userspace-only alternative is **`torsocks` for individual apps** (Mode A) — no root at all.

### 7.3 Ubuntu 26.04 caveats

- **`tor` package is in `universe`** (`0.4.9.11-0ubuntu0.26.04.1` at the time of writing), not `main`. Enable `universe` if the user hasn't.
- **`obfs4proxy` and `snowflake-client` are separate packages** (`0.0.14-2build1`, `2.10.1-1`); installing `tor` does **not** pull them in. The Expert Bundle avoids this by bundling `lyrebird`.
- **`iptables` is the nftables shim** (`iptables v1.8.11 (nf_tables)`); legacy iptables is available as `iptables-legacy`. Your tools should use `nft` directly; mixed use can be surprising.
- **Default DNS is systemd-resolved on `127.0.0.53:53`** — binding DNSPort to `127.0.0.1:53` collides with it and with `dnsmasq` on some setups. Prefer `DNSPort 127.0.0.1:5353` + redirect UDP/53 → 5353, and point `resolv.conf`/resolved at the loopback stub only if you fully own DNS.
- **`net.ipv6` sysctls** used by AnonSurf for the IPv6 kill-switch are per-interface and must be saved/restored (AnonSurf does exactly this). On 26.04 `/proc/sys/net/ipv6/conf/*/disable_ipv6` is writable as root.
- **AppArmor** may restrict a userspace tor binary from `/home`; the Expert Bundle under `$HOME` is generally fine, but if you install under `/opt` note the confinement. `Sandbox 1` in torrc can also fail under some AppArmor/seccomp profiles — test.
- **The bundle's `tor` binary is dynamically linked** (`/lib64/ld-linux-x86-64.so.2`) and needs the bundled `.so` files via `LD_LIBRARY_PATH` (or `RPATH`); don't assume it's static.
- **Wayland vs X11**: irrelevant to Tor but relevant to `systemd-run --scope` launching graphical apps for cgroup matching; launching Chrome/Firefox into a scope works on both.
- **`nft_socket` / `xt_cgroup` kernel modules** must be loadable (present on this kernel as `/lib/modules/.../net/netfilter/nft_socket.ko.zst`). On a kernel without `CONFIG_SOCK_CGROUP_DATA` the `socket cgroupv2` match is compiled out — check `nft` errors at load time.

---

## 8. Clean-IP egress (Cloudflare WARP) — the cleanest exit

### 8.1 Why

Tor exit IPs are pre-flagged as a category (Cloudflare "are you human", Google
`429`), and the VPN this app may sit behind hands out a **Fastly/Mozilla** exit
that is itself flagged. The single most useful "trust" number is the
Scamalytics fraud score; measured live on this machine:

| exit | fraud score | Google |
|---|---|---|
| **Cloudflare WARP** | **9 / 100** | **200** |
| Fastly/Mozilla (VPN default) | 49 / 100 | 200 (rate-limited) |
| Tor (FR, ExcludeExitNodes) | high | 429 |

WARP is a huge shared consumer network Cloudflare does not challenge the way it
challenges Tor, so it passes Google — the cleanest exit the tooling can reach.

### 8.2 How (no system tunnel, own port)

The engine is **`aether`** ([CluvexStudio/Aether](https://github.com/CluvexStudio/Aether)),
the same Cloudflare WARP MASQUE client Arman bundles. TorVeil drives it directly:

```bash
python3 -m torveil.cleanip register                  # self-register a WARP identity (no account)
python3 -m torveil.cleanip start --exit-loc DE \      # SOCKS5 127.0.0.1:9060 / HTTP :9061
        --upstream socks5://127.0.0.1:10810           # ride inside the VPN (robust here)
python3 -m torveil.cleanip score                      # 0-100 clean score + fraud + rtt
python3 -m torveil.cleanip verify                     # exit IP + Google status
```

* **Fail-closed**: if the upstream is down, aether still opens the SOCKS port
  but never builds a tunnel — requests hang and **no real IP leaks**.
* **Self-healing watchdog**: liveness is a real HTTP request (not a port probe),
  so a black-holed exit is restarted; verified SIGKILL → recovered in ~16 s.
* **Login persistence**: `cleanip install-service` writes
  `~/.config/systemd/user/torveil-cleanip.service` (runs `resume`+`watch`;
  no root, no system routing).
* **Country reality**: from this vantage WARP only serves the **DE (MUC)** colo;
  other `--exit-loc` values are rejected and loop, so auto/DE is used and the
  watchdog falls back to auto if a pinned country cannot be served.
* **Pluggable transports + optional Tor**: the release ships Pluggable
  Transports, and `--tor` runs an embedded Tor inside the tunnel (SOCKS on
  `9062`). Bonus, not the clean-IP answer (Tor exits are flagged too).

Worked modes on this link: **MASQUE/H2 + `--fragment` + `--upstream`**.
Rejected (recorded, not retried): direct WARP (h2 stalls ~30 s), `--mim`
(inner edge never serves from inside the tunnel), `--h3` (UDP throttled).

---

## Appendix A — copy-paste production nftables set (Mode B, cgroup-selected)

```nft
#!/usr/sbin/nft -f
# /etc/torveil/mode-b.nft
# Load AFTER the target systemd scope exists, with:  nft -f /etc/torveil/mode-b.nft

destroy table ip torveil_nat   2>/dev/null
destroy table ip torveil_filter 2>/dev/null
destroy table ip6 torveil_kill6 2>/dev/null

table ip torveil_nat {
  chain output {
    type nat hook output priority -100; policy accept;      # dstnat
    meta skuid "torveil" return
    ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12,
               192.168.0.0/16, 169.254.0.0/16,
               224.0.0.0/4, 255.255.255.255/32 } return
    socket cgroupv2 level 5 "torveil.slice" meta l4proto udp udp dport 53 redirect to :5353
    socket cgroupv2 level 5 "torveil.slice" meta l4proto tcp             redirect to :9040
  }
}

table ip torveil_filter {
  chain output {
    type filter hook output priority 0; policy drop;
    meta skuid "torveil" accept
    oifname "lo" accept
    ip daddr 127.0.0.0/8 accept
    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept
    udp sport 68 udp dport 67 accept                         # DHCP
    tcp dport 9040 accept
    udp dport 5353 accept
    ct state established,related accept
    # everything else dropped
  }
}

table ip6 torveil_kill6 {
  chain output {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    meta skuid "torveil" accept
    ip6 daddr fe80::/10 accept
    ip6 daddr fc00::/7 accept
    ct state established,related accept
  }
}
```

Teardown (idempotent, safe to run at boot):

```bash
#!/bin/sh
# /usr/lib/torveil/teardown.sh
set +e
nft delete table ip torveil_nat
nft delete table ip torveil_filter
nft delete table ip6 torveil_kill6
[ -f /run/torveil/pre.ruleset ] && nft -f /run/torveil/pre.ruleset
exit 0
```

## Appendix B — torrc template (Mode B)

```conf
# See Section 1.2 for the annotated version.
ClientOnly 1
SocksPort 127.0.0.1:9050
HTTPTunnelPort 127.0.0.1:8118
TransPort 127.0.0.1:9040 IsolateClientAddr IsolateSOCKSAuth IsolateClientProtocol IsolateDestPort IsolateDestAddr
DNSPort 127.0.0.1:5353
VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1
AutomapHostsSuffixes .onion,.exit
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFile /run/torveil/control_auth_cookie
ClientDNSRejectInternalAddresses 1
ClientRejectInternalAddresses 1
TestSocks 1
AllowNonRFC953Hostnames 0
NewCircuitPeriod 30
MaxCircuitDirtiness 600
MaxClientCircuitsPending 48
UseEntryGuards 1
EnforceDistinctSubnets 1
DataDirectory /var/lib/torveil
Log notice file /var/log/torveil/notices.log
HardwareAccel 1
```

## Appendix C — sources

- Tor `tor.1` manual source (authoritative option list): `https://gitlab.torproject.org/tpo/core/tor/-/raw/main/doc/man/tor.1.txt`
- Tor `config.c` (TransProxyType accepted values): `https://gitlab.torproject.org/tpo/core/tor/-/raw/main/src/app/config/config.c`
- Tor **control-spec**: `https://spec.torproject.org/control-spec/` (text: `https://raw.githubusercontent.com/torproject/torspec/main/control-spec.txt`)
- Tor check API: `https://check.torproject.org/api/ip`
- nftables man page (`nft(8)`, v1.1.6) — socket expression, nat chains, priorities, sets/timeouts
- nftables wiki: `Matching_packet_metainformation`, `Performing_Network_Address_Translation_(NAT)`, `Sets`, `Meters` (`https://wiki.nftables.org/wiki-nftables/`)
- Linux kernel `net/netfilter/nft_socket.c` (cgroupv2 level semantics, family restrictions)
- AnonSurf (ParrotSec): `gitlab.com/parrotsec/packages/anonsurf` (`internal/firewall`, `internal/ipv6`, `internal/anonsurf/rollback.go`, `internal/tor/assets/torrc.base`)
- torghost: `https://raw.githubusercontent.com/SusmithKrishnan/torghost/master/torghost.py`
- toriptables2: `https://raw.githubusercontent.com/ruped24/toriptables2/master/toriptables2.py`
- Nipe: `https://github.com/htrgouvea/nipe`
- Tor Expert Bundle: `https://dist.torproject.org/torbrowser/16.0.4/tor-expert-bundle-linux-x86_64-16.0.4.tar.gz`
- Stem: `https://raw.githubusercontent.com/torproject/stem/master/stem/connection.py`; Nyx: `https://gitlab.torproject.org/tpo/network-health/nyx`
