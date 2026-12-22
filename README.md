<div align="center">

# 🛡 TorVeil

**Route your whole Linux system through Tor or a Clean-IP Cloudflare WARP egress.**

*System proxy (no root) · Full transparent tunnel · Gateway · Clean-IP WARP · Multi-upstream failover · A clean GTK4 desktop app*

Made with ♥ by **[Nerdy Prince](https://github.com/Nerdy-Prince)** · [@Nerdy_Prince1](https://x.com/Nerdy_Prince1)

</div>

---

## What it is

**TorVeil** is a beautiful Linux desktop app that sends your traffic through the
**Tor anonymity network** or a **Clean-IP Cloudflare WARP egress**, with a
**multi-upstream failover proxy** (`Arman → Vista → WARP`). It ships three Tor
routing modes plus a standalone Clean-IP port behind one clean UI:

| Mode | Root needed? | What it does |
|------|:-----------:|--------------|
| 🧩 **System proxy** | ❌ No | Points your desktop at Tor's SOCKS5 (`9050`) and HTTP tunnel (`8118`) ports **and installs a managed policy for Chrome + Firefox** (they ignore the GNOME proxy on XFCE). Every app that respects a proxy now goes through Tor. |
| 🌐 **Full tunnel** | ✅ Yes | Opens a **real TUN device** with a userspace TCP/IP stack (the same engine **Arman VPN** uses) and captures **every** process by policy routing, resolving names with fake-IP DNS at Tor's exit — so apps that ignore the proxy still go through Tor. Outbound IPv6 and UDP **fail closed**, and the tunnel is tied to the app's lifetime. |
| 🔌 **Gateway** | ❌ No | Runs Tor on **ports you choose** (SOCKS + optional HTTP) and, if you want, binds them to your LAN so **other machines/devices** can point at this computer as a Tor gateway. Tor dies the instant the app exits, so the ports never outlive it. |
| ☁️ **Clean IP (WARP)** | ❌ No | Runs a standalone Cloudflare WARP egress on `127.0.0.1:9060` (SOCKS5) / `9061` (HTTP) that passes Google and scores clean; system-wide traffic and Tor remain untouched. |

A standalone failover proxy (`torveil/failover.py` or `sing-box urltest`) exposes
a single stable port `10808` and automatically switches between **Arman VPN
(10810)**, **Vista VPN (11810)**, and **Clean-IP WARP (9060)**.

Tor itself runs fully in **userspace** from your home directory — no system
service is installed or modified.

> **Safety note.** TorVeil is a privacy tool for *your own* machine. It never
> relays traffic for others (`ClientOnly 1`) and never touches the network of
> anyone else.

---

## Features

- 🔒 **One-click connect** — starts a userspace Tor daemon, bootstraps, and applies routing.
- 🧩 **Three modes** — system-wide proxy (safe, no root), full transparent tunnel (root), or a LAN-shareable Tor gateway on custom ports.
- 🔑 **One admin prompt** — TorVeil asks for the password once, at launch, and reuses it for the whole session (browser policy + full tunnel). A **Grant administrator rights** button makes it easy to re-grant manually if the prompt was dismissed.
- 🌍 **Pick your exit country** — restrict Tor's exit relays to a country you choose (needs a GeoIP database; a Tor Browser install is enough). TorVeil confirms the real exit country via Tor itself.
- 🧼 **Cleaner exit IPs** — TorVeil always skips the exit *operators* whose ranges are pre-flagged by every anti-bot/WAF (e.g. the DFRI/`185.220.100.0/22` block, which is ~67% of all German exits), so you get far fewer "are you human" walls for the same anonymity.
- ☁️ **Clean IP (Cloudflare WARP) egress** — an optional, **per-port** egress on `127.0.0.1:9060` (SOCKS5) / `9061` (HTTP) built on a self-registered Cloudflare WARP identity. It is a *much* cleaner IP than Tor and **passes Google** (where Tor is always `429`); nothing is system-wide — you point a browser or app at the port. See below.
- 🌍 **Live verification** — shows your **exit IP** vs your **real IP** and confirms the exit is a Tor node.
- 🔄 **New identity** — rotate to a fresh Tor circuit in one click.
- 📜 **Live activity log** — stream Tor's bootstrap and notices right in the app.
- 🎨 **Clean libadwaita UI** — status orb, metric cards, dark/light aware, brand footer.
- 🛟 **Crash-proof tunnel** — a detached root supervisor removes the firewall the instant Tor *or the app* stops (revert, crash, `SIGKILL`, logout), and re-asserts it if another tool deletes the table mid-session. A boot-time unit clears any leftover table.
- 🧰 **Zero hard dependencies** — pure GTK4 + stdlib (uses `curl` for checks, `nft`/`iptables` for the tunnel).

---

## Picking an exit country

Use the **EXIT COUNTRY** dropdown, press **Apply**, then **Connect**. TorVeil
writes `ExitNodes {CC}` + `StrictNodes 1` and points Tor at a local GeoIP file
so it can translate the code into relays; after connecting it asks **Tor's own
GeoIP** (`GETINFO ip-to-country`) about the exit you actually got, so the card
shows the truth rather than a geolocation guess.

A GeoIP database is required. It is found automatically from: the
`tor-geoipdb` package (`/usr/share/tor/geoip`), or an installed **Tor Browser**
bundle. If none is present, the dropdown says so instead of silently ignoring
your choice.

### Anti-bot "are you human" walls

Tor exit IPs are shared and routinely abused, so they are pre-flagged
everywhere — this is inherent to Tor, not a TorVeil bug. It is far worse on
some operators: **AS60729 "Stiftung Erneuerbare Freiheit" (DFRI)** runs the
`185.220.100.0/22` range (named `tor-exit-*`), the single most-blocked range on
the internet and **~67% of all German exits**. Pinning **DE** therefore lands
you on it about two times out of three.

TorVeil mitigates this by always adding an `ExcludeExitNodes` line for the
notorious operators (`geoip.BAD_EXIT_RANGES`). You still get a Tor exit, just a
less-flagged one. For the fewest challenges, prefer a country with a **diverse**
exit pool — **France** (largest operator ≈25%) is a good default; the dropdown
marks the flagged countries.

> Even so, Tor will never be CAPTCHA-free on aggressive sites. For a genuinely
> clean IP you need a non-Tor exit (a VPS or a residential proxy), which is a
> different design from TorVeil.

### Clean IP egress — Cloudflare WARP (per port, no system tunnel)

The closest thing to a "clean IP" reachable from an ordinary machine is
**Cloudflare WARP**: a huge, shared consumer network that Cloudflare does not
challenge the way it challenges Tor, and that **passes Google**. TorVeil can run
it as a **standalone egress on its own port**, entirely separate from the
system-wide tunnel, so you choose exactly which app uses it.

Turn on **Clean IP (Cloudflare WARP)** in the app, or use the CLI:

```bash
# create a dedicated WARP identity once (no account, no password)
python3 -m torveil.cleanip register

# run it on TorVeil's own port; ride inside an existing VPN if one is up
python3 -m torveil.cleanip start --exit-loc DE --upstream socks5://127.0.0.1:10810
python3 -m torveil.cleanip verify      # prints the exit IP + whether Google answers
```

Then point a browser profile or an app at `socks5h://127.0.0.1:9060` (or
`http://127.0.0.1:9061`). Nothing else on the machine is affected.

The egress is **self-healing**: a watchdog restarts it (from its saved settings)
if the tunnel drops, and it comes back automatically on the next launch. Use
`python3 -m torveil.cleanip score` to grade the current exit, or
`... score --countries DE,NL,FR` to rotate and keep the cleanest.

More `cleanip` commands:

```bash
python3 -m torveil.cleanip doctor          # one-glance exit health (IP, Google 200, fraud score, no-leak)
python3 -m torveil.cleanip speedtest       # measured throughput + RTT through the exit
python3 -m torveil.cleanip watch           # self-healing watchdog (restarts on drop)
python3 -m torveil.cleanip start --h2 --perf high --no-fragment --upstream socks5://127.0.0.1:10810
python3 -m torveil.cleanip start --tor     # optional embedded Tor inside WARP (SOCKS 127.0.0.1:9062)
```

| site | Tor exit | Fastly/Mozilla exit | **WARP exit** |
|---|---|---|---|
| Google search | 429 | 429 / challenge | **200** |
| Reddit, GitHub, OpenAI, Wikipedia, Bing, Amazon | mixed | 200 | 200 |
| Medium, eBay, NYTimes, Ecosia | blocked | 403 | 403 (same) |

> WARP is still flagged as a proxy, so WAFs that block *all* datacenter/VPN
> egress (Medium, eBay, NYTimes, …) still block it. It is *better*, not
> invisible — and it is the cleanest option that does not require a paid VPS or
> residential proxy.

### Multi-upstream failover proxy (Arman → Vista → WARP)

TorVeil ships a lightweight failover module (`torveil/failover.py`) plus a
`sing-box` `urltest` profile that presents **one stable local proxy** on
`127.0.0.1:10808` (SOCKS5 + HTTP) and automatically forwards to the first
healthy upstream:

1. **Arman VPN** — SOCKS5 `127.0.0.1:10810`
2. **Vista VPN** — SOCKS5 `127.0.0.1:11810`
3. **Clean-IP WARP** (`aether`) — SOCKS5 `127.0.0.1:9060` / HTTP `127.0.0.1:9061`

```bash
# standalone Python failover proxy on 10808
python3 -m torveil.failover

# or the sing-box urltest variant (same 10808 port, 10s health checks)
sing-box run -c ~/.config/torveil/sing-box-failover.json
```

Each upstream is an independent systemd `--user` unit, so dropping or stopping
Arman never takes the fallbacks down with it.

### Standalone multi-engine Rescue VPN (Tor-free)

When Tor itself is blocked or too unstable, the separate **Rescue VPN**
project layers Xray, sing-box, Mihomo, Aether WARP/Psiphon, and Hysteria behind
one infinite-fallback SOCKS5/HTTP gateway (`127.0.0.1:10818/10819`) with
optional TUN mode.

---

## Screenshots

| Connected (system proxy) | About |
|---|---|
| _see `docs/screenshots/`_ | _see `docs/screenshots/`_ |

---

## Install

```bash
git clone https://github.com/Nerdy-Prince/TorVeil.git
cd TorVeil
./install.sh
```

The installer:

1. obtains a **userspace Tor** binary (from your distro's `tor` package via
   `apt-get download`, or the official **Tor Expert Bundle**) and places it under
   `vendor/tor/` — **no root required**;
2. checks for **GTK4 + libadwaita**;
3. creates a launcher (`~/.local/bin/torveil`) and a desktop menu entry.

Then launch **TorVeil** from your app menu, or:

```bash
python3 -m torveil        # from the project root
# or
~/.local/bin/torveil
```

### Requirements

- Linux with GTK 4.10+ and libadwaita 1.4+
  (`sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1`)
- Python 3.10+
- For **full tunnel** mode: `nftables` (or `iptables`) + admin rights
  (`sudo apt install nftables`)

---

## Usage

1. Open TorVeil — it asks for the administrator password **once** (needed for
   Full-tunnel mode). Grant it; the prompt will not come back this session. If
   you dismiss it by mistake, press **Grant administrator rights** in the window.
2. Pick a **routing mode**:
   - **System proxy** — recommended, no root.
   - **Full tunnel** — routes *everything*; uses the admin rights already granted.
   - **Gateway** — shares Tor on ports you choose.
3. Press **Connect**. Watch the orb turn green and the metrics fill in.
4. Use **Rotate circuit** (⋮ menu) for a brand-new exit IP at any time.
5. Press **Disconnect** to revert cleanly.

---

## How it works

```mermaid
flowchart LR
    A[Your apps] -->|system proxy :8118 / :9050| B(Tor client)
    A2[Every packet] -->|nftables redirect| B
    B -->|3-hop circuit| C{Tor network}
    C --> D[Tor exit node]
    D --> E((Internet))
```

### System proxy mode (no root)

Tor listens on `127.0.0.1:9050` (SOCKS5) and `127.0.0.1:8118` (HTTP tunnel).
TorVeil applies that proxy system-wide via:

- `gsettings org.gnome.system.proxy` — GLib/GNOME/GTK apps.  Note the dotted
  child schemas (`.http`, `.https`, `.socks`): setting those keys on the parent
  schema silently does nothing;
- `xfconf` (`xfce4-session/startup/proxy/*`) — XFCE's own proxy, which is what
  Xubuntu's session actually uses;
- **managed browser policy** — Chromium/Chrome and Firefox do **not** read the
  GNOME proxy on XFCE, so TorVeil writes
  `/etc/opt/chrome/policies/managed/torveil-proxy.json` and the Firefox
  `policies.json` (including the snap path `/var/snap/firefox/…/distribution`).
  This is what actually makes your browser use Tor, and it is removed on
  Disconnect;
- `~/.config/environment.d/torveil.conf` — for systemd user services & new sessions;
- a managed `export` block in `~/.profile` / `~/.bashrc` — for login shells.

Every change is recorded so **Disconnect** (and even a crash) restores exactly
the previous state — idempotent and reversible.

### Full tunnel mode (root) — Arman-style TUN

Full-tunnel mode opens a **real TUN device** with a **userspace TCP/IP stack**
(the vendored **sing-box** engine — the same SagerNet `sing-tun`/`gvisor` stack
**Arman VPN** bundles) and captures **every** process by **policy routing**, not
by nftables.  Names are resolved with **fake-IP DNS**: an app sees a fake
address (`198.19.x.x`) and the *real* name is resolved at Tor's exit.

```mermaid
flowchart TB
  A[Every app / every packet] --> B[TUN device  torveil0]
  B --> C{sing-box  gvisor netstack}
  C -->|fake-IP DNS| D[resolve name at the far end]
  C -->|policy routing  ip rule 8000 -> table 2027| E[TCP to 127.0.0.1:9050]
  E --> F[userspace Tor]
  F --> G((Tor network))
```

Why this is stronger than a redirect ruleset:

- a redirect is a **TCP proxy** — it cannot express fake-IP DNS, cannot carry
  apps that pin their own resolver, and leaks or needs hand-rolled handling for
  IPv6 and UDP;
- policy routing captures **any** process, including ones that never touch the
  firewall's idea of DNS;
- TorVeil uses its **own** route table `2027` and rule priority `8000`, so it
  coexists with Arman's (table `2026`, priority `9100`) — and a `process_name
  = tor` rule keeps **Tor's own upstream** from being captured by the tunnel
  (loop prevention).

The engine is driven entirely through the launch-time root helper
(`torveil.helperd`), so **no second password prompt** appears, and sing-box is
tied to the app's lifetime.

<details><summary>Firewall fallback (when sing-box is absent)</summary>

Without sing-box, Full tunnel falls back to an nftables redirect with cgroup-v2
loop prevention:

```nft
# torveil/nftrules.py — the fallback table
 table inet torveil {
   chain nat_output {                       # priority -100 (dstnat)
     type nat hook output priority -100; policy accept;
     socket cgroupv2 level 5 "user.slice/…/torveil-tor.scope" return  # Tor → no loop
     meta l4proto udp udp dport 53 redirect to :5399  # DNS FIRST
     meta l4proto tcp ip daddr 10.192.0.0/10 redirect to :9040  # .onion/virtual
     oif "lo" return
     ip daddr 127.0.0.0/8 return
     ip6 daddr ::1 return
     ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
                169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return  # keep LAN
     meta l4proto tcp redirect to :9040                # all TCP → TransPort
   }
   chain block_ipv6 {                       # Tor's Transport is IPv4-only
     type filter hook output priority -50; policy accept;
     meta nfproto != ipv6 return
     oif "lo" return
     ip6 daddr { ::1, fe80::/10, ff00::/8 } return
     socket cgroupv2 level 5 "…torveil-tor.scope" return
     drop                                   # never silently leak IPv6
   }
   chain block_udp {                        # Tor is TCP-only: fail closed on UDP
     type filter hook output priority -50; policy accept;
     meta nfproto != ipv4 return
     meta l4proto != udp return
     oif "lo" return
     ip daddr 127.0.0.0/8 return             # DNS already redirected to loopback
     ip daddr { 10.0.0.0/8, … } return       # keep LAN (DHCP, mDNS)
     drop                                   # QUIC/WireGuard/games never leak
   }
 }
```

</details>

Notable, deliberate details:

- `redirect` is only legal **after** a transport-protocol match, so every
  redirect carries `meta l4proto …`.
- Tor's `DNSPort` is **UDP-only**, and it cannot use port `5353` because
  Avahi/mDNS already owns `0.0.0.0:5353` on a normal desktop — TorVeil picks a
  verified-free port at startup (`config.free_udp_port`).
- Tor's own ports are never exempted by *port number* (a trivial leak); the
  cgroup-v2 match is what protects Tor.

### Gateway mode (no root)

Gateway mode turns this machine into a **Tor access point**. You pick the SOCKS
port (always) and an optional HTTP CONNECT port, and choose who may reach them:

| "Allow from" | `SocksPolicy` / `HTTPTunnelPort` bind |
|---|---|
| This computer only | `127.0.0.1:<port>` |
| My local network | `0.0.0.0:<port>` + `SocksPolicy accept <lan-cidr>` |
| Anyone (public) | `0.0.0.0:<port>` + `SocksPolicy accept *` |

Other apps — or a phone/tablet on the same Wi‑Fi — then point at this machine:

```bash
curl --socks5-hostname 192.168.1.102:9150 https://check.torproject.org/api/ip
# {"IsTor":true,"IP":"…"}
```

> [!WARNING]
> If you choose "my local network" or "anyone", your Tor port is reachable by
> other devices. TorVeil ties Tor's lifetime to the app with a parent‑death
> watcher, so **Tor (and the open ports) die the instant the app exits** — even
> on a crash or `SIGKILL`. Only share on networks you trust.

Applied atomically with `nft -f`, and the privileged part is a tiny auditable
helper (`torveil.tunnelctl`) invoked through the launch-time root helper (or
`pkexec` as a fallback).

> [!IMPORTANT]
> **TorVeil asks for the administrator password once, when the app opens.**
> That one authorisation starts a small root helper
> (`torveil.helperd`, a UNIX socket only your user may connect to) that performs
> the privileged work — applying the tunnel firewall and the browser proxy
> policy — for the rest of the session. So Full-tunnel mode does **not** ask
> again mid-connect. If the prompt is ever missed there is also a
> **“Grant administrator rights”** button in the window, and **Relinquish
> admin rights** in the menu stops the helper immediately.

> [!IMPORTANT]
> **The tunnel can never outlive the app.** Applying it arms a *detached root
> supervisor* (`torveil.tunnelctl supervise`) that watches both the app and Tor
> and deletes the `inet torveil` table the moment either goes away — so a
> crash, a `SIGKILL`, or a logout can never leave you black-holed. The
> supervisor also **re-asserts** the rules if another tool (say, a second VPN)
> removes the table mid-session, and a boot-time unit clears any leftover table
> after a power loss. This was verified by killing the app with `SIGKILL` while
> the tunnel was up and watching the firewall disappear on its own.


---

## Project layout

```
torveil/
├── torveil/
│   ├── app.py            # GtkApplication entry point
│   ├── window.py         # main window (UI)
│   ├── controller.py     # orchestration off the UI thread
│   ├── tor_manager.py    # userspace Tor process lifecycle
│   ├── tor_control.py    # ControlPort client (NEWNYM, bootstrap, status)
│   ├── proxy_manager.py  # system proxy apply/revert (no root)
│   ├── policyctl.py      # Chrome/Firefox managed proxy policy (root)
│   ├── nftrules.py       # the nftables ruleset (single source of truth)
│   ├── tunnel.py         # transparent tunnel policy + watchdog (fallback)
│   ├── tunnelctl.py      # tiny privileged nft helper
│   ├── tunmode.py        # Arman-style TUN backend (sing-box + netstack)
│   ├── cleanip.py        # Cloudflare WARP clean-IP egress (port 9060/9061) + scoring/watchdog
│   ├── failover.py       # multi-upstream failover proxy (Arman > Vista > WARP on 10808)
│   ├── helperd.py        # one-password root helper (UNIX socket, session)
│   ├── admincheck.py     # named no-op helper for the launch-time prompt
│   ├── polkit.py         # find/start a polkit agent, request admin rights
│   ├── verify.py         # prove traffic exits through Tor
│   ├── config.py         # paths, ports, defaults
│   ├── brand.py          # identity / links (Nerdy Prince)
│   ├── selftest.py       # headless core self-test
│   ├── gatewaytest.py    # gateway mode on custom ports
│   ├── roundtrip.py      # connect → disconnect leaves nothing behind
│   ├── tunneltest.py     # tunnel mode end-to-end
│   ├── tunnelroundtrip.py# tunnel connect → disconnect via the Controller
│   ├── widgets/          # reusable GTK widgets
│   └── assets/style.css  # theme
├── vendor/tor/           # userspace Tor (installed, not committed)
├── docs/
│   ├── technical-reference.md   # deep dive: torrc, nftables, control proto
│   └── screenshots/
├── install.sh
└── README.md
```

---

## Verify it really works

Run the built-in, headless self-test — it starts Tor, waits for 100%
bootstrap, sends traffic through both ports, and asks check.torproject.org
whether the exit is a Tor node:

```bash
python3 -m torveil.selftest
```

A **PASSED** line means your traffic demonstrably exited the Tor network.

There are four deeper proofs, all runnable from the repo root (the last two
ask for admin rights through `pkexec`):

| Command | What it proves |
|---|---|
| `python3 -m torveil.selftest` | Tor starts, both ports work, exit is a Tor node (no root). |
| `python3 -m torveil.roundtrip` | GUI Connect → Disconnect leaves **no** proxy/firewall/process behind. |
| `python3 -m torveil.proxytest` | System proxy really carries traffic, including real Chrome and Firefox. |
| `python3 -m torveil.tunnelroundtrip` | Full tunnel redirects DNS + TCP + raw-IP traffic, then reverts cleanly. |

`bash scratch/run_tests.sh` runs all four in order and cleans up afterwards.

> [!IMPORTANT]
> TorVeil asks for the administrator password **once, at launch**, and reuses
> that authorisation for the whole session (browser policy + full tunnel). The
> browser policy and the tunnel then need no further prompt. If a prompt is ever
> dismissed, proxy mode still protects every other app and the activity log says
> the browser policy was skipped — press **Grant administrator rights** in the
> window to try again.

For the full technical background (torrc semantics, the canonical nftables
rulesets, the Tor control protocol, cgroup-v2 loop prevention, and how
`torghost`/`AnonSurf`/`Nipe` work), see
[docs/technical-reference.md](docs/technical-reference.md).

---

## Safety & legality

- TorVeil only ever proxies **your own** traffic on **your own** machine.
- It runs Tor in client-only mode — you are never an exit/relay for others.
- Full-tunnel mode edits the firewall; it is fully reversible and has a
  fail-safe, but you should still understand the rules above before enabling it.
- With the tunnel on, outbound IPv6 is **dropped** (Tor's Transport is
  IPv4-only).  That is deliberate: silently leaking IPv6 would defeat the
  whole point.
- Use it responsibly and in line with the laws that apply to you.

---

<!-- np-star -->
## ⭐ Like this project?

If this project was useful to you, please consider leaving a **⭐ star** on GitHub.

- ⭐ **Star on GitHub:** [https://github.com/Nerdy-Prince/TorVeil](https://github.com/Nerdy-Prince/TorVeil)
- 🐦 **Follow on X:** [@Nerdy_Prince1](https://x.com/Nerdy_Prince1)
- 💻 **More of my projects:** [github.com/Nerdy-Prince](https://github.com/Nerdy-Prince)

---

## Author

**Nerdy Prince**

- GitHub — https://github.com/Nerdy-Prince
- Twitter/X — https://x.com/Nerdy_Prince1

## License

MITNC-1.0 (**MIT + NO CLAUDE**) — see [LICENSE](LICENSE).
Prior MIT releases remain MIT for existing copies — see [LICENSE-MIT-PREVIOUS.txt](LICENSE-MIT-PREVIOUS.txt).

### Keep the clean IP after reboot

The egress can persist as a **systemd user service** (no root, no system routing):

```bash
python3 -m torveil.cleanip install-service --upstream socks5://127.0.0.1:10810
systemctl --user enable --now torveil-cleanip
```
