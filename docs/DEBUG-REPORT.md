# TorVeil — Full Debug Report (tunnel "closes by itself")

**Date:** 2026-12-12 · **Version:** 1.0.4
**Reported symptom:** "The tunnel closes by itself after a while, for no
apparent reason. Debug the whole project, start to finish."

This is the honest, end-to-end result of a full audit: what was actually
broken, what was only *believed* to be broken, what was fixed, and how each
fix was proven.

---

## 1. Executive summary

The tunnel was **not** silently reverted by a logic bug in the watchdog during
normal running — a 20-minute live soak held steady (bootstrap 100 %, exit IP a
Tor node, no state change). The real, reproducible defect was in the **failure
path**, and it is severe:

> **Killing the GUI (crash, `SIGKILL`, logout) left the nftables table loaded
> while Tor died with the app → total network black-hole.**

That reproduces the report exactly: the tunnel "goes away" and the machine
stops working. A second, independent trigger was found too: **another VPN
running on the same machine (Arman VPN / Lantern, with a TUN device) touches
nftables and routes**, which can remove or bypass TorVeil's table.

Both are now fixed and proven. Proxy and Gateway modes were re-verified as
well; nothing regressed.

| # | Finding | Severity | Status |
|---|---------|:--------:|:------:|
| 1 | GUI death ⇒ Tor killed ⇒ **firewall stays ⇒ black-hole** | 🔴 Critical | **Fixed** |
| 2 | In-app watchdog cannot revert (needs root) and would pop a prompt from a thread | 🟠 High | **Fixed** |
| 3 | External tool deletes the table mid-session ⇒ tunnel silently gone | 🟠 High | **Fixed** (self-heal) |
| 4 | Closing the window ran `pkexec` on the GUI thread (freeze risk) | 🟠 High | **Fixed** |
| 5 | Tunnel `revert` did not pass `--state-dir` ⇒ stale state file | 🟡 Medium | **Fixed** |
| 6 | Power loss mid-tunnel could leave the table across a reboot | 🟠 High | **Fixed** (boot unit) |
| 7 | Reconnect could leak one root supervisor per cycle | 🟡 Medium | **Fixed** |
| 8 | A stale stop-file could make a fresh supervisor exit immediately | 🟡 Medium | **Fixed** |

---

## 2. How the root cause was found

1. **Tor's own log gave the first clue.** The last line before the tunnel was
   gone was `[notice] Catching signal TERM, exiting cleanly.` Something
   *explicitly* SIGTERM-ed Tor — it did not crash.
2. **`/proc` check.** The app process that had launched that Tor was gone. The
   only component that SIGTERMs Tor on app exit is TorVeil's own parent-death
   watcher (`torveil/tor_manager.py`), which is correct — Tor *should* die with
   the app.
3. **The asymmetry was the bug.** Tor dies with the app (good, and required for
   Gateway safety), but the **firewall is owned by root**, and TorVeil's
   in-app watchdog dies *with the app too*, so nothing removed the table.
4. **Reproduced on demand.** With the tunnel up, `kill -9 <app-pid>` ⇒ Tor
   gone, table still loaded, `curl https://1.1.1.1/…` fails instantly
   (`Could not connect … 0 ms`). A black-hole, confirmed.

A GTK process abort (`SIGABRT` in `libadwaita` → `gtk_widget_allocate`) was
also found in `/var/crash`, i.e. a GUI crash is a *real* way to reach this
state — not hypothetical.

---

## 3. The fix — a detached root supervisor

Applying the tunnel now goes through a new subcommand, `tunnelctl supervise`:

* it applies the ruleset atomically (unchanged, still via `nft -f -`),
* then **double-forks** a tiny root monitor that reparents to `init` and
  survives the app,
* the monitor ticks once a second and removes the table + state files when
  **either the app OR Tor** disappears,
* it also **re-asserts** the ruleset if the table is deleted out from under it
  (self-heal), and it only ever touches `inet torveil`.

Supporting changes:

* A password-free **Disconnect**: the app drops a `tunnel_stop` file; the
  monitor removes the table within a second, so disconnecting never depends on
  a warm polkit cache.
* A **boot-time unit** (`torveil-cleanup.service`, installed by `install.sh`)
  that deletes any leftover table before the network comes up.
* On **relaunch**, `app.py` also cleans up a leftover table/state in the
  background.

### Why a monitor process instead of `prctl(PR_SET_PDEATHSIG)`

`PR_SET_PDEATHSIG` binds to the *creating thread*, and Tor is launched from a
worker thread through `systemd-run --scope` — the flag fires immediately (as
was seen in an earlier session) or never. A detached, explicit monitor is
deterministic on every path.

---

## 4. Verification log (all reproduced on this machine)

| Test | Command | Result |
|---|---|---|
| Core | `python3 -m torveil.selftest` | **PASSED** |
| Proxy round-trip | `python3 -m torveil.roundtrip` | **PASSED** — exit `37.221.208.71`, clean revert |
| Proxy + browsers | `python3 -m torveil.proxytest` | **PASSED** (earlier) |
| Gateway (custom 9152/9153) | `python3 -m torveil.gatewaytest` | **PASSED** — SOCKS/HTTP/LAN all `is_tor=True`, ports closed after |
| Tunnel round-trip | `python3 -m torveil.tunnelroundtrip` | **PASSED** — DNS+TCP+raw-IP via Tor, clean revert |
| **Crash-proofing** | `scratch/test_supervisor.py` | **PASSED** — `SIGKILL` the app ⇒ table auto-removed, internet back |
| **Lifecycle** | `scratch/test_lifecycle.py` | **PASSED** — 2× connect/disconnect, no table/supervisor/state leak |
| **Self-heal** | delete table as root while up | table **re-appears** within ~2 s |
| **Disconnect (no prompt)** | stop file + supervisor | table removed in ≤1 s, no password |
| Tor long-run soak | 20 min, probe every 10 s | `running=True`, `progress=100`, `is_tor=True` throughout |

Live tunnel proof with no proxy configured:

```
$ env -u http_proxy -u https_proxy -u ALL_PROXY \
    curl -4 -sS --max-time 10 https://1.1.1.1/cdn-cgi/trace | grep loc=
loc=DE
```

---

## 5. The "another VPN" factor

`arman-vpn-tun.service`, `lanternd.service` and a `arman-vpn` TUN interface
(`198.18.0.1/30`) are running on this machine. Their binaries contain
`nftables`, `iptables` and route-manipulation code (sing-box / `pkg/tcpip`), so
they *can* intervene in the very tables and routes TorVeil depends on. This is
a plausible second cause of an intermittent drop. TorVeil is now defensive:

* if a foreign tool deletes our table, the supervisor restores it;
* the tunnel is IPv4 + DNS redirection and matches Tor by **cgroup**, so it
  survives other users' rules as long as the table itself is intact.

> **Recommendation:** run the full tunnel with the other VPN(s) stopped, or in
> a session where they are not managing routes, to avoid two tools fighting
> over the default route and nftables.

---

## 6. Files touched

* `torveil/tunnelctl.py` — `supervise` subcommand, detached monitor,
  self-heal, supervisor pid/stop files, robust `revert`.
* `torveil/tunnel.py` — apply via `supervise`; password-free `revert` via the
  stop file; watchdog no longer pops prompts from a thread.
* `torveil/app.py` — background cleanup of a leftover tunnel on launch.
* `torveil/window.py` — `close-request` no longer runs `pkexec` on the GUI
  thread; signals the supervisor instead.
* `install.sh` + `scratch/torveil-boot-cleanup.sh` — boot-time recovery unit.
* `scratch/test_supervisor.py`, `scratch/test_lifecycle.py` — regression tests.
* `README.md`, `docs/technical-reference.md` — documented §3.8.

All tests were run with cleanup afterwards: no table, no supervisor, no Tor,
proxy off, direct internet restored.

---

## 7. v1.0.4 — second pass (Gateway port bug, tunnel hardening, exit country)

Reported after the first pass:

1. *"Close and reopen the app and it still says the port is in use."* **Real
   bug, reproduced and fixed.** If the app was closed while Gateway was active,
   the leftover Tor kept holding the ports, and `GatewayConfig.availability()`
   reported *our own* listener as a conflict. Now TorVeil asks `ss` who owns the
   port; if it is our own Tor it is **reclaimed**, and if the running Tor's
   config no longer matches what we want (ports/scope/country changed) it is
   **restarted** cleanly. Verified end to end: `RESTART-WITH-GATEWAY OK ✔`.
2. *"The gateway port feature is buggy."* Added a full port-change test:
   connect on 9152/9153, switch to 9162/9163, reconnect — old ports close, new
   ones serve real Tor, all ports close on disconnect.
   `GATEWAY PORT-CHANGE OK ✔`.
3. *"I think the full tunnel is buggy too."* Found a genuine fault: the
   `redirect` rules also matched **IPv6**, but Tor's TransPort/DNSPort only
   listen on IPv4 — so IPv6 lookups were redirected into a dead socket. Every
   redirect is now guarded with `meta nfproto ipv4`; IPv6 is still dropped (no
   leak). Re-validated with `nft -c` (rc=0).
4. **Fewer password prompts:** the polkit action now uses `auth_admin_keep`, and
   the tunnel apply goes through the branded action, so a second connect within
   the timeout does not re-prompt.
5. **New feature — choose the exit country.** `ExitNodes {CC}` + `StrictNodes 1`
   with a local GeoIP file, applied from a dropdown. Verified live: US -> exit
   `204.8.96.141` (country `US`), DE -> `109.71.252.97` (`DE`), JP ->
   `172.234.92.148` (`JP`). The confirmation uses **Tor's own GeoIP**, not an
   external service.

### Test matrix (v1.0.4)

| Test | Result |
|---|---|
| Proxy round-trip | **PASSED** |
| Gateway (custom 9152/9153) | **PASSED** — SOCKS/HTTP/LAN all `IsTor` |
| Gateway restart with leftover Tor | **PASSED** — port reclaimed, no false "in use" |
| Gateway port change (9152→9162) | **PASSED** — old closed, new serve Tor |
| Port reuse after TIME_WAIT | **PASSED** |
| Exit country US / DE / JP | **PASSED** — confirmed via Tor GeoIP |
| Tunnel ruleset syntax | **PASSED** — `nft -c` rc=0 |
| GUI widgets (country + gateway) | **PASSED** — headless GTK smoke test |

---

## Appendix — v1.0.6/1.0.7 admin-prompt root cause

`pkexec` (polkit 127) does **not** implement `--action`. TorVeil ran
`pkexec --action <id> <program>`; pkexec treated `--action` as the program to
run and exited rc 127 (`Cannot run program --action`), which the caller
mis-reported as "authentication cancelled" — so the password dialog was never
attempted. Fixed by relying on the `.policy` `exec.path` annotation, adding a
long-lived root helper (`torveil.helperd`) for one-prompt-per-session, a manual
"Grant administrator rights" button, and a `block_udp` chain so the full tunnel
fails closed on non-DNS UDP. See `TorVeil-v106-admin-fix.md`.
