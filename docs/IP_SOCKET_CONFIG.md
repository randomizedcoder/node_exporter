# Design Doc: Configurable IP Socket Options (TTL, Hop Limit, DSCP) for `node_exporter`

Status: Draft
Author: dave.seddon.ca@gmail.com
Target repos: [`prometheus/node_exporter`](https://github.com/prometheus/node_exporter), [`prometheus/exporter-toolkit`](https://github.com/prometheus/exporter-toolkit)
Branches: `ttl` (in both forks)

## Introduction

`node_exporter` exposes host metrics over an HTTP endpoint scraped by Prometheus. By default, every IP packet that leaves the exporter is stamped with the operating system's defaults for two IP-header fields:

- **IPv4 TTL / IPv6 Hop Limit** — the hop counter that bounds how many routers a packet can traverse. Linux defaults to 64, which is far more than any typical Prometheus deployment needs.
- **IPv4 ToS / IPv6 Traffic Class** — the byte that carries the 6-bit DSCP (Differentiated Services Code Point) used for QoS classification. Linux defaults to 0 (CS0, best-effort) on application sockets.

This document proposes adding configuration knobs that let operators clamp these fields on the exporter's listening socket. There are two motivations:

1. **Defense-in-depth security via low TTL.** A TTL of 2 means packets die after two router hops. If firewalls, ACLs, or network segmentation ever fail open, scrape responses still cannot escape the immediate L3 neighborhood. The exporter becomes incapable of leaking metric data across the wider network even when other controls misbehave.
2. **QoS classification via DSCP.** Operators running Prometheus on networks with traffic shaping or differentiated services need to mark scrape traffic with a specific DSCP codepoint (e.g. CS2 for OAM/management, AF11 for low-priority bulk, etc.) so that intermediate equipment classifies and queues it correctly.

Both knobs touch the same IP header, use the same Go socket-option mechanism (`net.ListenConfig.Control` + `setsockopt`), have the same kernel inheritance properties on Linux (the option set on the listening socket is inherited by every accepted connection including the SYN-ACK), and have the same platform support matrix. Bundling them in one design is therefore natural.

Because `node_exporter` does not own its HTTP listener directly — it delegates to `github.com/prometheus/exporter-toolkit/web.ListenAndServe` — the substantive change must land in `exporter-toolkit`. Once landed there, every Prometheus exporter that uses the toolkit (`blackbox_exporter`, `snmp_exporter`, `mysqld_exporter`, `node_exporter`, …) gains the feature for free. This document is the canonical design spec; a tighter upstream-targeted companion lives at [`prometheus/exporter-toolkit:docs/ip-socket-config-design.md`](https://github.com/prometheus/exporter-toolkit/blob/master/docs/ip-socket-config-design.md).

## Table of contents

- [Introduction](#introduction)
- [Background and terminology](#background-and-terminology)
- [Goals and non-goals](#goals-and-non-goals)
- [User-facing configuration](#user-facing-configuration)
- [Step 1 — Toolkit: add config plumbing](#step-1--toolkit-add-config-plumbing)
- [Step 2 — Toolkit: socket-control function](#step-2--toolkit-socket-control-function)
- [Step 3 — Toolkit: wire into `ListenAndServe`](#step-3--toolkit-wire-into-listenandserve)
- [Step 4 — Toolkit: tests](#step-4--toolkit-tests)
- [Step 5 — Toolkit: documentation](#step-5--toolkit-documentation)
- [Step 6 — `node_exporter`: minimal integration](#step-6--node_exporter-minimal-integration)
- [Step 7 — Platform support and edge cases](#step-7--platform-support-and-edge-cases)
- [Step 8 — Upstream contribution](#step-8--upstream-contribution)
- [Summary](#summary)

## Background and terminology

### TTL and Hop Limit

**IPv4 TTL** (`Time To Live`) is an 8-bit field in the IPv4 header. Every router that forwards the packet decrements it by one; when it reaches zero, the packet is discarded and an ICMP "time exceeded" message is returned to the sender. Originally intended to bound packet lifetime in time; now used purely as a hop counter.

**IPv6 Hop Limit** is the renamed, semantically identical field in the IPv6 header. Same 8-bit width, same decrement-on-forward, same drop-at-zero behavior. The accompanying ICMPv6 message is "hop limit exceeded in transit".

**Why no TTL=0?** RFC 1122 §3.2.1.7 explicitly forbids hosts from sending datagrams with TTL=0 ("A host MUST NOT send a datagram with a Time-to-Live (TTL) value of zero"). On Linux, `setsockopt(IP_TTL, 0)` is overloaded by the kernel to mean "use the per-route default" (typically 64), not "send TTL=0" — so passing 0 wouldn't actually do what an operator might intuitively expect. Even if the kernel did honor 0 literally, the first router would decrement to -1 and discard. The minimum *useful* TTL is therefore **1** (packet dies at the first router; reach is limited to the local L2 segment). This design treats values 1–255 as configured TTLs and reserves `0` purely as the "not configured" sentinel.

**Why `uint8` for TTL and Hop Limit?** The wire field is exactly one byte. Using `uint8` in our Go code (instead of `int`) eliminates negative values at the type level — the compiler refuses them, so we don't need runtime checks for `< 0`. The full valid-input range 1–255 is exactly `uint8`'s range. The sentinel `0` is the one `uint8` value that's invalid as a configured TTL anyway, so the type does double duty: it forbids the impossible (negative) and reserves the meaningless (zero) as our sentinel. A small `int(value)` cast is needed at the `unix.SetsockoptInt` call site, since the kernel API speaks `int`.

### DSCP and the ToS byte

The 8-bit `Type of Service` byte in the IPv4 header (renamed `Traffic Class` in IPv6) is split into two fields per RFC 3260:

- **Upper 6 bits — DSCP** (Differentiated Services Code Point). Values 0–63. Examples: `0` = CS0 / Best Effort, `8` = CS1, `16` = CS2, `26` = AF31, `46` = EF / Expedited Forwarding.
- **Lower 2 bits — ECN** (Explicit Congestion Notification). Managed by the kernel per packet for ECN-capable TCP connections (RFC 3168). Userspace should not touch these.

When `setsockopt(IP_TOS, n)` is called with an 8-bit value, the kernel takes the upper 6 bits as the persistent DSCP for outbound packets and continues to manage the lower 2 ECN bits dynamically. So to set DSCP value `d`, we call `setsockopt(IP_TOS, d << 2)`.

DSCP `0` (CS0) is a perfectly valid configured value — it's the default forwarding class and the most common operator choice if any value is set at all. This is the key asymmetry with TTL: for DSCP, zero is a real value, so the "not configured" sentinel must be something *else*.

**Why `int` (not `uint8`) for DSCP?** Because DSCP=0 is a valid configured value, we need a sentinel that lives *outside* the value space. With `int`, `-1` is the natural choice — obviously invalid and easy to read. With `uint8` we'd have to pick something like `255` ("invalid since DSCP max is 63") which is uglier and less self-documenting. We accept the asymmetry between knobs (`uint8` for TTL/Hop Limit, `int` for DSCP) because each type matches its own semantics. On the YAML surface, the field being absent (`*uint8` or `*int` pointer is nil) means "not configured" regardless.

### "Outbound" for an HTTP server

An HTTP server doesn't initiate packets the way a client does, but it still emits them: TCP SYN-ACK during connection accept, TCP data segments carrying response bodies, TCP ACKs, and FINs. All of these are subject to whatever TTL and DSCP are stamped on the socket they were sent from.

### Kernel inheritance

On Linux, socket options set on a TCP listening socket — including `IP_TTL`, `IP_TOS`, `IPV6_UNICAST_HOPS`, and `IPV6_TCLASS` — are inherited by sockets returned from `accept(2)`. This is the property that makes the listener-side approach viable: set the option once at bind time, and every subsequent accepted connection (including its SYN-ACK) carries the configured value. See `accept(2)`, `ip(7)`, and `ipv6(7)` for the authoritative statement.

### Go's pre-bind hook

Go's standard library exposes the listening socket's file descriptor before `bind(2)` via `net.ListenConfig.Control`:

```go
type ListenConfig struct {
    Control func(network, address string, c syscall.RawConn) error
    // ...
}
```

`c.Control(func(fd uintptr) { ... })` gives access to the FD long enough to call `setsockopt(2)` via `golang.org/x/sys/unix.SetsockoptInt`. This is the idiomatic way to set socket options in Go without forking the standard library.

## Goals and non-goals

**Goals**

- Operator can clamp the IPv4 TTL on the exporter's listening socket.
- Operator can clamp the IPv6 Hop Limit on the exporter's listening socket.
- Operator can set the DSCP codepoint on outbound packets (applied uniformly to IPv4 ToS and IPv6 Traffic Class).
- Configuration via CLI flag, environment variable, *or* the YAML web-config file.
- Sensible behavior for the three listener flavors the toolkit supports: regular TCP, VSOCK, and systemd socket-activated.
- Zero behavior change when the operator doesn't set any of the knobs.

**Non-goals**

- Setting these fields on *outbound* connections the exporter itself initiates. The `ntp` collector already has its own `--collector.ntp.ip-ttl` flag at `collector/ntp.go:40`; that pattern stays.
- ECN management. The kernel manages ECN bits per packet for ECN-capable TCP; this design explicitly does not touch them.
- Per-connection dynamic TTL or DSCP (e.g., different values per client IP). Single value applied at bind.
- IPv4 ToS legacy bits (precedence, "Minimize Delay", etc.). Modern operators use DSCP; legacy ToS semantics are deprecated by RFC 2474.
- Setting these options on multicast traffic. Exporters do not multicast.
- Path MTU discovery interactions. Low TTLs may cause ICMP-based PMTUD to misbehave on long paths; operators choosing TTL=2 already understand they're scoping reach.

## User-facing configuration

Three input layers with precedence **CLI flag > environment variable > YAML web-config > built-in default**. Kingpin's `.Envar()` natively links a flag to an env var, so "flag" and "env var" share an underlying variable; if both are provided, the flag wins.

### Knobs

| Knob | Flag | Env var | YAML field | Configured range | "Not configured" sentinel |
|---|---|---|---|---|---|
| IPv4 TTL | `--web.ipv4-ttl` | `WEB_IPV4_TTL` | `ip_socket_config.ipv4_ttl` | **1–255** | flag default `0`; YAML field absent |
| IPv6 Hop Limit | `--web.ipv6-hop-limit` | `WEB_IPV6_HOP_LIMIT` | `ip_socket_config.ipv6_hop_limit` | **1–255** | flag default `0`; YAML field absent |
| DSCP | `--web.dscp` | `WEB_DSCP` | `ip_socket_config.dscp` | **0–63** | flag default `-1`; YAML field absent |

### Validation

`getConfig()` validates at load time and fails fast on bad input:

- **TTL / Hop Limit:** any value outside 1–255 (including `0` if explicitly set as a configured value via YAML, or `-1`, `256`, etc.) → error with the config file path. The CLI flag default of `0` is the "not configured" sentinel; if the operator passes `--web.ipv4-ttl=0` explicitly that has the same effect as not passing it. Negative values via CLI are rejected.
- **DSCP:** any value outside 0–63 → error. The flag default of `-1` is the "not configured" sentinel; passing `--web.dscp=-1` is rejected (operator should just omit the flag).

These validation rules are described in the YAML block's comments inside `web-config.yml` so operators don't need to discover them by experiment.

### Example YAML block (in `web-config.yml`)

```yaml
# Optional. Controls IP-header fields on the exporter's listening socket.
# Each field is optional; omitting a field means "use the kernel default".
ip_socket_config:
  # IPv4 TTL for outbound packets. Valid: 1-255. Lower values restrict
  # packet propagation distance. Omit (or 0) to use the kernel default (typically 64).
  ipv4_ttl: 2

  # IPv6 Hop Limit for outbound packets. Valid: 1-255. Same semantics as ipv4_ttl.
  ipv6_hop_limit: 2

  # DSCP codepoint applied to both IPv4 ToS and IPv6 Traffic Class. Valid: 0-63.
  # Common values: 0 (CS0/best-effort), 8 (CS1), 16 (CS2), 26 (AF31), 46 (EF).
  # Omit to leave the kernel default (CS0). ECN bits (lower 2 bits of ToS) are
  # managed by the kernel and are NOT touched by this setting.
  dscp: 16
```

### Example invocations

```sh
# TTL clamp to 1 hop, no DSCP marking
./node_exporter --web.ipv4-ttl=1 --web.ipv6-hop-limit=1

# DSCP only, all knobs via env vars
WEB_DSCP=46 ./node_exporter

# Everything via YAML
./node_exporter --web.config.file=/etc/node_exporter/web-config.yml
```

### Definition of done — configuration

- [ ] Three flags appear in `--help` output with help text describing the valid range and the security/QoS rationale.
- [ ] Three env vars documented in toolkit and node_exporter README.
- [ ] `ip_socket_config:` block documented in `exporter-toolkit/docs/web-configuration.md` with annotated example.
- [ ] Out-of-range values rejected with a clear startup error referencing the config file path.
- [ ] Precedence verified by integration test: flag > env > YAML > default.

## Step 1 — Toolkit: add config plumbing

Extend the existing types in `exporter-toolkit/web/`:

- `FlagConfig` (`tls_config.go` near line 68) gains three pointer fields with types matching each knob's semantics:
  - `WebIPv4TTL *uint8` (kingpin default: `0` = not configured; impossible to set negative)
  - `WebIPv6HopLimit *uint8` (kingpin default: `0` = not configured; impossible to set negative)
  - `WebDSCP *int` (kingpin default: `-1` = not configured; needs a sentinel outside 0–63)
- Top-level `Config` (`tls_config.go:45`) gains `IPSocketConfig IPSocketConfig \`yaml:"ip_socket_config"\``.
- New struct using pointer fields so "absent" is distinguishable from "explicit zero":

```go
type IPSocketConfig struct {
    IPv4TTL      *uint8 `yaml:"ipv4_ttl"`
    IPv6HopLimit *uint8 `yaml:"ipv6_hop_limit"`
    DSCP         *int   `yaml:"dscp"`
}
```

Type rationale: `uint8` for TTL/Hop Limit makes negative values a compile-time impossibility and exactly matches the 8-bit wire field. DSCP stays `int` because `0` is a valid configured value (CS0), so the not-configured sentinel must live outside the value range; `-1` (int) is cleaner than `255` (uint8) for that purpose.

- `getConfig()` (around `tls_config.go:119`) validates each non-nil field:
  - `IPv4TTL`, `IPv6HopLimit`: must be in 1–255.
  - `DSCP`: must be in 0–63.
  - Errors include the config file path.

- `kingpinflag.AddFlags` (`kingpinflag/flag.go:28`) registers three flags with `.Envar(...)` fallback.

A small precedence helper consolidates the logic in one place. Since the two TTL fields use `*uint8` and DSCP uses `*int`, we use a Go 1.18+ generic so both share one implementation:

```go
// effective returns the configured value, applying flag > YAML precedence.
// flagVal may be nil or equal to flagSentinel meaning "not configured by flag/env".
// yamlVal is nil when the YAML field is absent. Returns (value, isSet).
func effective[T comparable](flagVal *T, flagSentinel T, yamlVal *T) (T, bool) {
    var zero T
    if flagVal != nil && *flagVal != flagSentinel {
        return *flagVal, true
    }
    if yamlVal != nil {
        return *yamlVal, true
    }
    return zero, false
}
```

Call sites:

```go
v4ttl, v4set := effective[uint8](flags.WebIPv4TTL, 0, cfg.IPSocketConfig.IPv4TTL)
v6hop, v6set := effective[uint8](flags.WebIPv6HopLimit, 0, cfg.IPSocketConfig.IPv6HopLimit)
dscp, dscpSet := effective[int](flags.WebDSCP, -1, cfg.IPSocketConfig.DSCP)
```

### Definition of done — Step 1

- [ ] `FlagConfig` exposes the three new `*int` fields.
- [ ] `Config` exposes `IPSocketConfig` with `*int` YAML-tagged fields.
- [ ] `kingpinflag.AddFlags` registers all three flags with env-var fallback.
- [ ] `getConfig()` validates ranges and returns wrapped errors citing the config file path.
- [ ] `effective` (or equivalent) consolidates precedence.
- [ ] Unit tests cover every precedence path for every knob.

## Step 2 — Toolkit: socket-control function

Add a build-tagged set of files under `exporter-toolkit/web/`:

- `socket_options_linux.go` (`//go:build linux`) — real implementation using `golang.org/x/sys/unix`.
- `socket_options_bsd.go` (`//go:build freebsd || darwin || dragonfly || netbsd || openbsd`) — same code; identical constants in `x/sys/unix`.
- `socket_options_other.go` (`//go:build !linux && !freebsd && !darwin && !dragonfly && !netbsd && !openbsd`) — returns nil after a one-time warn-level log.

Common signature:

```go
func applySocketOptions(network string, c syscall.RawConn, opts socketOptions) error

type socketOptions struct {
    IPv4TTL      uint8  // 0 means "do not set"
    IPv6HopLimit uint8  // 0 means "do not set"
    DSCP         int    // negative means "do not set"
}
```

Linux/BSD body (sketch):

```go
var setErr error
ctrlErr := c.Control(func(fd uintptr) {
    if opts.IPv4TTL > 0 && (network == "tcp" || network == "tcp4") {
        // Cast uint8 -> int at the syscall boundary; kernel API speaks int.
        if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, int(opts.IPv4TTL)); err != nil {
            setErr = fmt.Errorf("set IP_TTL=%d: %w", opts.IPv4TTL, err)
            return
        }
    }
    if opts.IPv6HopLimit > 0 && (network == "tcp" || network == "tcp6") {
        if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(opts.IPv6HopLimit)); err != nil {
            setErr = fmt.Errorf("set IPV6_UNICAST_HOPS=%d: %w", opts.IPv6HopLimit, err)
            return
        }
    }
    if opts.DSCP >= 0 {
        tos := opts.DSCP << 2  // upper 6 bits = DSCP, lower 2 bits = ECN (left for kernel)
        if network == "tcp" || network == "tcp4" {
            if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, tos); err != nil {
                setErr = fmt.Errorf("set IP_TOS for DSCP=%d: %w", opts.DSCP, err)
                return
            }
        }
        if network == "tcp" || network == "tcp6" {
            if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_TCLASS, tos); err != nil {
                setErr = fmt.Errorf("set IPV6_TCLASS for DSCP=%d: %w", opts.DSCP, err)
                return
            }
        }
    }
})
if ctrlErr != nil {
    return ctrlErr
}
return setErr
```

For dual-stack `[::]:port` listens (`network == "tcp"` with an IPv6 address), **both** v4 and v6 options are set; the kernel applies the appropriate one per outbound packet (v4 options apply to v4-mapped traffic; v6 options to native v6).

Errors from `setsockopt` are surfaced — never swallowed — because silent fallback would defeat both security and QoS purposes.

### Definition of done — Step 2

- [ ] Three platform-split source files compile cleanly under `GOOS=linux,freebsd,darwin,windows`.
- [ ] `applySocketOptions` signature stable across platforms.
- [ ] Linux implementation correctly calls `IP_TTL`, `IPV6_UNICAST_HOPS`, `IP_TOS`, `IPV6_TCLASS`.
- [ ] DSCP shift (`<< 2`) is correct; ECN bits not touched.
- [ ] Non-Unix platforms log exactly one warn-level message at startup when any IP socket option is configured.
- [ ] `setsockopt` failure surfaced as a `Listen` error, not swallowed.

## Step 3 — Toolkit: wire into `ListenAndServe`

Modify three code paths in `tls_config.go`:

**Regular TCP** (currently `tls_config.go:323` `net.Listen("tcp", address)`): replace with

```go
lc := net.ListenConfig{
    Control: func(network, address string, c syscall.RawConn) error {
        return applySocketOptions(network, c, opts)
    },
}
listener, err = lc.Listen(context.Background(), "tcp", address)
```

where `opts` is built from `effective(...)` calls earlier in `ListenAndServe`.

**VSOCK** (currently `tls_config.go:316–321`): VSOCK has no IP header — neither TTL, Hop Limit, nor DSCP applies. If any of the three knobs is configured and the listen address starts with `vsock://`, log an info-level message ("ignoring IP socket options on VSOCK listener at %s") and proceed without applying anything. Don't error out — operators may have a mix of TCP and VSOCK listeners under one configuration.

**Systemd socket activation** (currently `tls_config.go:297–306`): listeners come pre-bound from `activation.Listeners()`, so `ListenConfig.Control` doesn't apply. Apply options post-hoc:

```go
for _, ln := range listeners {
    if tcpLn, ok := ln.(*net.TCPListener); ok {
        f, err := tcpLn.File()  // dups the FD
        if err != nil { return err }
        if err := applySocketOptionsToFD(f.Fd(), opts); err != nil {
            f.Close()
            return err
        }
        f.Close()  // close the dup; original listener unaffected
    }
}
```

Non-TCP systemd listeners (Unix domain, etc.) are skipped with a debug log.

### Definition of done — Step 3

- [ ] Regular TCP path uses `net.ListenConfig.Control` and applies all configured options pre-bind.
- [ ] VSOCK path logs and skips, never errors when options are configured.
- [ ] Systemd path duplicates the FD, applies options via `setsockopt`, closes the dup.
- [ ] TLS-wrapped path verified to preserve all options (no extra work — `tls.NewListener` is transparent).
- [ ] No regression in existing `ListenAndServe` tests.

## Step 4 — Toolkit: tests

The toolkit's existing test style is **light-to-moderate**: table-driven YAML validation via `TestYAMLFiles` (`tls_config_test.go`) with regex-matched error patterns and `web/testdata/*.yml` files; real `net.Listen` + dial-in behavior tests like `TestBasicAuthCache` (`handler_test.go`); plain `t.Fatalf`/`t.Errorf` (no testify); no existing `getsockopt` testing; no `GOOS` matrix in CI (Linux only). The test plan below matches that style — two additions, no new mocking infrastructure.

### 4a. Validation: extend `TestYAMLFiles`

Add 4 bad testdata files (one per validation rule) and 1 good testdata file to `web/testdata/`. Wire them into the existing `testTables` slice and `ErrorMap` in `tls_config_test.go`:

| Testdata file | Content | Expected error regex |
|---|---|---|
| `web_config_ipv4_ttl_zero.bad.yml` | `ip_socket_config: {ipv4_ttl: 0}` | `ipv4_ttl must be in range 1-255` |
| `web_config_ipv4_ttl_high.bad.yml` | `ip_socket_config: {ipv4_ttl: 256}` | (YAML parse error — uint8 overflow — or our range error if parsed as int first) |
| `web_config_dscp_neg.bad.yml` | `ip_socket_config: {dscp: -1}` | `dscp must be in range 0-63` |
| `web_config_dscp_high.bad.yml` | `ip_socket_config: {dscp: 64}` | `dscp must be in range 0-63` |
| `web_config_ip_socket.good.yml` | full valid config with TTL=2, hop_limit=2, dscp=46 | (no error; serves successfully) |

This is the cheapest meaningful coverage: it exercises `getConfig` validation against the same operator-facing surface as every other YAML field in the toolkit, with zero new test machinery.

### 4b. Behavior: one new Linux-gated table-driven test

New file `web/socket_options_linux_test.go` (`//go:build linux`). Single test function:

```go
func TestApplySocketOptions_Inheritance(t *testing.T) {
    cases := []struct {
        name      string
        network   string // "tcp4", "tcp6", or "tcp" for dual-stack
        addr      string
        v4ttl     uint8
        v6hop     uint8
        dscp      int  // -1 = not configured
        wantV4TTL int  // 0 = don't check
        wantV6Hop int  // 0 = don't check
        wantToS   int  // -1 = don't check; otherwise expected (dscp << 2) on lower byte
    }{
        // Positive + boundary coverage for TTL (min, mid, max)
        {"ipv4_ttl_min",    "tcp4", "127.0.0.1:0",   1, 0, -1,   1, 0,  -1},      // boundary low + security extreme
        {"ipv4_ttl_mid",    "tcp4", "127.0.0.1:0",   7, 0, -1,   7, 0,  -1},
        {"ipv4_ttl_max",    "tcp4", "127.0.0.1:0", 255, 0, -1, 255, 0,  -1},      // boundary high
        {"ipv6_hop_mid",    "tcp6", "[::1]:0",       0, 4, -1,   0, 4,  -1},
        // Positive + boundary coverage for DSCP (min, mid, max)
        {"dscp_zero",       "tcp4", "127.0.0.1:0",   0, 0,  0,   0, 0,   0},      // corner: explicit 0 is configured
        {"dscp_mid",        "tcp4", "127.0.0.1:0",   0, 0, 46,   0, 0,  46 << 2}, // EF, real-world QoS value
        {"dscp_max",        "tcp4", "127.0.0.1:0",   0, 0, 63,   0, 0,  63 << 2}, // boundary high
        // Combined / dual-stack
        {"all_options_v4",  "tcp4", "127.0.0.1:0",   3, 0, 16,   3, 0,  16 << 2},
        {"dual_stack_all",  "tcp",  "[::]:0",        2, 2, 26,   2, 2,  26 << 2}, // corner: both v4 and v6 options applied
    }
    for _, tc := range cases {
        t.Run(tc.name, func(t *testing.T) {
            // 1. Build a ListenConfig with the same Control hook our feature installs.
            // 2. lc.Listen(...). Assert success.
            // 3. getsockopt on the *listener* FD via (*net.TCPListener).SyscallConn() — verify
            //    IP_TTL / IPV6_UNICAST_HOPS / IP_TOS / IPV6_TCLASS match expected (mask ECN).
            // 4. In a goroutine, net.Dial the listener's address.
            // 5. Accept, getsockopt on the *accepted* connection's FD via (*net.TCPConn).SyscallConn().
            // 6. Assert same values — this is the load-bearing inheritance claim.
        })
    }
}
```

Nine subtests, one function, ~120 lines of test code. Exercises every code path that matters with explicit boundary coverage (TTL=1, TTL=255, DSCP=0, DSCP=63) alongside positive mid-range values and the dual-stack corner case. Uses only stdlib + `golang.org/x/sys/unix` — no new test helpers.

### 4d. Case-coverage matrix

The matrix below makes the test plan auditable. Every category has at least one test contributing to it:

| Category | Covered by |
|---|---|
| **Positive** (typical valid inputs) | `ipv4_ttl_mid`, `ipv6_hop_mid`, `dscp_mid`, `all_options_v4`, `dual_stack_all`; the `web_config_ip_socket.good.yml` testdata file. |
| **Negative** (invalid inputs rejected at load time) | 4 bad-YAML testdata files in §4a: `ipv4_ttl_zero`, `ipv4_ttl_high`, `dscp_neg`, `dscp_high`. |
| **Boundary** (range edges, valid) | `ipv4_ttl_min` (TTL=1), `ipv4_ttl_max` (TTL=255), `dscp_zero` (DSCP=0), `dscp_max` (DSCP=63). |
| **Corner** (special semantics) | `dscp_zero` (explicit 0 IS configured, not silently skipped — proves `setsockopt(IP_TOS, 0)` is actually called); `dual_stack_all` (both v4 and v6 socket options applied on a single `[::]:0` listener). |
| **Attacker** (malicious / out-of-spec input) | Out-of-range integers covered by negative testdata. Negative-via-CLI for `*uint8` flags is impossible at the type level (kingpin's `Uint8()` parser rejects). YAML type-confusion (e.g. `ipv4_ttl: "abc"`, `ipv4_ttl: 999`) is yaml.v2's responsibility — it surfaces a parse error which `getConfig` already wraps. No fuzzing harness added: per knob the input space is a single 8-bit value, exhaustively covered by the boundary tests above. |

The "attacker" row is intentionally honest. For a feature whose inputs are three bounded integers parsed by yaml.v2 and validated by `getConfig`, the realistic malicious-input space is exhausted by the negative + boundary tests. No invented adversarial scenarios.

### Out of scope (justified omissions)

| Skipped test | Why |
|---|---|
| TLS-wrapped listener | `tls.NewListener` is std-lib transparent; testing it tests std-lib, not us. |
| VSOCK skip path | Requires vsock device support not present in toolkit CI. Manual smoke test instead (Step 7). |
| Systemd activation path | Requires systemd-activated FDs. Manual smoke test instead. |
| `setsockopt` error propagation | Would need a fake `syscall.RawConn` — no precedent in toolkit's test code; mocking surface adds more risk than it eliminates. |
| Cross-platform builds | Toolkit CI is Linux-only. Cross-compile check is a Makefile target / manual `GOOS=… go build`, not a unit test. |
| Precedence (flag > env > YAML) tested directly | Kingpin's `.Envar()` precedence is exercised by every other toolkit flag; not worth re-testing here. The `effective[T]` helper gets a tiny standalone table test (~20 lines) instead. |

### Definition of done — Step 4

- [ ] 5 new `web/testdata/web_config_*.yml` files exist and are wired into `testTables` and `ErrorMap`.
- [ ] `TestApplySocketOptions_Inheritance` lives in `web/socket_options_linux_test.go` with build tag `//go:build linux` and 9 passing subtests covering positive, boundary, and corner categories per the matrix in §4d.
- [ ] Small standalone table test for `effective[T]` covers the flag/yaml/default precedence paths.
- [ ] `go test ./web/...` clean on Linux CI.
- [ ] No new mocking infrastructure introduced; no new test dependencies in `go.mod`.

### Note on table-driven migration of existing tests

During the design we considered whether existing toolkit/node_exporter tests should be converted to table-driven form as part of this work.

- `tls_config_test.go` is already ~80% table-driven via `TestYAMLFiles` and is the only file directly relevant to this feature; our new validation cases plug into it as additional table rows.
- `handler_test.go` (4 separate test functions, ~257 lines) is a realistic conversion candidate. It is **proposed as an optional, isolated commit** on the same `ttl` branch — last commit before the PR is opened, clearly labeled in the commit message as optional. Reviewers can either accept the refactor or ask the author to drop the commit via `git rebase -i`; the feature commits before it stand alone either way. Details and refactor sketch in **Appendix A** of the [toolkit companion doc](https://github.com/randomizedcoder/exporter-toolkit/blob/ttl/docs/ip-socket-config-design.md).
- node_exporter collector tests are file-fixture-based (procfs/sysfs trees) and forcing them into table-driven form would fight the existing architecture. No conversion proposed there.

## Step 5 — Toolkit: documentation

- Update `exporter-toolkit/docs/web-configuration.md`: new section "`ip_socket_config`" with annotated YAML example, security and QoS rationale paragraphs, table listing which listener flavors honor each option, and the validation-rules note (TTL 1–255, DSCP 0–63).
- Update `exporter-toolkit/web/web-config.yml`: add a commented-out example block (the same one shown in this doc).
- Update `exporter-toolkit/CHANGELOG.md`: one-line entry under the next unreleased version covering both TTL and DSCP.

### Definition of done — Step 5

- [ ] `docs/web-configuration.md` includes the new section with example YAML and validation rules.
- [ ] `web-config.yml` ships with the commented example.
- [ ] `CHANGELOG.md` updated.
- [ ] Markdown lint clean.

## Step 6 — `node_exporter`: minimal integration

`node_exporter` itself needs almost no change. It already does:

```go
toolkitFlags := kingpinflag.AddFlags(kingpin.CommandLine, ":9100")          // node_exporter.go:203
// ...
if err := web.ListenAndServe(server, toolkitFlags, logger); err != nil {     // node_exporter.go:247
```

Once the toolkit registers the new flags inside `AddFlags`, they show up automatically in `node_exporter --help`. Concrete changes in this repo:

- Add this design doc at `docs/IP_SOCKET_CONFIG.md` (this file).
- Add a brief paragraph + flag table to the top-level `README.md` under the "Configuration" / "Security" section pointing to this doc and to `exporter-toolkit/docs/web-configuration.md`.
- Bump the `github.com/prometheus/exporter-toolkit` version in `go.mod` once the upstream PR is merged and tagged.

### Definition of done — Step 6

- [ ] `docs/IP_SOCKET_CONFIG.md` exists (this file).
- [ ] `README.md` references the feature.
- [ ] `go.mod` updated to the toolkit version that contains the feature.
- [ ] `node_exporter --help` shows `--web.ipv4-ttl`, `--web.ipv6-hop-limit`, and `--web.dscp` without any further code change.
- [ ] End-to-end smoke test: run `node_exporter --web.ipv4-ttl=2 --web.dscp=16`, `curl localhost:9100/metrics`, observe `TTL=2` and `tos 0x40` (DSCP 16 in upper 6 bits = `0x40`) in `tcpdump -i lo -nn -v port 9100`.

## Step 7 — Platform support and edge cases

| Platform | Status | Notes |
|---|---|---|
| Linux | First-class | CI-tested; load-bearing target. |
| FreeBSD, DragonFly, NetBSD, OpenBSD | Build-supported | Constants exist in `x/sys/unix`; no CI run yet. Manual verification welcome. |
| Darwin / macOS | Build-supported | Same as BSDs; useful for developer laptops. |
| Windows | No-op + warning | All three options silently skipped after a single warn-level log line. Note: Windows IP_TOS is also subject to the QoS API and may require registry tweaks even outside this exporter. |
| Other (Plan 9, JS/Wasm, etc.) | No-op + warning | Same as Windows. |

**Edge cases addressed:**

- **TLS:** `tls.NewListener` is a transparent wrapper. Options set on the inner TCP listener flow through. No special handling.
- **HTTP/2:** Same transport (TCP); no impact.
- **Dual-stack listeners (`[::]:port`):** all relevant v4 and v6 options set; kernel applies the appropriate ones per outbound packet.
- **VSOCK:** no IP layer; options ignored with an info log.
- **Systemd socket activation:** options applied post-bind via `(*net.TCPListener).File()` + `setsockopt`.
- **ECN bits:** never touched. The DSCP shift (`<< 2`) writes only the upper 6 bits; the kernel continues to manage the lower 2 ECN bits per packet for ECN-capable TCP connections.
- **`IPV6_V6ONLY`:** not modified by this feature.
- **Operator explicitly configures TTL=0:** rejected at config-load time (1–255 only).
- **Operator explicitly configures DSCP=0:** accepted; `setsockopt(IP_TOS, 0)` is called. Behaviorally identical to "kernel default" on a fresh system, but the explicit call is preserved for transparency.

### Definition of done — Step 7

- [ ] Cross-compile matrix succeeds: `GOOS=linux,freebsd,darwin,windows`.
- [ ] Windows path emits exactly one warning at startup, not per-request.
- [ ] VSOCK path verified to start successfully when any option is configured.
- [ ] Systemd path manually tested with a unit file using `ListenStream=`.
- [ ] DSCP wire value verified with `tcpdump` (ToS byte upper 6 bits match configured DSCP; lower 2 bits free for ECN).

## Step 8 — Upstream contribution

The toolkit change is a public API addition (new fields on `FlagConfig`, new YAML schema), so the established Prometheus process applies:

1. Post a short heads-up to `prometheus-developers@googlegroups.com` linking this design doc — recommended for any API-surface change per `exporter-toolkit/CONTRIBUTING.md`.
2. Sign commits with DCO (`git commit -s`).
3. Organize the `ttl` branch as a sequence of small, independently-revertable commits (one per design step). The optional `handler_test.go` table-driven refactor (see Appendix A of the toolkit companion brief) is the **last** commit, clearly labeled `[optional]` in its commit message subject. Reviewers can request it be dropped via `git rebase -i` without affecting the feature commits before it.
4. Open the PR against `prometheus/exporter-toolkit:master` from `randomizedcoder/exporter-toolkit:ttl`. PR description links to this design doc, links to the toolkit companion brief, and calls out the optional last commit explicitly so reviewers know they can drop it.
5. After merge + tag, bump `node_exporter`'s `go.mod` to the new toolkit version and open a PR against `prometheus/node_exporter:master` from `randomizedcoder/node_exporter:ttl`.

### Definition of done — Step 8

- [ ] Mailing-list heads-up posted; link archived in this doc.
- [ ] Toolkit `ttl` branch commits are linear, each independently revertable, with the optional refactor commit clearly labeled and placed last.
- [ ] Toolkit PR opened; PR description names the optional commit; all CI green; DCO clean.
- [ ] Toolkit PR merged; new version tagged.
- [ ] `node_exporter` PR opened referencing the merged toolkit PR.
- [ ] `node_exporter` PR merged.

## Summary

This feature adds three configuration knobs — `--web.ipv4-ttl`, `--web.ipv6-hop-limit`, and `--web.dscp` (plus env-var and YAML equivalents) — that let an operator set IP-layer header fields on the exporter's listening socket. TTL/Hop Limit (valid range 1–255; `0` reserved as the not-configured sentinel) provides defense-in-depth security by bounding how far any packet from the exporter can travel. DSCP (valid range 0–63) provides QoS classification by marking outbound packets with a specific codepoint, applied uniformly to IPv4 ToS and IPv6 Traffic Class while leaving ECN bits for the kernel to manage. The implementation belongs in `exporter-toolkit` so every Prometheus exporter benefits from a single change. On Linux the options are applied pre-bind via `net.ListenConfig.Control` and inherited by every accepted connection including the SYN-ACK; VSOCK listeners ignore them; systemd socket-activated listeners get them applied post-bind via `setsockopt`. Linux is the load-bearing platform; BSD/Darwin compile-supported; Windows is a no-op with a single startup warning.
