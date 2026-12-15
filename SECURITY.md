# Security policy

QuicLib4Pascal is a QUIC library — a security-critical component. We take vulnerability reports seriously and are grateful to researchers who report them responsibly.

## Supported versions

`master` is the actively maintained branch and the source for all releases. Fixes land on `master` first and ship in the next tagged release, so `master` may already contain a fix that hasn't been released yet — please check against `master` before reporting an issue. Older tagged releases are not backported to.

## Reporting a vulnerability

**Please report security vulnerabilities privately — do not open a public issue, pull request, or discussion for a suspected vulnerability.**

Preferred channel: **GitHub private vulnerability reporting.** On this repository, go to the **Security** tab → **Report a vulnerability**.

A good report includes:

- the affected component (e.g. the packet and frame parser, the connection state machine, recovery and congestion control, flow control, address validation and tokens, stateless reset, key derivation and packet protection, the endpoint router, the `QuicLib.Net` sockets and threads, or the default TLS and crypto adapters) and version or commit;
- a clear description of the issue and its security impact (what an attacker can achieve);
- a minimal reproduction — a test case, a packet capture, or a short program — and the affected toolchain (Delphi or FreePascal, version, OS, architecture) where relevant;
- any suggested remediation, if you have one.

You do not need a working exploit — a credible analysis of a broken invariant is enough.

## What to expect

This is a solo-maintained open-source project, so responses are best-effort rather than covered by a formal SLA. In general you can expect:

- **Acknowledgement** of your report, typically within a few days.
- An initial **assessment** (is it a vulnerability, likely severity, affected versions) once it's been reviewed.
- **Coordinated disclosure.** We aim to develop and release a fix before public disclosure, and to coordinate timing with you. Our default embargo target is **90 days** from the initial report, shorter for issues under active exploitation and extendable by mutual agreement for complex fixes.
- **Credit** in the release notes, if you'd like it. Let us know if you'd prefer to remain anonymous.

## Scope

**In scope** — vulnerabilities in the QUIC stack this repository ships:

- the core (`QuicLib`): packet and frame parsing, the connection and endpoint state machines, loss recovery and congestion control, flow control, address validation and tokens, stateless reset, key update, 0-RTT handling, and the `TQuicLib` facade;
- the networking package (`QuicLib.Net`): `TQuicClient`, `TQuicServer`, `TQuicEventLoop`, the UDP sockets and the threads behind them;
- the default TLS and crypto adapters, and the use they make of TlsLib4Pascal.

Examples of the kind of thing we most want to hear about: an amplification beyond three times what an unvalidated address sent; a way to make a server hold unbounded memory; a parser over-read; accepting an unverified certificate; a 0-RTT path that hands replayable data to `Read`; key or nonce reuse.

**Out of scope / report elsewhere:**

- **Cryptographic primitive and TLS flaws** belong to [TlsLib4Pascal](https://github.com/Xor-el/TlsLib4Pascal) and its dependency — please report those there. A *misuse* of a correct primitive or of TlsLib4Pascal by QuicLib4Pascal is in scope here.
- **Deliberately insecure configuration** through a `Dangerous*` setting of TlsLib4Pascal working as documented is not a vulnerability. A way to reach an insecure state *without* such a setting is in scope.
- What the [security model](docs/security-model.md) lists as **left to the application**, and volumetric floods.
- General bugs, incorrect documentation, or feature requests with no security impact — please use the normal [issue tracker](https://github.com/Xor-el/QuicLib4Pascal/issues) for those.

## Learn more

The [security model](docs/security-model.md) documents the invariants this library is built on and where each is enforced — useful context for a report, and the map an auditor would start from.
