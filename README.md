# crypto-lab-pq-tls-handshake

## What It Is

Browser-based simulation of the TLS 1.3 key-exchange flow using the X25519MLKEM768 hybrid post-quantum key exchange specified in [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (IETF Standards Track, August 2026; named group codepoint 0x11EC).

This project demonstrates both sides of the key-exchange portion of TLS 1.3 entirely in-browser (no backend server) using the hybrid key exchange `X25519MLKEM768`. It does not model certificate authentication, Finished messages, or application traffic:

- Client key share construction:
  - `ML-KEM-768_pub (1184)` + `X25519_pub (32)` = `1216` bytes
- Server key share construction:
  - `ML-KEM-768_ciphertext (1088)` + `X25519_pub (32)` = `1120` bytes
- Hybrid secret:
  - `ML-KEM_shared (32)` + `X25519_shared (32)` = `64` bytes

Note the ordering: for `X25519MLKEM768` the ML-KEM share comes **first**, which
reverses the usual hybrid naming convention. RFC 10024 calls this out explicitly
and keeps it for historical reasons, so a hybrid implementation that concatenates
in name order will not interoperate.

The hybrid shared secret is fed into the standard TLS 1.3 key schedule (RFC 9846 Section 7.1) via `HKDF-Extract` and `HKDF-Expand-Label` exactly as TLS expects for `(EC)DHE` input.

A **"Why does this exist?"** intro and a hoverable glossary front the page: a sufficiently capable quantum computer running Shor’s algorithm could break X25519. Fault tolerance controls errors. Q-Day for this exchange would also require enough capacity and speed to compromise real keys in practice. ML-KEM-768 is designed to resist quantum attacks. The hybrid confidentiality goal assumes one component remains secure, independent key shares, correct validation, and a secure combiner and TLS integration. Load-bearing jargon (key share, encapsulate/decapsulate, ephemeral, named group, HKDF-Extract, traffic secret, codepoint) is inline-defined on first use.

## Exhibits

1. **Hybrid Key Exchange, Live** — step through the three stages (generate ephemeral keypairs → send the ClientHello, which jumps the wire inspector to the `0x11EC` named group → both sides independently derive the *same* 64-byte secret, shown side by side with a match check).
2. **Why Hybrid?** — the threat-scenario survival table: each adversary/failure mode against a plain Secure/Broken outcome, so "safe if either primitive holds" reads straight off the rows.
3. **Building the Hybrid Secret** — animates the 32-byte ML-KEM secret (purple) and 32-byte X25519 secret (blue) concatenating, in the RFC 10024 order, into the 64-byte hybrid value, which flows as one input into `HKDF-Extract` and out to the handshake and traffic secrets. Every hex preview is the real value derived this run — showing that the standard TLS 1.3 key schedule needs no redesign even though hybrid negotiation and wire encoding use a new named group.
4. **Size and Compute Impact** — measured key-share sizes and live compute timing, with a chart comparing the teaching TLS records against a 1460-byte example TCP payload budget for a 1500-byte IPv4 MTU and fixed headers without options.
5. **Wire Format Inspector** — a hex dump of the serialized teaching `ClientHello` fixture, with offsets computed from the displayed bytes. It omits certificate authentication’s `signature_algorithms` extension and PSK mode’s `pre_shared_key` extension (RFC 9846 §9.2).
6. **Deployment Reality** — current browser and CDN adoption, and the IETF codepoint story.

The demo performs actual key-exchange computations on local teaching fixtures:

- The **wire-format inspector** computes every byte offset and length from the teaching fixture, including the `0x11EC` group position.
- The **classical X25519 comparison** is serialized through the exact same encoder, so the size difference is genuinely measured rather than asserted.
- The **compute cost** is timed live in your browser with `performance.now()` over real keygen / encapsulation / decapsulation — reported as the minimum across samples. (The hybrid key shares add ~1.2 KB to the `ClientHello` and ~2.3 KB across both hellos. Neither this browser timer nor those byte counts tells us which cost dominates a real connection — that depends on MTU, RTT, loss, endpoint hardware and the complete handshake, and the UI says so.)
- All randomness comes from `crypto.getRandomValues` — a CI gate fails the build if `Math.random` ever appears in `src/`.

## When to Use It

Use this demo when you want to:

- Understand what modern browsers and CDNs are negotiating on real HTTPS connections today
- Teach hybrid PQ migration strategy for TLS 1.3 deployments
- Inspect byte-level handshake framing and the `0x11EC` group on the wire
- Study why TLS 1.3 key schedule logic does not need redesign for hybrid shared secrets
- Compare classical and hybrid handshake size/latency behavior in a single interactive tool
- Do NOT use this for production TLS — this is an educational simulation, not a hardened TLS stack. For production, use established libraries and runtimes.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-pq-tls-handshake](https://systemslibrarian.github.io/crypto-lab-pq-tls-handshake/)**

The demo runs both client and server sides of the X25519MLKEM768 key exchange used by TLS 1.3 in the browser. A wire-format inspector dumps a serialized teaching `ClientHello` fixture with every byte offset and length (including the `0x11EC` group position), a classical X25519 comparison serialized through the same encoder shows the measured size difference, and live `performance.now()` timing reports real keygen / encapsulation / decapsulation cost. The hybrid shared secret feeds the standard RFC 9846 key schedule unchanged, illustrating why the key schedule needs no redesign; the demo does not claim to implement certificate authentication, Finished messages, or a production TLS connection.

## What Can Go Wrong

- **Packetization**: a larger TLS record can span TCP segments. Actual payload size depends on path MTU, MSS and headers. IP fragmentation is distinct from TCP segmentation.
- **Implementation side-channels**: educational code in JavaScript/TypeScript is not constant-time and is not suitable for protecting long-term secrets.
- **Downgrade and interoperability pitfalls**: mismatched group support, extension handling, or middlebox tampering can force non-hybrid paths.
- **Future cryptanalytic surprises**: hybrid shared-secret confidentiality relies on at least one secure component and the combiner, implementation and integration assumptions.
- **Slow-link latency amplification**: larger hello messages can increase handshake latency more noticeably on constrained or high-loss networks.

## Real-World Usage

- `X25519MLKEM768` (`0x11EC`) is specified in the final Standards Track [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) (August 2026), superseding the earlier `draft-ietf-tls-ecdhe-mlkem` text. It replaces early deployment identifiers such as `X25519Kyber768Draft00` (`0x6399`, deprecated).
- In December 2026, [Cloudflare reported](https://blog.cloudflare.com/radar-2026-year-in-review/) hybrid post-quantum key agreement for nearly 73% of human HTTPS connections to Cloudflare, up from about 60% at the start of the year.
- Desktop Chrome 124 turned on an earlier hybrid with a Kyber draft (`0x6399`). [Chrome moved to X25519MLKEM768 in version 131](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html). Edge 131, Brave and Opera versions built on Chromium 131, and desktop Firefox 132 also [turn it on by default](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/browsers-and-post-quantum-cryptography/4579454).
- This makes hybrid PQ TLS one of the most broadly deployed post-quantum cryptographic mechanisms in active internet use.

## Further reading

The page and this list share `src/reading.json`. Run `npm run reading:write` after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records the bibliographic checks of each DOI.

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Hybrid key shares and combined secret.** K. Kwiatkowski, P. Kampanakis, B. E. Westerbaan and D. Stebila. Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3. RFC 10024, RFC Editor, 2026. [doi:10.17487/RFC10024](https://doi.org/10.17487/RFC10024). Defines the X25519MLKEM768 group used by this simulation.
- **Quantum attack on discrete logarithms.** P. W. Shor. Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer. SIAM Journal on Computing 26(5), 1997, pp. 1484–1509. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Gives polynomial-time algorithms for factoring and for discrete logarithms on a hypothetical quantum computer; “Why does this exist?” names this algorithm as the threat to X25519, and it is the attack behind the harvest-now-decrypt-later row of Exhibit 2.
- **Original KEM combiner paper.** F. Giacon, F. Heuer and B. Poettering. KEM Combiners. Public-Key Cryptography – PKC 2018, Springer, 2018, pp. 190–218. [doi:10.1007/978-3-319-76578-5_7](https://doi.org/10.1007/978-3-319-76578-5_7). Asks how to join several KEMs into one that stays secure while at least one of them does, and shows that a parallel combiner whose core function is a split-key pseudorandom function keeps IND-CCA security if one ingredient KEM has it: a formal account of the kind of “correct combination” that the table of Exhibit 2 assumes for its either-component rows.
- **Classical break of a post-quantum key exchange.** W. Castryck and T. Decru. An Efficient Key Recovery Attack on SIDH. Advances in Cryptology – EUROCRYPT 2023, Springer, 2023, pp. 423–447. [doi:10.1007/978-3-031-30589-4_15](https://doi.org/10.1007/978-3-031-30589-4_15). Recovers SIDH secret keys on a classical computer, the attack that took this isogeny-based post-quantum key exchange out of NIST’s standardization process: not an attack on ML-KEM, but the real precedent for the “Unexpected ML-KEM break” row of Exhibit 2, where the X25519 half still holds.
- **ML-KEM component.** National Institute of Standards and Technology (US). Module-Lattice-Based Key-Encapsulation Mechanism Standard. FIPS 203, 2024. [doi:10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203). Defines the ML-KEM primitive used in the hybrid exchange.
- **X25519 component.** A. Langley, M. Hamburg and S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). Defines the traditional key-exchange component.
- **Handshake and TLS key schedule.** E. Rescorla. The Transport Layer Security (TLS) Protocol Version 1.3. RFC 9846, RFC Editor, 2026. [doi:10.17487/RFC9846](https://doi.org/10.17487/RFC9846). Specifies the protocol containing the messages and key schedule illustrated here; this lab remains a teaching simulation.
- **Extract and expand.** H. Krawczyk and P. Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, RFC Editor, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). Defines the HKDF building block used in the schedule.
- **Curve status · Dec 2026.** Crypto Lab. Curve status · Dec 2026. [Dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md). Shared dated notice and source links.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [Hybrid Guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [Key Exchange](https://systemslibrarian.github.io/crypto-lab-key-exchange/)
- [PQ Rotation](https://systemslibrarian.github.io/crypto-lab-pq-rotation/)

<!-- END GENERATED RELATED DEMOS -->

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-pq-tls-handshake
cd crypto-lab-pq-tls-handshake
npm install
npm run dev
```

## Verification

```bash
npm run typecheck   # tsc strict, no emit
npm test            # crypto + handshake gates (RFC 8448 vectors, 100x round-trip, sizes, source scan)
npm run build       # type-check + production bundle
```

`npm test` runs every gate in `scripts/phase-checks.ts`, including the RFC 8448
no-PSK Early Secret and `HKDF-Expand-Label` test vectors, a 100-iteration
client/server agreement loop, exact key-share sizes (1216 / 1120 / 64 bytes),
TLS record-version and transcript-boundary checks, fail-closed secret agreement,
a live compute measurement, and a source scan that rejects `Math.random`. The same gates run in CI
(`.github/workflows/deploy.yml`) and **must pass before GitHub Pages deploys**.

## License

[MIT](LICENSE) © Paul Clark (systemslibrarian)

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Research scope review — November 2026

Sofía Celi et al., *Implementing and Measuring KEMTLS* (2021), https://eprint.iacr.org/2021/1019 — reinforced by Christian Paquin, Douglas Stebila and Goutam Tamvada, *Benchmarking Post-Quantum Cryptography in TLS* (2019), https://eprint.iacr.org/2019/1447, and Felix Günther, Simon Rastikian, Patrick Towa and Thom Wiggers, *KEMTLS with Delayed Forward Identity Protection in (Almost) a Single Round Trip* (2021), https://eprint.iacr.org/2021/725: shared-secret confidentiality is distinct from peer authentication and whole-connection security. Local minimum browser timings and modeled bytes do not rank end-to-end costs. Source: https://eprint.iacr.org/2021/1019 (pp. 5–8, 10–15). No KEMTLS protocol was added.
