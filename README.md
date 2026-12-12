# mti-d2

A Rust implementation of the **MTI/D2** authenticated key agreement protocol and of one-pass **MTI-based key encapsulation mechanisms** on elliptic curves, including a working demonstration of a key forgery attack on the linear MTI KEM and of the hardened variants that resist it.

> Research and teaching code. Not audited, not constant-time end to end, not for production use.

## Contents

| Module | What it implements |
|---|---|
| `mti_d2` | The MTI/D2 protocol as typed state machines for the initiator and the responder, with point validation, mutual key confirmation and wire encoding of messages M1, M4, M6, M7 |
| `kem` | ECIES-KEM (ISO/IEC 18033-2), the linear ECIES-MTI-KEM with sender authentication, its forgery attack, and the hardened ECIES-KEM-A1 and ECIES-KEM-A2 |
| `suite` | Symmetric suites. `Nist` is SHA-512, HMAC-SHA-512, AES-256-CTR and AES-256-CMAC. `Gost` is Streebog-512 (GOST R 34.11-2012), HMAC-Streebog-512 (R 50.1.113-2016), Kuznyechik (GOST R 34.12-2015) in CTR mode and CMAC (GOST R 34.13-2015) |
| `group` | NIST P-256 points and scalars, encoding `bin(x) ‖ bin(y)`, validation |

## MTI/D2

Each party holds a long-term key `Q = [d]P` and picks an ephemeral key `E = [ξ]P`. The shared point needs one scalar multiplication per side.

```text
Q_AB = [ξ_A + d_A](Q_B + E_B) = [(ξ_A + d_A)(ξ_B + d_B)]P = [ξ_B + d_B](Q_A + E_A) = Q_BA
```

On its own this is the YAK protocol, which is open to man-in-the-middle attacks. MTI/D2 adds point checks and a confirmation exchange keyed by `x(Q_AB)` that binds both identities and both ephemeral points.

```text
 A                                                    B
 E_A = [ξ_A]P
                  M1 = (N_A, E_A)            ──────▶
                                                      check E_A, find Cert_A by N_A
                                                      Q_BA = [ξ_B + d_B](Q_A + E_A)
                                                      X ‖ Y = hmac(x(Q_BA), ID_A ‖ E_A ‖ ID_B ‖ E_B)
                ◀──────   M4 = (R_B, E_B, N_B)        R_B = enc(X, ξ_BA)
 check E_B, find Cert_B by N_B
 Q_AB = [ξ_A + d_A](Q_B + E_B), X ‖ Y as above
 R_A = enc(X, ξ_AB), P_A = enc(X, R_B) = ξ_BA
 T_A = mac(Y, ID_A ‖ P_A ‖ ξ_AB)
                  M6 = (R_A, T_A)            ──────▶  P_B = enc(X, R_A) = ξ_AB, check T_A
                ◀──────   M7 = (T_B)                  T_B = mac(Y, ID_B ‖ P_B ‖ ξ_BA)
 check T_B
 K = hmac(x(Q_AB), H1 ‖ ξ_AB ‖ ξ_BA)                  K = hmac(x(Q_BA), H1 ‖ ξ_AB ‖ ξ_BA)
```

Received ephemeral points must lie on the curve, must satisfy `x(E) ≠ x(Q)` for the sender's long-term key, and `Q + E` must not be the point at infinity or `±P`.

```rust
let (a, m1) = Initiator::<Nist, _>::start(&alice, &directory, b"bob", &mut OsRng);
let (b, m4) = Responder::handle_m1::<Nist, _>(&bob, &directory, &m1, &mut OsRng)?;
let (a, m6) = a.handle_m4(&m4, &mut OsRng)?;
let (key_b, m7) = b.handle_m6(&m6)?;
let key_a = a.handle_m7(&m7)?;
assert_eq!(key_a.as_bytes(), key_b.as_bytes());
```

## Key forgery on the linear MTI KEM

A natural way to add sender authentication to ECIES is to let the sender use `Q_AB = [ξ_A + d_A]Q_B`, so that the receiver computes `Q_BA = [d_B](Q_A + E_A)`. The static secret `Q* = [d_A d_B]P` then enters the shared point linearly, and an attacker can cancel it. Pick any `γ` and send

```text
E_I = [γ]P − Q_A    ⟹    Q_BI = [d_B](Q_A + E_I) = [γ]Q_B,
```

which the attacker computes from public data. The receiver accepts an attacker-chosen key as coming from A. The test `forgery_breaks_linear_mti_kem` runs this attack.

The hardened schemes make the dependence on `Q*` non-linear.

- **ECIES-KEM-A1** uses `Q_AB = [d_A + α ξ_A]Q_B` with the secret coefficient `α = hash(x(Q*) ‖ y(Q*)) mod q`.
- **ECIES-KEM-A2** uses `K_PSK = hash(Q*)` as a pre-shared key and derives `K = hmac(K_PSK, E_A ‖ [ξ_A]Q_B)`.

The test `forgery_fails_against_a1_and_a2` replays the same forged encapsulation against both and checks that the attacker's key is wrong.

```text
$ cargo run --example handshake
...
Key forgery against the linear ECIES-MTI-KEM
  attacker key         2da1a9353af34117da4bd72dd0fc6aba...
  B, ECIES-MTI-KEM     2da1a9353af34117da4bd72dd0fc6aba...  forged: true
  B, ECIES-KEM-A1      1aef331853e9550ad111813877b1eef0...  forged: false
```

## Implementation notes

- **Curve.** The protocol description targets the GOST curves of R 1323565.1.024-2019. RustCrypto has no implementation of them, so the crate uses NIST P-256. The protocol logic only needs point addition, scalar multiplication and x-coordinates.
- **IVs.** The description uses a fixed CTR IV. Both `R_A` and `R_B` are encrypted under the same key `X`, so this crate uses a different constant IV per direction to avoid keystream reuse inside a session.
- **Certificates.** Certificates are pre-distributed and looked up by serial number. Certificate transfer (messages M2, M3, M5) and CA signatures are left out.
- **Secrets** are zeroized on drop and tags are compared in constant time. Scalar multiplication comes from the `p256` crate.

## Tests

```bash
cargo test --all-features      # 19 tests
cargo test --no-default-features
cargo clippy --all-targets --all-features -- -D warnings
```

- 11 protocol tests cover honest runs with both suites, tampering with each message, a replaced ephemeral point, unknown serial numbers, a wrong peer identity, invalid and degenerate points, and wire encoding.
- 5 KEM tests cover correctness of all schemes, the forgery and its failure against A1 and A2, and sender binding.
- 3 known answer tests check Kuznyechik CTR and CMAC against GOST R 34.13-2015, Appendix A.2, and HMAC-Streebog-512 against R 50.1.113-2016.

## References

- D. N. Dobrina, A. Yu. Nesterenko. *Systematization of cryptographic key encapsulation mechanisms.* Proceedings of the XXIV International Conference “Algebra, Number Theory, Discrete Geometry and Multiscale Modeling”, Tula, 2025, pp. 84–90.
- T. Matsumoto, Y. Takashima, H. Imai. *On seeking smart public-key-distribution systems.* Trans. IECE Japan, 1986.
- F. Hao. *On robust key agreement based on public key authentication.* Security and Communication Networks, 2014 (the YAK protocol).
- ISO/IEC 18033-2:2006/Amd 1:2017, *Asymmetric ciphers.*
- NIST SP 800-56A Rev. 3, *Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography.*

## License

MIT
