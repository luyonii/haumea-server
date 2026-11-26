# Commercial Release Hardening Chain

Post-build pipeline for the shipped loader binary. Standard commercial-software
release chain: compile/link, apply the licensed packer SDK, outer wrap
(optional), then Authenticode sign.

Order (strict): `cl` compile/link -> **VMProtect** -> (optional) **Themida** -> **Authenticode sign** -> distribute.

> Never apply VMProtect *after* Themida. VMProtect transforms source-level
> code regions; Themida wraps the final binary. VMProtect first, Themida outer.

---

## VMProtect (required)

Profile: **Ultra** on crypto entry points, **Mutation + Virtualization**
elsewhere.

Functions to protect:

| Protection                 | Function                              |
|----------------------------|---------------------------------------|
| Ultra                      | `crypto::aes256_gcm_decrypt`          |
| Mutation + Virtualization  | `main`                                 |
| Mutation + Virtualization  | `auth::authenticate`                  |
| Mutation + Virtualization  | `heartbeat::heartbeat_proc`           |
| Mutation + Virtualization  | `payload::load_and_execute`           |
| Mutation + Virtualization  | `pe_loader::map`                      |
| Mutation + Virtualization  | `sentinel::monitor_proc`              |
| Mutation + Virtualization  | `watermark::verify`                   |
| Mutation + Virtualization  | `canary::verify_data`, `canary::verify_code` |

VMProtect options:

- Debugger-presence check: **import on** (user-mode).
- Check integrity: **on**.
- Memory protection: **on**.
- VMProtect license system: **off** (we run our own).
- Pack output: optional; leave off if signing trips AV.

---

## Themida (optional outer wrap)

Only after VMProtect has run. Use the bundle output as Themida input.

- Memory image protection: **on** (both on-disk and in-memory).
- Environment integrity check: **off** (handled by `anti_vm`).
- Delphi/VB detection: **off**.
- Encrypt resources: **on**.
- Themida license system: **off**.

---

## Signing

Authenticode sign **after** VMProtect and Themida.

```powershell
signtool sign /fd SHA256 /a /tr http://timestamp.digicert.com /td SHA256 Project1.exe
```

Use an EV code-signing certificate — without it, VMProtect/Themida output
is almost always flagged by AV.

---

## Server bind baseline (audit #1/#10)

Before deploying the server against a new client build, set **all four**
`SECBLIND_EXPECTED_*` envs (the server fails closed at startup if any is empty).
They are folded into the `/auth/login` HKDF salt; see SERVER_SPEC.md `/auth/login`.

| env | value | source |
|-----|-------|--------|
| `SECBLIND_EXPECTED_RUNNING_DIGEST` | 64 hex | `Project1.exe --print-baseline` on a clean reference machine (final, post-pack binary) |
| `SECBLIND_EXPECTED_ANTI_DEBUG_MASK` | `00000000` | clean reference machine (no debugger) |
| `SECBLIND_EXPECTED_ANTI_HOOK_MASK` | `00000000` | clean reference machine (no API hooks) |
| `SECBLIND_EXPECTED_TOOL_DETECT_MASK` | `00000000` | clean reference machine (no analysis tools) |

`SECBLIND_EXPECTED_ANTI_VM_MASK` is **no longer used** — `anti_vm` was removed
from the HKDF salt (it false-positives on dev / Hyper-V / VBS hosts). It stays
boot-scanned and reported as a heartbeat WARN only; do not set this env.

To get the running digest, run the **shipped** binary once on a clean reference
machine and copy the printed line verbatim into the server environment:

```
Project1.exe --print-baseline
SECBLIND_EXPECTED_RUNNING_DIGEST=<64 hex chars>
```

This runs only the code-integrity sampling sequence (no gates, no auth, no
heartbeat) and exits 0. The value is deterministic for a given binary — re-run
to confirm it matches before deploying. Re-extract it on every client rebuild.

The three bound detection masks are **zero on a legitimate machine**, so the
operator normally sets them to `00000000` — no extraction step is required for
them.

`Project1.exe --print-masks` prints **all four** masks (anti_debug, anti_hook,
tool_detect, anti_vm) for ops diagnostics. `anti_vm` is still useful to see even
though it no longer enters the salt: a non-zero value just confirms the host is
virtualised, which now only produces a heartbeat WARN, not a login rejection.

## Reproducibility

- Pin the exact VMProtect and Themida versions in CI.
- Record SHA-256 of each stage output (post-link, post-VMProtect,
  post-Themida, post-sign) for provenance.
- Build inputs (source commit, toolchain version, `.vmp` profile file,
  `.tmd` project file) must be checked in.
