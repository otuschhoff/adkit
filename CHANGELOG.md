# Changelog

All notable changes to `github.com/otuschhoff/adkit` are documented in this file.

## [v0.10.1] - 2027-01-02

### Added

- **Automatic principal password rotation over RFC 3244 (`kpasswd`)** (`kerberos`, `internal/kdc`, `internal/credential`, `internal/keytabfile`):
  - Added `kerberos.PasswordRotationOptions` on `kerberos.Options` (`Enabled`, `Interval` defaulting to 30 days, `Background`, `CheckInterval`, `PasswordLength` 12..128 defaulting to 64, `RetainPreviousKVNOs` defaulting to 1, `DisableRetainPreviousKVNOs`, `AdditionalPrincipals`, `KPasswdProvider`, `Strict`, `FailureBackoff`, `OnRotated`, and `Now`).
  - Added `(*kerberos.Credentials).RotatePassword`, `RotatePasswordIfDue`, `StartPasswordRotation`, and `RotationStatus`, plus standalone `kerberos.RotateKeytab` and `kerberos.ChangePassword` (with optional `ReturnGeneratedPassword` for external secret stores).
  - Supports both **short-running processes/cron jobs** (lazy key-age check on `Acquire` using keytab entry timestamps with file `mtime` fallback, plus automatic expired-keytab rescue on `KDC_ERR_KEY_EXPIRED`) and **long-running daemons** (`Background: true`, started lazily on first keytab `Acquire` or via `StartPasswordRotation()`, canceled and drained cleanly in `Close(ctx)` while keeping `New()` strictly I/O-free and goroutine-free).
  - Sequential TCP-framed RFC 3244 `kpasswd` exchange (port 464, never racing state mutations across DCs, pre-send dial failover only, `ErrKPasswdPostSend` on post-send disconnect) with strict `AP-REP` mutual authentication, post-change KDC verification pinned to the responding DC to capture authoritative `PA-ETYPE-INFO2` salts (including AD computer account salts) and KVNO, and structured redacted `*kerberos.KPasswdError` / `*kerberos.PasswordPolicy` reporting.
  - Hardened atomic private keytab publishing (`0600` on Unix / protected owner-private DACL on Windows, `O_NOFOLLOW`/reparse-point checks, round-trip verification, zeroing of all password/key/wire buffers via `clear(...)`) with cross-process sibling `.lock` serialization (`flock` / `LockFileEx`), double-checked key age inside the lock, multi-SPN key updates, prior-KVNO retention, and preservation of unrelated principals.
- **Server-side `kerberos.Acceptor` hot-reload** (`kerberos`):
  - Added `AcceptorOptions.AutoReload` and `(*kerberos.Acceptor).Reload()` so long-running GSSAPI servers seamlessly pick up rotated keytabs while erasing replaced key material and preserving the active keytab on reload failure.
- **Consumer & CLI ergonomics and LDAP self-password change** (`adclient`, `adcli`, `directory`):
  - Added `adclient.KeytabOptions.PasswordRotation` and `(*adclient.Client).RotatePassword`, `RotatePasswordIfDue`, `StartPasswordRotation`, and `RotationStatus`.
  - Added flag-friendly rotation fields on `adcli.CredentialConfig` (`AutoRotatePassword`, `PasswordRotationInterval`, `PasswordRotationBackground`, `PasswordRotationStrict`, `PasswordRotationLength`, `PasswordRotationRetainKVNOs`, `PasswordRotationDropPreviousKVNOs`, `PasswordRotationSPNs`) with fail-closed validation, `FallbackAttempts` propagation, and `adcli.GSSAPIPool` runtime-key fingerprinting.
  - Added `directory.ChangeUserPassword(ctx, mutator, userDN, oldPassword, newPassword)` issuing an atomic `[MS-ADTS]` LDAP `unicodePwd` `delete`+`add` self-service password change with encoded buffer zeroing.
- **Tests & Documentation** (`internal/testkdc`, `kerberos`, `adclient`, `adcli`, `directory`, `README.md`):
  - Added stateful offline KDC + RFC 3244 `kpasswd` test fixture (`internal/testkdc/kpasswd.go`) and comprehensive `-race` / `-shuffle` unit and conformity tests across all layers.
  - Documented auto-password rotation, `Acceptor` hot-reload, special cases, and operational/security guarantees in `README.md`.

### Dependencies

- Upgraded `github.com/otuschhoff/gokrb5/v9` from `v9.7.12` to `v9.7.14` across root, `pki`, and library-consumer modules.
- Upgraded `github.com/otuschhoff/adkit` in `pki/go.mod` from `v0.1.1` to `v0.10.0`.

## [v0.10.0] - 2026-12-29

- Exposed `AcceptorSession.Principal()` and wired shared cross-session AP-REQ replay cache on `kerberos.Acceptor`.

## [v0.9.0] - 2026-12-28

- Added `kerberos.BuildServiceSPN`, `adcli.GSSAPIExchange`, and `adcli.GSSAPIPool` SPN singleflight coalescing.

## [v0.8.0] - 2026-12-28

- Added `kerberos.NormalizePrincipalAndRealm` for optional principal/realm parsing and conflict checks.

## [v0.7.2] - 2026-12-28

- Added fail-closed `DisableDNSFallback` option on `adcli.GSSAPIOptions`.

## [v0.7.1] - 2026-12-28

- Used monotonic `uint64` sequence counter for deterministic `adcli.GSSAPIPool` LRU eviction.

## [v0.7.0] - 2026-12-28

- Added bounded singleflight `adcli.GSSAPIPool` with SPN caching and 1 MiB `Step` token cap.

## [v0.6.0] - 2026-12-28

- Added `adcli.GSSAPIInitiator`, `addns.CanonicalizeSPN`, `adcli.ResolveEnvKeytab`, and `keytab.InspectAndSelectAccount`.

## [v0.5.0] - 2026-12-28

- Added `BulkReadProfile`, `ClientConfig.BuildWithCredentials`/`Open`, `directory.UserIndex`, and `adclient.UserIndexCache`.

## [v0.4.0] - 2026-12-28

- Added `hostinfo.ResolveDomain`, IP-literal `HostDomain` guard, and `kerberos.SSPISupported`.

## [v0.3.0] - 2026-12-28

- Added cached/coalesced `Client.BaseDN` & `RootDSE`, auto-resolved `SearchUsers`/`SearchGroups`, and `SearchScope` (`domain`/`forest`).

## [v0.2.0] - 2026-12-28

- Added explicit `krb5` config KDC loader, service-account keytab selection, SSPI sessions, and user schema constants.

## [v0.1.1] - 2026-12-26

- Removed accidentally committed consumer test binaries and required published `adkit` in `pki/go.mod`.

## [v0.1.0] - 2026-12-26

- Initial standalone `adkit` release (extracted from `otuschhoff/adbind` `ad/v0.65.34`; `pki/v0.1.0` extracted from `pki/v0.2.18`).
