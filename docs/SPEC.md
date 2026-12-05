# xkey-android specification

> **Status: NORMATIVE** · Owner: xkey-android · Last verified: 2026-10-24
> The requirements contract for this project: what it is and every feature, with its requirements and status. [ROADMAP.md](../ROADMAP.md) agrees with the feature table below.

A feature listed here, in any status, is never deleted (not its docs, code or issues); removing or re-scoping one needs the owner's change to this file.

## Purpose

xkey-android is the Android phone-as-HSM companion to go-xkms: a Kotlin app that keeps its keys in Android Keystore, StrongBox when available.
It is an end-user application, not a library: no other project builds on its code. Its consumers are the `xkey` desktop CLI (`xkey device pair`, `xkey fido2 --backend phone`) and xkmsd, which uses the paired phone as a key backend (`BackendType "phone"`).
It couples to go-xkms only by wire compatibility with `go-xkms/xkey/pkg/pairing`, not by a Go import; that package is the desktop side of the wire contract.
On the phone itself it also signs, encrypts and verifies files and media, and serves passkeys through the Android credential manager.
The xkey application can dispatch webauthn to the phone for hardware backed keys and biometric login & user presence.
Provides passkey ability to android OS

## Boundaries

Owns:
- The Android side of the pairing protocol: the Noise responder, the BLE, USB and TCP transports, the `local.*` handlers and the `remote.*` initiators.
- Keystore-held keys, user verification, and the on-phone stores and screens listed under Features.
- Handles user logins via webauthn

Never does:
- Defines the wire contract. The two sides are kept compatible by hand; a change made on one side but not the other is a defect.
- Server-side pairing, key management or attestation verification; those belong to go-xkms.
- Exports private key material. Hardware keys share their public half only; software keys share material only if `exportable` and `shareable`.
- Cloud backup of app data.

## Features

| Feature | Status | Requirements | Detail |
|---|---|---|---|
| noise-pairing | shipped | Noise responder for `Noise_XX_25519_ChaChaPoly_SHA256` after the pre-handshake identity exchange, with the wire contract's prologue and counter nonces; static key in `EncryptedSharedPreferences`; JSON-RPC 2.0 base methods `ping`, `getInfo`, `generateKey`, `sign`, `loadKey`, `deleteKey`, `pairing.confirm`; the user approves each pairing; paired-device list and detail screens | `docs/noise-pairing/` |
| ble-transport | shipped | GATT peripheral advertising the xkey service; 7-byte fragment header (flags, sequence, total, length), MTU-aware; a foreground service keeps it advertising | `docs/ble-transport/` |
| usb-transport | shipped | USB accessory (AOA) with a 2-byte big-endian length prefix; shares the `StreamPairingSession` responder with TCP; an accessory detach closes the session and a reattach serves the desktop again | `docs/usb-transport/` |
| tcp-pairing | shipped | Loopback server on `:8444` behind the Settings toggle "TCP Pairing (ADB)", same framing as USB; enables the emulator and ADB end-to-end suites | `docs/tcp-pairing/` |
| device-attestation | shipped | Protocol version 2 of the pairing wire contract: a persistent Device Attestation Key attested once to an Android hardware root, a live ECDSA-P256 signature over the transcript, and a `DeviceFingerprint` that hashes the DAK's SPKI | `docs/device-attestation/` |
| hardware-backed-keys | shipped | `local.*` crypto: generate, sign, decrypt, symmetric encrypt and decrypt, ECDH, HMAC, public key, list, info, delete, key policy, key attestation, capabilities; StrongBox preferred, TEE fallback; `generateKey` returns `publicKeyDer` and `securityLevel`; ECDH needs API 31: from API 31 EC keys carry `PURPOSE_AGREE_KEY` and `local.getCapabilities` advertises ECDH, below it `local.ecdh` is refused | `docs/hardware-backed-keys/` |
| ed25519-keys | shipped | Ed25519 general keys in the Android Keystore from API 33 (`EdDSA`, COSE -8): `local.generateKey` returns SPKI DER, signing shares the ES256 path, `local.getCapabilities` names EdDSA only from API 33; legacy software Ed25519 keys are listed, refused for signing and deletable; the listing has no field to mark them cannot-sign | `docs/hardware-backed-keys/architecture.md` |
| exportable-symmetric-keys | shipped | `local.generateKey` with `exportable` makes a software-backed symmetric key whose material may be shared or synced; exportable asymmetric keys are refused; the desktop side of the contract is `go-xkms/xkey/pkg/pairing` | `docs/exportable-symmetric-keys/` |
| key-sharing | shipped | `local.sharePublicKey`, `local.shareSymmetric`, `local.importSharedKey`; per-key, per-peer sharing policies managed from the key detail screen | `docs/key-sharing/` |
| user-verification | shipped | Biometric auth mode, UV policy and session duration in Settings; a disabled mode for devices with no enrolled biometric, which auth-bound keys require; the user confirms the biometric prompt on the phone | `docs/user-verification/` |
| pin | shipped | The `local.pin*` family (set, verify, change, status, reset lockout), served over every transport | `docs/pin/` |
| piv | shipped | The `local.piv*` family (list slots, generate key, sign, import and get certificate), served over every transport; `remote.piv*` to the desktop | `docs/piv/` |
| oath | shipped | `local.oathAdd`, `oathGenerate`, `oathList`, `oathRemove`; TOTP codes match the desktop's | `docs/oath/` |
| passkey-provider | shipped | Android Credential Provider service handling create and get credential requests from the system credential manager, with an enable setting; real ceremonies pass against the go-xkms relying party | `docs/passkey-provider/` |
| fido2-phone-backend | in progress | CTAP2 over BLE so `xkey fido2 --backend phone` authenticates with keys on the phone after a biometric prompt there. Shipped today: `local.listFido2Credentials` and `local.signFido2Assertion` over the paired Noise session on BLE, TCP or USB; each credential's sharing policy decides what the connected desktop may see and use; a biometric prompt on the phone when user verification is requested; the UV flag reports only verification that actually happened. CTAP2 over BLE (#281): built and unit tested (FIDO GATT service 0xFFFD, GetInfo, GetAssertion, MakeCredential), not yet verified on a device; see docs/fido2-phone-backend/architecture.md | `docs/fido2-phone-backend/` |
| store-sync | shipped | One `SyncEngine` gathers and merges the trust store, OATH and passwords, inbound through `local.sync*` and outbound through `remote.sync*` and `RemoteSyncClient` | `docs/store-sync/` |
| desktop-backup-store | shipped | `local.createBackup` and `local.restoreBackup` hold a paired desktop's backups; backups round-trip | `docs/desktop-backup-store/` |
| remote-key-access | shipped | `remote.*` from phone to desktop reaches xkmsd backends through the desktop `Bridge`: key operations, sync and PIV; a router sends `remote.*` to the desktop and `local.*` to the phone | `docs/remote-key-access/` |
| trust-store-bootstrap | shipped | Fetches the platform CA bundle by the configured bootstrap methods from `/v1/ca/bootstrap` or `/acme/ca-bundle`; verifies IDevID certificates; trusted-CA screen | `docs/trust-store-bootstrap/` |
| certificate-authority | shipped | A local CA issues X.509 certificates by profile and tracks their lifecycle; certificate management screens | `docs/certificate-authority/` |
| password-vault | shipped | The phone's password store, synced with the desktop through `syncPasswords` | `docs/password-vault/` |
| contacts | shipped | Recipient public keys for encryption and signature verification, with import and export | `docs/contacts/` |
| file-operations | shipped | Sign, verify, encrypt and decrypt files received through the Android Share sheet | `docs/file-operations/` |
| media-signing | shipped | A foreground service watches MediaStore, hashes new photos and videos, signs them and stores the signature in the EXIF UserComment of a JPEG or in a `.xkeysig` file beside any other file; auto-sign toggle and key choice | `docs/media-signing/` |
| co-signing | shipped | Multi-party signing of media: phones co-sign by QR exchange, and the phone answers `cosign.request` from a paired device with `cosign.response` (it never sends a request); Android-only, not part of the desktop contract | `docs/co-signing/` |
| verified-media-viewer | shipped | Shows media with one coloured row per signer giving its verification result | `docs/verified-media-viewer/` |
| audit-log | shipped | Records security events in Room; audit screen and recent activity on the home screen | `docs/audit-log/` |
| release-signing | shipped | `assembleRelease` and `bundleRelease` sign with credentials outside version control and fail with a message when they are missing | `docs/release-signing/` |
| remote-backup-password | shipped | Send the required `password` on `remote.createBackup` and `remote.restoreBackup` (go-xkms#690) | `docs/remote-backup-password/` |
| password-vault-rpcs | shipped | Answer the nine `Password*` and six `SealStore*` methods the desktop sends over USB (go-xkms#692), including the per-user vault's new unlock body (#55) | `docs/password-vault-rpcs/` |
| phone-initiated-pairing | shipped | Answer `local.attestDevice` on sessions the phone opens and display the pairing SAS (go-xkms#1306) | `docs/phone-initiated-pairing/` |
| request-generation-echo | shipped | Echo a per-request `generation` in every pairing response, the phone half of the go-xkms#128 flag day | `docs/request-generation-echo/` |
| fido2-built-in-uv | shipped | A biometric-gated, verifiable "verify user" RPC so the desktop authenticator can issue a pinUvAuthToken through UV `local.verifyUser` per go-xkms#1716 | `docs/fido2-built-in-uv/` |
| protected-memory | shipped | `NoiseSession` zeroes the Noise static, ephemeral and session keys, and the handshake intermediates, with `fill(0)` once they are no longer needed; on Android's managed heap this is best-effort hygiene, not a guarantee, since the collector and the JCA objects may keep copies, and the class documentation states that limit | `docs/protected-memory/` |
| trusted-computing-enrollment | future | Android initiators for `remote.getTCGCSRIDevID`, `remote.activateCredential` and `remote.getAttestationQuote` (needs a Kotlin TPM2 credential-activation flow), and the `local.*` IDevID and TCG family, dormant on both sides (#459) | none |
| maintenance | standing | Dependency updates (dependabot and manual) and CI configuration changes (ci.yml template adoptions, workflow fixes) are worked on `row/317-maintenance` and land as PRs from it; no dependency or CI branch exists outside this row; the row stays open and carries no Dev complete milestone (owner decision 1234, #317) | `#317` |
| key-algorithm-parity | shipped | Key algorithms on a par with the desktop: PIV RSA 3072 (`0x05`) and RSA 4096 (`0x16`) with the desktop's wire names, `local.generateKey` takes the RSA modulus from `keySizeBits` (2048, 3072 or 4096; other sizes are INVALID_PARAMS), Key Management creates P-521, RSA 3072, AES-192 and HMAC-SHA384 keys, and `local.getCapabilities` lists ES512, AES192 and HMAC-SHA384; post-quantum keys are the pqc-keys row | `docs/piv/architecture.md` |
| pqc-keys | shipped | Post-quantum ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204, COSE -48, -49, -50) signing keys in `local.generateKey`, `local.sign`, `local.getPublicKey` (`der`, `pem`), `local.deleteKey`, `local.pivGenerateKey` and `local.pivSign`, each key software or hardware (`keyBacking`: `software` or `hardware`; absent picks hardware when the device makes the set): software keys are made with Bouncy Castle and stored only sealed by their own non-exportable Android Keystore AES-256-GCM key, with the key's user-authentication policy sealed beside the private key; hardware keys are Android Keystore ML-DSA keys from API 37, offered only for the sets the device's Keystore makes in the TEE or StrongBox, and `hardware` for any other set is FEATURE_UNAVAILABLE; `local.getCapabilities` lists the three sets in `algorithms` and the hardware-made ones in `hardwareAlgorithms`; the Key Management and PIV create dialogs offer a storage choice listing only what the device makes; ML-DSA keys are never exportable and never FIDO2 credentials; ML-KEM is out of scope (no decapsulation path: `local.decrypt` is RSA-OAEP, `local.ecdh` is ECDH) (owner decision, #338) | `docs/pqc-keys/` |
| tcp-adb-gate | shipped | T1: the TCP pairing server stays stopped while USB debugging (`Settings.Global.ADB_ENABLED`) is off, whatever the setting says; the setting keeps its default of off; every enable is an audit event (#441) | [docs/enterprise-policy/](enterprise-policy/) |
| desktop-tcp-opt-in | planned | T2, desktop side: the desktop relay and TCP transport refuse unless a `phone.tcp_transport_enabled` key (default off) or an explicit flag enables them; policy field `phone_allow_tcp_transport` with `lock_phone_transport_policy` (#442) | [docs/enterprise-policy/](enterprise-policy/) |
| usb-host-probe | planned | U1, desktop side: a USB mode of the desktop conformance probe on the AOA host transport, and a udev rule for the AOA IDs 18d1:2d00-2d05 (#443) | [docs/enterprise-policy/](enterprise-policy/) |
| usb-live-run | planned | U2: a live AOA run on a dedicated test phone (Native USB Mode on, accessory prompt tapped by hand, every probe family), results recorded in `docs/usb-transport/`; needs U1 (#444) | [docs/enterprise-policy/](enterprise-policy/) |
| usb-desktop-scheme | planned | U3, desktop side: a `usb://` scheme in the desktop CLI for the store methods; the vault verbs stay with password-vault-rpcs (#445) | [docs/enterprise-policy/](enterprise-policy/) |
| signed-policy-envelope | planned | E1: the signed security-officer policy file shared with the desktop: canonical policy JSON signed ES256 by the SO key, with `kid`, a monotonic `policy_serial`, `org_id`, validity dates and `phone_*` fields; depends on the desktop project's signed policy file (sign and import), which lands there first (#446) | [docs/enterprise-policy/](enterprise-policy/) |
| policy-golden-fixture | planned | E2: one shared golden policy fixture parsed by a unit test here and on the desktop; each side ignores the other's fields; needs E1 (#447) | [docs/enterprise-policy/](enterprise-policy/) |
| enterprise-policy-store | planned | E3: verify the signed policy, pin the SO key at first import or from a managed-configuration pin, refuse a lower serial, apply the locks to transports, user verification, attestation and trusted verified-boot keys, key creation, sharing, sync and backup; locked Settings states; audit; removal only by wiping the app; needs E1 (#448) | [docs/enterprise-policy/](enterprise-policy/) |
| policy-carriers | planned | E4: deliver the signed policy by Android managed configuration (`so_policy`, `so_key_pin`; unit tests with an injected bundle only) and by user import (file or QR); needs E3 (#449) | [docs/enterprise-policy/](enterprise-policy/) |
| policy-desktop-push | planned | E5: `local.setPolicy` over the paired Noise session carries the signed policy from a desktop; the phone verifies it as E3 does; needs E3 (#450) | [docs/enterprise-policy/](enterprise-policy/) |
| oidc-phone-passkey | planned | O1: documentation for signing in at an identity provider with the phone's passkey over the hybrid (BLE) flow (#451) | [docs/oidc/](oidc/) |
| oidc-dpop-signer | planned | O2, desktop side: depends on the desktop project's DPoP signer change (DPoP proofs through a generic signer) and a TPM-held DPoP key on the desktop (#452) | [docs/oidc/](oidc/) |
| oidc-phone-dpop-key | planned | O3: a non-exportable StrongBox P-256 DPoP key on the phone signs refresh-time proofs through `local.sign`, with user verification per policy (AWS DPoP login first); depends on the desktop project's DPoP signer change (O2); no refresh token is stored on or exported from the phone (#453) | [docs/oidc/](oidc/) |
| oidc-phone-gated-refresh | planned | O4: optional, built only on demand: the desktop's refresh token wrapped to a phone key, unwrapped per refresh after the user approves (#454) | [docs/oidc/](oidc/) |
| app-lock | shipped | L1: the app opens locked and unlocks with biometric or device credential; it locks again after an idle timeout (default 5 minutes, 1 to 60), on screen-off, and from a Lock action and a quick-settings tile; `AppLockMachine` holds the lock state, `AppLockGate` sends every screen but the prompt hosts to `AppLockActivity`, `AppLockTileService` is the tile and `AppLockSettingsRepository` stores the timeout and the screen-off switch (#455) | [docs/app-lock/](app-lock/) |
| app-lock-memory-wipe | shipped | L2: while locked no key list, OATH code, vault entry or contact is shown; in-memory secrets are wiped on lock; `FLAG_SECURE` on every screen with secrets; stored-secret reads from a paired desktop are refused while locked; `AppLockGate` hides each secret screen's content while the app is locked, `LockWipeRegistry` runs every registered wipe on each lock, `SecureScreens` sets `FLAG_SECURE` on the secret screens and their dialogs, and `RequestHandler` and `StreamPairingSession` refuse vault and OATH reads with `OPERATION_DENIED` while locked (#456) | [docs/app-lock/](app-lock/) |
| app-seal | shipped | L3: a sealed state that drops the app's wrapping keys until the user unseals with the device credential (a biometric alone does not unseal), and unsealing also unlocks; a sealed app serves nothing: paired-desktop requests over BLE, TCP and USB are refused with `OPERATION_DENIED`, FIDO requests over BLE and credential-provider requests are refused, and every screen routes to the unseal screen; the app seals from a Seal action, after a seal timeout (off by default, 1 to 24 hours) and at start after a reboot when seal on reboot is on; `AppSeal` and `AppSealState` hold the seal state, `AppSealKeyring` holds the data key and its two wrapped copies, `KeystoreAeadCipher` adds the v2 layer under that key to the stores, `AppSealMigration` moves the stores to v2, `UnsealActivity` unseals with the device credential and `AppLockSettingsRepository` stores the seal timeout and seal on reboot (#457) | [docs/app-lock/](app-lock/) |
| app-lock-policy | planned | L4: policy fields for the maximum idle timeout, seal timeout or seal on reboot, lock on screen-off, and requests while locked; depends on E1 (#458) | [docs/app-lock/](app-lock/) |

## Interfaces

- Pairing wire protocol: the base, `local.*`, `remote.*` and `cosign.*` families over BLE, USB and TCP; the desktop side is `go-xkms/xkey/pkg/pairing`.
- Android CredentialManager: passkey-provider.
- Android Share sheet (`ACTION_SEND`): file-operations.
- Android MediaStore: media-signing.
- Build and test: the `make` targets in [README.md](../README.md#available-targets).
- Wire-compatibility harnesses: `ProtocolIntegrationTest` here and `go-xkms/xkey/cmd/e2eprobe`.

## Release criteria

The Dev complete milestone (#23, target kind RC) is released in three stages: candidate, then staging, then production. It closes when:
- every milestone issue is closed, including the `docs/` spec-review scrub (#26);
- the `CI Gate` is green on `main`;
- `make integration-test` and the e2eprobe and WebAuthn suites pass on a device against the go-xkms candidate.
