[CarbonVPN](../README.md) / [Building](build.md) / Release Signing & Verification

# Independent Release Signing & Update Verification

CarbonVPN verifies release updates using an independent, zero-cost detached signature scheme built on standard .NET cryptography (**ECDSA NIST P-256 + SHA-256**, RFC 3279 DER). Even if the GitHub account or release files are compromised, existing clients refuse any unsigned, tampered, expired, downgraded, or wrongly signed update.

## 1. Architecture & Guarantees

Every signed release adds two small metadata files alongside the four build artifacts (`CarbonVPN-Setup-X.Y.Z-win-x64.exe`, `CarbonVPN-vX.Y.Z-win-x64.zip`, `mihomo-carbon-source.zip`, `SHA256SUMS.txt`):

| File | Role |
| --- | --- |
| `release.json` | Signed manifest containing `schemaVersion`, `project` (`MisterAnchous/CarbonVPN`), `version`, `tag`, `architecture` (`win-x64`), `issuedAtUtc`, `expiresAtUtc`, and exact `name`, `kind`, `size`, and `sha256` for every release artifact. |
| `release.json.sig` | Detached signature envelope (`schemaVersion`, `algorithm: "ECDSA-P256-SHA256"`, `keyId`, Base64 ASN.1 DER `signature`) computed over the **exact raw bytes** of `release.json`. |

### Enforcement rules

- **Compiled-in trust store:** Public keys (primary + pre-trusted reserve backup) are compiled into `src/CarbonVPN.Core/Services/ReleaseTrustKeys.cs`. Private keys never enter Git, logs, test artifacts, or GitHub Actions.
- **No key substitution over the network:** Unknown JSON fields (including `publicKey`, `jwk`, `x5c`) and duplicate JSON properties are rejected fail-closed in both `release.json` and `release.json.sig`. Clients never accept public keys from network responses, config files, environment variables, or CLI flags.
- **Double verification across the elevation boundary:** The unprivileged client verifies `release.json` + `release.json.sig` + downloaded file size and SHA-256 before handoff. For Program Files installations, the trusted elevated `CarbonVPN.exe --apply-update` process uses the selected bundle without querying Latest again. It independently re-verifies the detached signature, expiration, version monotonicity, and copied package bytes inside an `Administrators`/`SYSTEM`-only staging directory before launching the installer.
- **Strict fail-closed gates:** Unsigned releases, missing manifests/signatures, invalid signatures, untrusted or revoked keys, expired manifests (`now > expiresAtUtc`), tag/project/architecture mismatches, and automatic version downgrades (`candidate <= current`) are blocked unconditionally.
- **Preservation on failure:** If verification fails, the existing working installation is untouched. Portable self-updates also create an automatic rollback backup before mirroring files and restore it on copy or post-check failure.

> **Limitation (Windows Authenticode / SmartScreen):** This signature protects CarbonVPN's own updater and offline/manual verification without paid certificates. Windows Explorer and SmartScreen still classify the `.exe` installer as unsigned by Microsoft Authenticode.

---

## 2. One-Time Offline Key Setup (Project Owner)

Run on a trusted local machine (PowerShell 7+) with `-KeyDir` pointing **strictly outside any Git repository** (for example, an encrypted USB drive or VeraCrypt volume). `scripts/Release-Sign.ps1` refuses to generate or read private keys inside a Git tree.

```powershell
# 1. Generate independent primary and backup NIST P-256 keypairs (encrypted PKCS#8 + user-only NTFS ACL)
pwsh .\scripts\Release-Sign.ps1 -Action InitKeys -KeyDir "E:\OfflineVault\CarbonVPN-Keys"

# 2. Move the backup private key (*.backup*.key.pem) to separate cold offline storage.

# 3. Embed ONLY the public keys into src/CarbonVPN.Core/Services/ReleaseTrustKeys.cs
pwsh .\scripts\Release-Sign.ps1 -Action InstallPublicKeys -PublicKeysFile "E:\OfflineVault\CarbonVPN-Keys\public-keys.json"
```

Review `git diff src/CarbonVPN.Core/Services/ReleaseTrustKeys.cs` to confirm only `-----BEGIN PUBLIC KEY-----` blocks were added, then commit `ReleaseTrustKeys.cs`.

---

## 3. Releasing & Offline Signing Workflow

1. **Build & Attest in CI (`.github/workflows/release.yml`):**
   - Push tag `vX.Y.Z` (or dispatch `release.yml` with `publish_release=false`).
   - CI builds with exact pinned Go `1.26.11`, Node `24.15.0`, .NET `10.0.405`, and **Inno Setup `6.7.3`**, creates the separate reproducible `mihomo-carbon-source.zip`, generates `SHA256SUMS.txt` and unsigned `release.json`, attaches **GitHub Artifact Attestations** (`actions/attest-build-provenance`) on public repository builds, and uploads the workflow artifact `carbonvpn-vX.Y.Z-win-x64`.
   - The Windows runner verifies the staged inventory, tests upgrades from older portable releases, checks the window and tests Setup in a disposable directory. Keep a verified offline copy of the 2.1.2 archive for the additional mixed-installation test in `scripts/Test-PackageUpgrade.ps1 -Baselines`.
   - No GitHub Release is published yet. Publish from the matching version tag, using a successful Release build of the same commit.

2. **Inspect & Sign Locally:**
   Download the workflow artifact into `out/X.Y.Z/` (for example via `gh run download <RUN_ID> -n carbonvpn-vX.Y.Z-win-x64 -D out/X.Y.Z`), verify build provenance (`gh attestation verify`), and optionally compare with a local rebuild. Then sign `release.json` offline:

   ```powershell
   pwsh .\scripts\Release-Sign.ps1 `
     -Action Sign `
     -ReleaseDir ".\out\2.0.1" `
     -PrivateKeyPath "E:\OfflineVault\CarbonVPN-Keys\carbonvpn-release-primary-2026.key.pem" `
     -KeyId "carbonvpn-release-primary-2026"
   ```

   The tool verifies all artifact sizes and SHA-256 hashes against `release.json` before signing, writes `release.json.sig`, self-verifies it against `ReleaseTrustKeys.cs`, and prints the compact public JSON of `release.json.sig`.

3. **Verified Publication:**
   Dispatch `.github/workflows/release.yml` on tag `vX.Y.Z` with:
   - `publish_release = true`
   - `version = X.Y.Z`
   - `build_run_id = <RUN_ID>`
   - `release_signature = <public JSON from release.json.sig>`

   The `publish-signed-release` job runs `scripts/Release-Sign.ps1 -Action Verify -RequireConfiguredRepoKeys` automatically against the attested artifacts and compiled-in public keys. Publication via `gh release create` executes only after verification passes.

---

## 4. Key Rotation & Compromise Response

Every signed client ships with both the active `primary` public key and a pre-trusted cold `backup` public key.

To rotate away from a retired or compromised primary key (e.g. `carbonvpn-release-primary-2026`):

1. Generate a fresh next-generation backup keypair (e.g. `carbonvpn-release-backup-2027`) offline outside Git.
2. Prepare a `public-keys.json` promoting `carbonvpn-release-backup-2026` to role `primary`, adding `carbonvpn-release-backup-2027` as role `backup`, and listing `carbonvpn-release-primary-2026` in `revokedKeyIds`.
3. Run `Release-Sign.ps1 -Action InstallPublicKeys -PublicKeysFile ... -RevokedKeyIds carbonvpn-release-primary-2026`.
4. Build the new release and sign `release.json` using the **pre-trusted backup private key** (`carbonvpn-release-backup-2026.key.pem`).
5. Existing clients already trust `carbonvpn-release-backup-2026`, so they verify and install the rotation release cleanly; once updated, they permanently reject any future manifest signed by `carbonvpn-release-primary-2026`.

---

## 5. Manual Verification of the First Signed Release (Upgrading from v2.0.0)

`CarbonVPN v2.0.0` predates detached release signatures and does not perform ECDSA verification itself. When upgrading from `v2.0.0` to the first signed release, verify the downloaded directory manually before running the installer:

### Option A — Built-in PowerShell 7 script (recommended)

Download all 6 files of the release (`CarbonVPN-Setup-X.Y.Z-win-x64.exe`, `CarbonVPN-vX.Y.Z-win-x64.zip`, `mihomo-carbon-source.zip`, `SHA256SUMS.txt`, `release.json`, `release.json.sig`) into an empty folder `.\verify-release\` and run:

```powershell
pwsh .\scripts\Release-Sign.ps1 -Action Verify -ReleaseDir ".\verify-release" -ExpectedVersion "X.Y.Z" -CurrentVersion "2.0.0"
```

### Option B — GitHub Artifact Attestation verification (public builds)

```powershell
gh attestation verify ".\verify-release\CarbonVPN-Setup-X.Y.Z-win-x64.exe" --repo MisterAnchous/CarbonVPN
gh attestation verify ".\verify-release\CarbonVPN-vX.Y.Z-win-x64.zip" --repo MisterAnchous/CarbonVPN
gh attestation verify ".\verify-release\mihomo-carbon-source.zip" --repo MisterAnchous/CarbonVPN
```

### Option C — OpenSSL verification (independent tool)

Extract the expected public key PEM for `keyId` from `src/CarbonVPN.Core/Services/ReleaseTrustKeys.cs` into `carbonvpn-pub.pem`, decode the DER signature, and verify raw bytes of `release.json`:

```powershell
$sig = Get-Content ".\verify-release\release.json.sig" -Raw | ConvertFrom-Json
[IO.File]::WriteAllBytes(".\verify-release\release.sig.der", [Convert]::FromBase64String($sig.signature))
openssl dgst -sha256 -verify carbonvpn-pub.pem -signature ".\verify-release\release.sig.der" ".\verify-release\release.json"
```

After `Verified OK`, confirm the file sizes and `Get-FileHash -Algorithm SHA256` match the entries inside `release.json`.
