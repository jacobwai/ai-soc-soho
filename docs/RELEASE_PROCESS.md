# Release Process — Signed Tags & Licence Manifest (VERIFY V2/V12)

Date: 18 Dec 2026. Status: **process defined, not yet executed.**
No release tag exists, no signing key has been created, and nothing
has been signed. `cap.release.licence_manifest` (V2) and
`cap.release.signed_tags` (V12) remain **off**. This document is the
procedure to follow when Jacob decides to cut the first release; it
does not authorise creating a key or tag on its own.

## Principles (Contracts 11, D10)

- v1 install/upgrade is **manual against signed release tags**.
  Self-update is deferred; there is no auto-updater to compromise.
- A release is exactly: a signed annotated git tag + the per-tag
  licence manifest in that tree + licence texts/notices. Anything
  not in the manifest does not ship; anything unverified does not
  ship (`hardening/manifest.py` enforces this in code).
- Optional GNU components (Wazuh, Suricata, Fail2Ban, …) are
  **external**: owner-installed separately under their own licences,
  integrated only via published interfaces (files/APIs), never
  linked or redistributed by this project. Pinning one means
  recording its exact version/tag, edition, artifact digest,
  interface and licence expression in the manifest and flipping its
  entry to `verified` — per tag, not per product.
- Project code is AGPL-3.0-only. A modified Tier 1 collector offered
  over a network engages AGPL §13 (source offer to its users);
  re-assess in the manifest's `agpl13_assessment` before any hosted
  or modified-collector release. Legal review before any commercial
  distribution.

## Current manifest

`release/licence-manifest.json` (`v0.4.0-draft-unsigned`,
status `draft-unsigned-unverified`): the project itself is
`pending-tag`; all 19 optional/content entries are `unverified` and
`external`/`exclude` (TheHive/Cortex, Sysmon and the Security Onion
distribution excluded; no rulesets/feeds/GeoIP ship). Licence
strings marked `LicenseRef-Unverified` mean even the exact SPDX
expression is unpinned — that is deliberate honesty, not a defect to
paper over.

Check it any time (stdlib only, no network):

```sh
python3 scripts/verify_release.py            # draft check: must pass
python3 scripts/verify_release.py --release  # must FAIL until signed
```

The script validates the manifest, LICENSE (AGPL-3.0 text), NOTICE
(copyright + AGPL-3.0-only), the README test-count claim against
unittest discovery, secret-shaped strings in tracked files, and
that all 12 VERIFY capability flags default off.

## Signing key (to be created by Jacob, once)

1. Generate a dedicated Ed25519 release-signing key (not a personal
   login key), e.g. `ssh-keygen -t ed25519 -f ai-soc-release-signing`
   with a passphrase; store the private key offline / in a password
   manager. It never enters this repository, CI, or an LLM session.
2. Publish the public key fingerprint in this document and pin it in
   an `allowed_signers` file shipped with install instructions:
   `jacobwai@gmail.com namespaces="git" ssh-ed25519 AAAA…`
   (exact identity/namespace fixed at creation time).
3. Record custody: who holds the key, backup location (not the key),
   and the rotation/revocation procedure below. Update this section
   in the same commit that first uses the key.

## Cutting a release (per tag)

1. Freeze the tree; run the full suite and
   `python3 scripts/verify_release.py` — both green.
2. Update `release/licence-manifest.json`: set the real
   `release_tag`, move the project entry to `verified` only once
   the tag exists (its digest is the tagged git tree, recorded in
   the tag annotation), pin/flip any optional component actually
   being claimed, refresh `agpl13_assessment`.
3. Create the signed annotated tag, e.g.
   `git -c gpg.format=ssh -c user.signingkey=<key> tag -s v0.4.0 -m "…"`,
   with the manifest digest and test count in the annotation.
4. Verify from a clean clone: `git tag -v v0.4.0` against the pinned
   `allowed_signers`, then `python3 scripts/verify_release.py
   --release` — both must pass before announcing.
5. Archive the evidence bundle with the tag: suite output,
   verify_release output, manifest, key fingerprint.

## Installing / upgrading (owner side)

1. Fetch the tag; verify its signature against the pinned
   `allowed_signers` **before** running anything from it. Unsigned
   or bad-signature = refuse, full stop.
2. Run `scripts/verify_release.py --release` in the checkout.
3. Install manually; keep the previous known-good checkout.
   **Downgrade is refused** unless a local admin explicitly
   overrides, and that override is audited (who/when/from-to).
4. A failed or interrupted install leaves the last-known-good
   version running and never resurrects expired blocks.

## Rotation, revocation, rollback

- **Rotation:** new key signed/announced by the old key in this
  document before first use; old key remains verify-only for old
  tags.
- **Compromise:** revoke by publishing a revocation notice here and
  in the repo README, withdraw affected tags, re-tag from a known-
  good tree with a new key. Treat any tag signed after the
  compromise window as untrusted.
- **Rollback:** reinstall the last-known-good signed tag; a bad
  release is withdrawn, never silently replaced under the same tag
  name (tags are immutable once published).

## What would flip V2/V12 on

- V2: a final (non-draft) manifest for a real tag with zero
  unlisted shipped artefacts, digests matching shipped bytes, and
  a redistribution decision per entry (legal sign-off before
  commercial distribution).
- V12: the key-custody record above filled in, a signed tag
  verified from a clean clone, and tampered-tag / downgrade /
  interrupted-install refusal tests recorded (VERIFY_TEST_PLAN V12).
Until then both flags stay off and no release claim may be made.
