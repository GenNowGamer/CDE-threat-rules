# CDE-threat-rules

Threat intelligence rules, policy configuration, and IOC feeds for Core Diagnostic Engine (CDE) and Core Security Tool (CST).

## Repository Layout

- `config/` — modular configuration sources:
  - `families.json` — MalwareBazaar families queried daily
  - `policy.json` — heuristic, boot, Defender, ransomware tamper, driver filter, and reputation policies
  - `allowlist.json` — signer policies, known-good policy, and path exclusions
  - `yara_like.json` — script and binary detection rules
  - `known_good_blocklist.txt` — Windows baseline SHA-256 hashes blocked from ever shipping as malware IOCs
- `feeds/hash_iocs.json` — normalized, deduplicated, expiring SHA-256 hash IOCs
- `network_iocs.json` — ThreatFox domain, URL, and IP:port IOCs
- `scripts/build_definitions.py` — automated feed fetcher, known-good cross-check, release-gate validator, and manifest signer
- `rules.json` — assembled definitions bundle for CST/CDE clients

## Automated Daily Releases & Mirror

A GitHub Actions workflow (`.github/workflows/daily-definitions.yml`) runs daily at 06:00 UTC to:
1. Fetch recent + family-specific hashes from MalwareBazaar and recent IOCs from ThreatFox.
2. Deduplicate, prune expired entries (> 18 months since `lastSeen`), and strip any hash matching `config/known_good_blocklist.txt`.
3. Enforce release gates (non-empty hashes, <= 20% drop from previous count, valid schema).
4. Sign `manifest.json` using the repository secret `CST_SIGNING_PRIVATE_KEY_XML`, tag `defs-YYYY.MM.DD.N`, publish a GitHub Release, and deploy a backup mirror to GitHub Pages (`https://gennowgamer.github.io/CDE-threat-rules/latest/`).

Required GitHub Actions Secrets:
- `ABUSECH_AUTH_KEY`
- `CST_SIGNING_PRIVATE_KEY_XML`

## Client Updates

Clients (`Update-CstRulesFromGitHub.ps1`) download the **latest signed release** (falling back to the GitHub Pages mirror if needed), never the `main` branch, and reject anything with a missing or invalid signature, a hash mismatch, or an older version. The previous 3 versions are kept locally for rollback (`-Rollback`). Offline updates use the same check via `-OfflinePath <folder>`.
