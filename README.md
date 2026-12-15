# CDE-threat-rules

Threat intelligence rules, policy configuration, and hash IOCs for Core Diagnostic Engine (CDE) and Core Security Tool (CST).

## Policy Schema

`rules.json` serves as the authoritative remote feed for in-app updates in CDE. It contains:
- `hashes`: SHA-256 malware IOCs from MalwareBazaar and curated family campaigns.
- `yaraLikeRules`: High-confidence script and binary detection rules.
- `signerPolicies`: Authenticode publisher trust and verification policies.
- `heuristicThresholds`: File read caps, entropy bounds, and analysis timeouts.
- `correlationRules`: Cross-artifact and behavioral graph weighting.
- `bootPolicies`, `bootFilePolicies`, `bcdPolicies`, `sectorPolicies`: Boot integrity rules.
- `defenderExclusionPolicies`: Risky Windows Defender exclusion detection.
- `ransomwareTamperPolicies`: VSS, WinRE, and backup service tamper checks.
- `driverFilterPolicies`: Allowlisted filesystem minifilters and drivers.
- `patterns`: Malware and PUP naming patterns.
- `onlineReputation`: CIRCL hashlookup integration configuration.
- `knownGoodPolicy`: Known-good baselines and goodware store configuration.
- `pathExclusions`: Tiered path exclusions to mitigate false positives in developer caches.

## Updates

Definitions are published as **signed, versioned releases** (tags named `defs-YYYY.MM.DD.N`). Each release contains:
- `rules.json` - the rules and hash IOCs
- `manifest.json` - version plus SHA-256 and size of every file
- `manifest.json.sig` - RSA signature over `manifest.json`

Clients (`Update-CstRulesFromGitHub.ps1`) download the **latest release**, not the `main` branch, and reject anything with a missing or invalid signature, a hash mismatch, or an older version. The previous 3 versions are kept locally for rollback (`-Rollback`). Offline updates use the same check via `-OfflinePath <folder>`.

Developers publish with `Update-CstHashIOCs.ps1` (or `Publish-CstDefinitions.ps1`); the private signing key is never stored in this repository.