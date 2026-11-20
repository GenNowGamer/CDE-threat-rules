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

Updates can be fetched directly by clients using `Update-CstRulesFromGitHub.ps1` or updated by developers using `Update-CstHashIOCs.ps1` with automated schema validation.
