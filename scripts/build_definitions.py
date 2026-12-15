#!/usr/bin/env python3
"""
Builds, validates, cross-checks, and signs CST threat definitions.
Outputs:
  - feeds/hash_iocs.json
  - network_iocs.json
  - rules.json
  - manifest.json & manifest.json.sig (when a private key is provided)
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

SHA256_RE = re.compile(r"^[A-F0-9]{64}$")
EXPIRY_DAYS = 548  # ~18 months
REQUIRED_SECTIONS = [
    "rulesVersion",
    "hashes",
    "yaraLikeRules",
    "signerPolicies",
    "heuristicThresholds",
    "correlationRules",
    "bootPolicies",
    "bootFilePolicies",
    "bcdPolicies",
    "sectorPolicies",
    "defenderExclusionPolicies",
    "ransomwareTamperPolicies",
    "driverFilterPolicies",
    "patterns",
    "onlineReputation",
    "knownGoodPolicy",
    "pathExclusions",
]

MB_API = "https://mb-api.abuse.ch/api/v1/"
TF_API = "https://threatfox-api.abuse.ch/api/v1/"
LOLDRIVERS_API = "https://www.loldrivers.io/api/drivers.json"


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_utc(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(text: str | None) -> dt.datetime | None:
    if not text:
        return None
    s = text.strip().replace(" UTC", "").replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(s, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def write_utf8_lf(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def post_form(url: str, params: dict[str, str], auth_key: str, timeout: int = 30) -> dict:
    body = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Auth-Key": auth_key,
            "User-Agent": "CDE-ThreatRules-Builder/1.0",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def post_json(url: str, payload: dict, auth_key: str, timeout: int = 45) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Auth-Key": auth_key,
            "User-Agent": "CDE-ThreatRules-Builder/1.0",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _b64_to_int(val: str) -> int:
    return int.from_bytes(base64.b64decode(val.strip()), "big")


def sign_bytes_with_dotnet_xml(data: bytes, xml_text: str) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    root = ET.fromstring(xml_text.strip())
    vals = {child.tag: _b64_to_int(child.text or "") for child in root}
    pub = rsa.RSAPublicNumbers(e=vals["Exponent"], n=vals["Modulus"])
    priv = rsa.RSAPrivateNumbers(
        p=vals["P"],
        q=vals["Q"],
        d=vals["D"],
        dmp1=vals["DP"],
        dmq1=vals["DQ"],
        iqmp=vals["InverseQ"],
        public_numbers=pub,
    ).private_key()
    sig = priv.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode("ascii")


def compute_defs_version(repo_root: pathlib.Path, now: dt.datetime) -> str:
    day = now.strftime("%Y.%m.%d")
    n = 1
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_root), "tag", "-l", f"defs-{day}.*"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        pat = re.compile(rf"^defs-{re.escape(day)}\.(\d+)$")
        for line in out.splitlines():
            m = pat.match(line.strip())
            if m:
                n = max(n, int(m.group(1)) + 1)
    except Exception:
        pass
    return f"{day}.{n}"


def normalize_entry(
    sha256: str,
    family: str,
    severity: str,
    cls: str,
    evidence: str,
    source: str,
    first_seen: dt.datetime,
    last_seen: dt.datetime,
    confidence: float,
    existing: dict | None = None,
) -> dict:
    if existing:
        ex_first = parse_utc(existing.get("firstSeen"))
        ex_last = parse_utc(existing.get("lastSeen"))
        if ex_first and ex_first < first_seen:
            first_seen = ex_first
        if ex_last and ex_last > last_seen:
            last_seen = ex_last
        sources = sorted(set(existing.get("sources") or [existing.get("source", source)]) | {source})
        confidence = max(float(existing.get("confidence", confidence)), confidence)
        if not family or family == "Unknown":
            family = existing.get("family", family)
    else:
        sources = [source]

    expires = last_seen + dt.timedelta(days=EXPIRY_DAYS)
    return {
        "sha256": sha256,
        "family": family or "Malware",
        "severity": severity or "Critical",
        "class": cls or "virus",
        "evidence": evidence,
        "source": source,
        "sources": sources,
        "firstSeen": iso_utc(first_seen),
        "lastSeen": iso_utc(last_seen),
        "confidence": round(confidence, 2),
        "expiresUtc": iso_utc(expires),
    }


def load_existing_hashes(repo_root: pathlib.Path, now: dt.datetime) -> tuple[dict[str, dict], int]:
    feed_file = repo_root / "feeds" / "hash_iocs.json"
    rules_file = repo_root / "rules.json"
    raw_list: list[dict] = []
    if feed_file.exists():
        raw_list = json.loads(feed_file.read_text(encoding="utf-8-sig"))
    elif rules_file.exists():
        raw_list = json.loads(rules_file.read_text(encoding="utf-8-sig")).get("hashes", [])

    prev_count = len(raw_list)
    merged: dict[str, dict] = {}
    for item in raw_list:
        h = str(item.get("sha256", "")).strip().upper()
        if not SHA256_RE.match(h):
            continue
        fs = parse_utc(item.get("firstSeen"))
        ls = parse_utc(item.get("lastSeen"))
        if not fs:
            # Try parsing from evidence ("First seen: YYYY-MM-DD HH:MM:SS UTC.")
            m = re.search(r"First seen:\s*([0-9]{4}-[0-9]{2}-[0-9]{2}(?:\s+[0-9]{2}:[0-9]{2}:[0-9]{2})?)", str(item.get("evidence", "")))
            fs = parse_utc(m.group(1)) if m else now
        if not ls:
            ls = fs
        src = str(item.get("source") or "MalwareBazaar")
        conf = float(item.get("confidence", 0.95))
        merged[h] = normalize_entry(
            sha256=h,
            family=str(item.get("family", "")),
            severity=str(item.get("severity", "Critical")),
            cls=str(item.get("class", "virus")),
            evidence=str(item.get("evidence", "")),
            source=src,
            first_seen=fs,
            last_seen=ls,
            confidence=conf,
            existing=item if "sources" in item else None,
        )
    return merged, prev_count


def fetch_malwarebazaar(
    families: list[str],
    auth_key: str,
    limit_per_family: int,
    merged: dict[str, dict],
    now: dt.datetime,
) -> tuple[int, int]:
    sources_ok = 0
    fetched = 0

    def ingest_samples(samples: list[dict], default_family: str) -> int:
        cnt = 0
        for s in samples:
            h = str(s.get("sha256_hash", "")).strip().upper()
            if not SHA256_RE.match(h):
                continue
            fam = str(s.get("signature") or default_family or "Malware")
            fs = parse_utc(s.get("first_seen")) or now
            ls = parse_utc(s.get("last_seen")) or fs
            ev = f"MalwareBazaar IOC: {fam}. First seen: {iso_utc(fs)}."
            merged[h] = normalize_entry(
                sha256=h,
                family=fam,
                severity="Critical",
                cls="virus",
                evidence=ev,
                source="MalwareBazaar",
                first_seen=fs,
                last_seen=ls,
                confidence=0.95,
                existing=merged.get(h),
            )
            cnt += 1
        return cnt

    # 1. Recent 100
    try:
        res = post_form(MB_API, {"query": "get_recent", "selector": "100"}, auth_key)
        if res.get("query_status") == "ok" and res.get("data"):
            c = ingest_samples(res["data"], "Recent")
            fetched += c
            sources_ok += 1
            print(f"[MB recent] {c} hashes")
    except Exception as exc:
        print(f"[MB recent] WARN: {exc}", file=sys.stderr)

    # 2. By family
    for fam in families:
        got = False
        for params in (
            {"query": "get_siginfo", "signature": fam, "limit": str(limit_per_family)},
            {"query": "get_taginfo", "tag": fam, "limit": str(limit_per_family)},
            {"query": "get_taginfo", "tag": fam.lower(), "limit": str(limit_per_family)},
        ):
            try:
                res = post_form(MB_API, params, auth_key)
                if res.get("query_status") == "ok" and res.get("data"):
                    c = ingest_samples(res["data"], fam)
                    fetched += c
                    sources_ok += 1
                    print(f"[MB {fam}] {c} hashes")
                    got = True
                    break
            except Exception as exc:
                print(f"[MB {fam}] WARN: {exc}", file=sys.stderr)
                break
        if not got:
            print(f"[MB {fam}] 0 hashes")

    return sources_ok, fetched


def fetch_threatfox(auth_key: str, merged: dict[str, dict], now: dt.datetime) -> tuple[int, int, dict]:
    network_iocs: dict[str, list[dict]] = {"domains": [], "urls": [], "ips": []}
    seen_net: set[tuple[str, str]] = set()
    hash_count = 0
    try:
        res = post_json(TF_API, {"query": "get_iocs", "days": 7}, auth_key)
        if res.get("query_status") != "ok" or not res.get("data"):
            print(f"[ThreatFox] status={res.get('query_status')}")
            return 0, 0, network_iocs
        for row in res["data"]:
            ioc_type = str(row.get("ioc_type", "")).lower()
            val = str(row.get("ioc", "")).strip()
            fam = str(row.get("malware_printable") or row.get("malware") or "ThreatFox")
            conf = float(row.get("confidence_level", 75)) / 100.0
            fs = parse_utc(row.get("first_seen")) or now
            ls = parse_utc(row.get("last_seen")) or fs
            if ioc_type == "sha256_hash":
                h = val.upper()
                if SHA256_RE.match(h):
                    merged[h] = normalize_entry(
                        sha256=h,
                        family=fam,
                        severity="Critical",
                        cls="virus",
                        evidence=f"ThreatFox IOC: {fam}. First seen: {iso_utc(fs)}.",
                        source="ThreatFox",
                        first_seen=fs,
                        last_seen=ls,
                        confidence=max(0.80, conf),
                        existing=merged.get(h),
                    )
                    hash_count += 1
            elif ioc_type in ("domain", "url", "ip:port") and val:
                bucket = "domains" if ioc_type == "domain" else ("urls" if ioc_type == "url" else "ips")
                key = (bucket, val.lower())
                if key not in seen_net:
                    seen_net.add(key)
                    network_iocs[bucket].append({
                        "ioc": val,
                        "family": fam,
                        "confidence": round(conf, 2),
                        "firstSeen": iso_utc(fs),
                        "source": "ThreatFox",
                    })
        print(
            f"[ThreatFox] {hash_count} hashes, "
            f"{len(network_iocs['domains'])} domains, {len(network_iocs['urls'])} urls, {len(network_iocs['ips'])} ips"
        )
        return 1, hash_count, network_iocs
    except Exception as exc:
        print(f"[ThreatFox] WARN: {exc}", file=sys.stderr)
        return 0, 0, network_iocs


def fetch_loldrivers(now: dt.datetime) -> tuple[bool, dict]:
    drivers: dict[str, dict] = {}
    try:
        req = urllib.request.Request(
            LOLDRIVERS_API,
            headers={"User-Agent": "CDE-ThreatRules-Builder/1.0"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        for entry in raw:
            cat = str(entry.get("Category") or "vulnerable").lower()
            for sample in entry.get("KnownVulnerableSamples") or []:
                h = str(sample.get("SHA256") or "").strip().upper()
                if not SHA256_RE.match(h):
                    continue
                ev = sample.get("ResearchEvidence") or {}
                name = str(ev.get("OriginalFilename") or ev.get("Filename") or entry.get("Id") or "driver.sys")
                drivers[h] = {
                    "sha256": h,
                    "category": "malicious" if "malicious" in cat else "vulnerable",
                    "name": name,
                }
        out = {
            "updatedUtc": iso_utc(now),
            "count": len(drivers),
            "drivers": [drivers[k] for k in sorted(drivers.keys())],
        }
        print(f"[LOLDrivers] {len(drivers)} driver hashes")
        return True, out
    except Exception as exc:
        print(f"[LOLDrivers] WARN: {exc}", file=sys.stderr)
        return False, {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--auth-key", default=os.environ.get("ABUSECH_AUTH_KEY", ""))
    ap.add_argument("--private-key-xml", default=os.environ.get("CST_SIGNING_PRIVATE_KEY_XML", ""))
    ap.add_argument("--private-key-file", default="")
    ap.add_argument("--skip-fetch", action="store_true")
    ap.add_argument("--allow-drop", action="store_true")
    ap.add_argument("--limit-per-family", type=int, default=1000)
    args = ap.parse_args()

    repo_root = pathlib.Path(args.repo_root).resolve()
    now = utc_now()

    families = json.loads((repo_root / "config" / "families.json").read_text(encoding="utf-8-sig"))
    policy = json.loads((repo_root / "config" / "policy.json").read_text(encoding="utf-8-sig"))
    allowlist = json.loads((repo_root / "config" / "allowlist.json").read_text(encoding="utf-8-sig"))
    yara_like = json.loads((repo_root / "config" / "yara_like.json").read_text(encoding="utf-8-sig"))

    blocklist_path = repo_root / "config" / "known_good_blocklist.txt"
    known_good: set[str] = set()
    if blocklist_path.exists():
        known_good = {
            line.strip().upper()
            for line in blocklist_path.read_text(encoding="utf-8").splitlines()
            if SHA256_RE.match(line.strip().upper())
        }

    merged, prev_count = load_existing_hashes(repo_root, now)
    network_iocs = {"updatedUtc": iso_utc(now), "domains": [], "urls": [], "ips": []}
    net_path = repo_root / "network_iocs.json"

    if not args.skip_fetch:
        if not args.auth_key.strip():
            print("ERROR: --auth-key or ABUSECH_AUTH_KEY is required unless --skip-fetch is set.", file=sys.stderr)
            return 1
        mb_ok, _ = fetch_malwarebazaar(families, args.auth_key.strip(), args.limit_per_family, merged, now)
        tf_ok, _, tf_net = fetch_threatfox(args.auth_key.strip(), merged, now)
        if mb_ok + tf_ok == 0:
            print("ERROR: All live threat feeds failed. Aborting release.", file=sys.stderr)
            return 1
        if tf_ok > 0:
            network_iocs.update(tf_net)
        elif net_path.exists():
            network_iocs = json.loads(net_path.read_text(encoding="utf-8-sig"))
    elif net_path.exists():
        network_iocs = json.loads(net_path.read_text(encoding="utf-8-sig"))

    lol_path = repo_root / "loldrivers.json"
    lol_ok, lol_data = fetch_loldrivers(now) if not args.skip_fetch else (False, {})
    if lol_ok:
        write_utf8_lf(lol_path, json.dumps(lol_data, indent=2) + "\n")
    elif not lol_path.exists():
        write_utf8_lf(lol_path, json.dumps({"updatedUtc": iso_utc(now), "count": 0, "drivers": []}, indent=2) + "\n")

    # Expiry pruning (> 548 days since lastSeen)
    cutoff = now - dt.timedelta(days=EXPIRY_DAYS)
    expired_count = 0
    kg_blocked = 0
    final_hashes: list[dict] = []
    for h in sorted(merged.keys()):
        entry = merged[h]
        if h in known_good:
            kg_blocked += 1
            continue
        ls = parse_utc(entry.get("lastSeen")) or now
        if ls < cutoff:
            expired_count += 1
            continue
        final_hashes.append(entry)

    if kg_blocked > 0:
        print(f"WARN: Stripped {kg_blocked} hash(es) matching known-good Windows baselines.")
    if expired_count > 0:
        print(f"Pruned {expired_count} expired hash(es) older than {EXPIRY_DAYS} days.")

    # Release gates
    if len(final_hashes) == 0:
        print("GATE FAILED: Hash IOC count is 0.", file=sys.stderr)
        return 1
    if prev_count > 0 and not args.allow_drop and len(final_hashes) < int(0.80 * prev_count):
        print(
            f"GATE FAILED: Hash count dropped >20% ({prev_count} -> {len(final_hashes)}). Pass --allow-drop if intentional.",
            file=sys.stderr,
        )
        return 1
    for entry in final_hashes:
        if not SHA256_RE.match(entry["sha256"]):
            print(f"GATE FAILED: Invalid SHA-256 format: {entry['sha256']}", file=sys.stderr)
            return 1

    # Assemble rules.json preserving all required sections
    rules_doc: dict = {}
    rules_doc["rulesVersion"] = policy["rulesVersion"]
    rules_doc["updatedUtc"] = iso_utc(now)
    rules_doc["hashes"] = final_hashes
    rules_doc["yaraLikeRules"] = yara_like["yaraLikeRules"]
    for k, v in allowlist.items():
        rules_doc[k] = v
    for k, v in policy.items():
        if k != "rulesVersion":
            rules_doc[k] = v

    missing = [s for s in REQUIRED_SECTIONS if s not in rules_doc or rules_doc[s] is None]
    if missing:
        print(f"GATE FAILED: Missing required rules.json section(s): {', '.join(missing)}", file=sys.stderr)
        return 1

    write_utf8_lf(repo_root / "feeds" / "hash_iocs.json", json.dumps(final_hashes, indent=2) + "\n")
    write_utf8_lf(net_path, json.dumps(network_iocs, indent=2) + "\n")
    rules_path = repo_root / "rules.json"
    write_utf8_lf(rules_path, json.dumps(rules_doc, indent=2) + "\n")

    priv_xml = args.private_key_xml.strip()
    if not priv_xml and args.private_key_file:
        priv_xml = pathlib.Path(args.private_key_file).read_text(encoding="utf-8-sig").strip()

    defs_version = compute_defs_version(repo_root, now)
    if priv_xml:
        files_meta = []
        for fname in ("rules.json", "network_iocs.json", "loldrivers.json", "yara_core.yar"):
            fp = repo_root / fname
            if not fp.exists():
                continue
            raw_bytes = fp.read_bytes()
            files_meta.append(
                {
                    "name": fname,
                    "sha256": hashlib.sha256(raw_bytes).hexdigest().lower(),
                    "size": len(raw_bytes),
                }
            )
        manifest = {
            "schema": 1,
            "defsVersion": defs_version,
            "rulesVersion": str(rules_doc["rulesVersion"]),
            "createdUtc": iso_utc(now),
            "minClientSchema": 1,
            "files": files_meta,
        }
        manifest_path = repo_root / "manifest.json"
        write_utf8_lf(manifest_path, json.dumps(manifest, indent=2) + "\n")
        sig_b64 = sign_bytes_with_dotnet_xml(manifest_path.read_bytes(), priv_xml)
        write_utf8_lf(repo_root / "manifest.json.sig", sig_b64)
        print(f"Signed release {defs_version} (hashes={len(final_hashes)}, knownGoodBlocked={kg_blocked}, expired={expired_count})")
    else:
        print(f"Built unsigned artifacts (hashes={len(final_hashes)}, knownGoodBlocked={kg_blocked}, expired={expired_count})")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
