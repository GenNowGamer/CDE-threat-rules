/*
 * CST Core YARA Rules (open-source, high-signal signatures)
 * Confidence tiers: "high" (eligible for auto-quarantine) | "medium" (technician review)
 */

rule CST_Test_EICAR {
    meta:
        description = "EICAR standard anti-malware test file"
        severity = "Critical"
        confidence = "high"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        all of them
}

rule CST_ClickFix_Mshta_Loader {
    meta:
        description = "ClickFix / mshta remote script loader pattern"
        severity = "Critical"
        confidence = "high"
    strings:
        $m = "mshta" nocase
        $h = "http" nocase
        $s1 = "WScript.Shell" nocase
        $s2 = "powershell" nocase
    condition:
        $m and $h and ($s1 or $s2)
}

rule CST_Ransomware_ShadowCopy_Delete {
    meta:
        description = "Ransomware shadow-copy / recovery inhibition command"
        severity = "Critical"
        confidence = "high"
    strings:
        $v1 = "vssadmin delete shadows" nocase
        $v2 = "vssadmin.exe delete shadows" nocase
        $w1 = "wmic shadowcopy delete" nocase
        $b1 = "bcdedit /set {default} recoveryenabled no" nocase
        $b2 = "wbadmin delete catalog" nocase
    condition:
        any of them
}

rule CST_CredDump_Lsass_Strings {
    meta:
        description = "Credential dumping / Mimikatz-style LSASS memory access strings"
        severity = "Critical"
        confidence = "high"
    strings:
        $m1 = "sekurlsa::logonpasswords" nocase
        $m2 = "lsadump::sam" nocase
        $m3 = "lsadump::dcsync" nocase
        $d1 = "MiniDumpWriteDump"
        $d2 = "lsass.exe" nocase
    condition:
        $m1 or $m2 or $m3 or ($d1 and $d2)
}

rule CST_Stealer_Browser_Wallet_Harvest {
    meta:
        description = "Infostealer targeting browser credential stores and crypto wallets"
        severity = "High"
        confidence = "medium"
    strings:
        $b1 = "Login Data"
        $b2 = "Local State"
        $w1 = "exodus.wallet" nocase
        $w2 = "Electrum" nocase
        $w3 = "tdata"
    condition:
        $b1 and $b2 and ($w1 or $w2 or $w3)
}

rule CST_Webshell_Generic_Eval {
    meta:
        description = "Generic PHP/ASP webshell obfuscated eval pattern"
        severity = "High"
        confidence = "high"
    strings:
        $p1 = "eval(base64_decode(" nocase
        $p2 = "system($_POST[" nocase
        $p3 = "shell_exec($_POST[" nocase
        $a1 = "eval(Request.Item" nocase
    condition:
        any of them
}
