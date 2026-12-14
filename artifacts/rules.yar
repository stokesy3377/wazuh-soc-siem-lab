/*
 * Wazuh SOC lab - YARA ruleset
 * Used by /var/ossec/active-response/bin/yara.sh on FIM events.
 */

rule EICAR_Test_File
{
    meta:
        description = "Standard EICAR antivirus test file"
        author      = "Wazuh SOC lab"
        mitre       = "T1204"
        severity    = "high"
    strings:
        $e1 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
        $e2 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}"
    condition:
        any of them
}

rule Ransomware_Note_Marker
{
    meta:
        description = "Common ransomware note markers"
        author      = "Wazuh SOC lab"
        mitre       = "T1486"
        severity    = "high"
    strings:
        $r1 = "your files have been encrypted" nocase
        $r2 = "all your files are encrypted" nocase
        $r3 = "send bitcoin" nocase
    condition:
        2 of them
}
