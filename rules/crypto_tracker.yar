rule CryptoMiner_Indicators
{
    meta:
        description = "Detects strings common in cryptocurrency miners and wallets"
        author = "Advanced Forensics Engine"
        severity = "High"
    strings:
        $s1 = "wallet" nocase
        $s2 = "bitcoin" nocase
        $s3 = "ethereum" nocase
        $s4 = "stratum+tcp" nocase
        $s5 = "0x" 
        $s6 = "blockchain" nocase
    condition:
        2 of them
}
