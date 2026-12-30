rule DATN_W12_SAFE_TEST
{
    meta:
        description = "DATN controlled benign YARA test"
        category = "LAB_ONLY"
        destructive = false

    strings:
        $marker = "DATN_W12_BENIGN_SIGNATURE_6F34B1" ascii

    condition:
        filesize < 10240 and $marker
}
