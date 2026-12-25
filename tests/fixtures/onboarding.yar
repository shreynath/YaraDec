rule Looks_Like_ELF_Bash : onboarding
{
    meta:
        author = "YARA Research"
        purpose = "nonmalicious integration fixture"

    strings:
        $banner = "GNU bash"
        $rc = ".bashrc"
        $env = "BASH_VERSION"

    condition:
        uint32(0) == 0x464C457F and
        filesize < 2KB and
        2 of them
}
