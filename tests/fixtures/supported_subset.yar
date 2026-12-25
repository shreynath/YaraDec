rule Literal_Modifiers
{
    strings:
        $alpha = "alpha" ascii wide nocase fullword
        $beta = "beta" private

    condition:
        $alpha and #beta >= 0
}

rule Numeric_Reads
{
    condition:
        filesize >= 4 and
        uint16(0) + 1 == 0x4242 and
        not (uint8(3) != 0x43)
}

rule String_Positions
{
    strings:
        $needle = "needle"

    condition:
        $needle at 0 or
        (#needle > 1 and @needle[1] < 64 and !needle[1] == 6)
}

rule Referenced_Rules
{
    condition:
        Literal_Modifiers or Numeric_Reads
}
