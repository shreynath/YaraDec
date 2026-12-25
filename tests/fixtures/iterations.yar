rule Integer_Range_Any
{
    condition:
        for any i in (0..3) : (uint8(i) == 0x41)
}

rule Integer_Enum_All
{
    condition:
        for all i in (0, 2, 4) : (uint8(i) != 0)
}

rule String_Set_Any
{
    strings:
        $a = "alpha"
        $b = "beta"

    condition:
        for any of ($a, $b) : ($ at 0)
}

rule String_Set_All
{
    strings:
        $x1 = "one"
        $x2 = "two"

    condition:
        for all of ($x*) : (# >= 1)
}

rule Text_Enumeration
{
    condition:
        for any s in ("alpha", "beta") : (s contains "ph")
}

rule Nested_Loop_Boolean
{
    condition:
        filesize < 16 and
        (for any i in (0..2) : (uint8(i) == 0x41 or uint8(i) == 0x42))
}
