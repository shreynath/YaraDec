rule String_To_Bool
{
    condition:
        "nonempty"
}

rule Condition_Matches
{
    condition:
        "abc" matches /a.c/
}

rule Of_Found_In
{
    strings:
        $a = "A"
        $b = "B"
    condition:
        any of ($a, $b) in (0..10)
}

rule Of_Found_At
{
    strings:
        $a = "A"
        $b = "B"
    condition:
        any of ($a, $b) at 0
}
