rule Pattern_Ambiguity_Probe
{
    strings:
        $xor = "hello" xor(1-3)
        $base64 = "hello" base64
        $base64wide = "hello" base64wide
        $chain = { 01 02 03 04 [200-300] 05 06 07 08 }
    condition:
        any of them
}
