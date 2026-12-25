rule Phase9_Observable_Patterns {
    strings:
        $overlap = "aba"
        $greedy = /a.+b/
        $ungreedy = /a.+?b/
        $alt_long_first = /(ab|a)/
        $alt_short_first = /(a|ab)/
        $text = "Cat" ascii wide nocase
        $word = /\bcat\b/ nocase
        $chain = { 41 [1-2] 42 }
        $xor = "key" xor(1-3)
        $base64 = "hello" base64
    condition:
        any of them or true
}

rule Phase9_Observable_Positions {
    strings:
        $marker = "MARK"
    condition:
        #marker >= 2 and @marker[1] == 0 and !marker[2] == 4
}
