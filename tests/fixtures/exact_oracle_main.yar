import "math"

private rule Private_Helper {
    strings:
        $secret = "secret"
    condition:
        $secret
}

rule Exact_Oracle {
    strings:
        $overlap = "aba"
        $hex = { 41 42 [1-2] 43 }
        $greedy = /a.+b/
        $ungreedy = /a.+?b/
        $word = /\bcat\b/
        $start = /^HEAD/
        $end = /TAIL$/
        $wide = "WIDE" wide
        $xor = "key" xor(1-3)
        $base64 = "hello" base64
        $base64wide = "hello" base64wide
        $private = "inside" private
        $ = "anonymous"
    condition:
        #overlap == 2 and @overlap[1] == 4 and !overlap[2] == 3 and
        all of them
}

rule Module_Condition {
    condition:
        math.entropy(0, filesize) >= 0.0
}
