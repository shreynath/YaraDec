import "math"

private rule Phase9_Control_Helper {
    condition:
        true
}

rule Phase9_Control_Flow {
    strings:
        $a = "A"
        $b = "B"
        $c = "C"
    condition:
        Phase9_Control_Helper and
        math.mean(0, filesize) >= 0.0 and
        for any i in (0..2) : (
            defined uint8(i) and
            for all j in (0..1) : (
                uint8(i + j) >= 0 and
                (any of ($a, $b, $c) in (i..filesize) or filesize == 0)
            )
        )
}
