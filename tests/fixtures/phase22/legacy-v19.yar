import "math"
rule simple { strings: $a = "legacy" $b = /ab{2,4}c/ condition: (any of them) and filesize < 100 }
rule linked {condition: simple and math.abs(-1) == 1}
