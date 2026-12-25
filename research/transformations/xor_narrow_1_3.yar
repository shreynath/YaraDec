rule TransformProbe { strings: $a = "hello" xor(1-3) condition: $a }
