rule TransformProbe { strings: $a = "hello" xor(7) condition: $a }
