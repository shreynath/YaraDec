rule TransformProbe { strings: $a = "hello" xor(2-4) condition: $a }
