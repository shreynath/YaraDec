rule TransformProbe { strings: $a = "hello" xor(0-255) condition: $a }
