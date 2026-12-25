rule TransformProbe { strings: $a = "hello-world-long" xor(1-3) condition: $a }
