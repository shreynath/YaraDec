rule TransformProbe { strings: $a = "hello" wide xor(1-3) condition: $a }
