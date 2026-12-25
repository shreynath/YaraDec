rule TransformProbe { strings: $a = "hello-world-long-pattern" base64 condition: $a }
