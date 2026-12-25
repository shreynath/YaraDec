rule TransformProbe { strings: $a = "A\x00B" base64 condition: $a }
