rule TransformProbe { strings: $a = "hello" ascii wide base64 condition: $a }
