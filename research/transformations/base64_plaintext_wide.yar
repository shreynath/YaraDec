rule TransformProbe { strings: $a = "hello-world" wide base64 condition: $a }
