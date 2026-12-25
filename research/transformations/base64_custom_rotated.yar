rule TransformProbe { strings: $a = "hello" base64("BCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/A") condition: $a }
