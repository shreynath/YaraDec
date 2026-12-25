rule TransformProbe { strings: $a = "HELLO" base64("ABCDGlEFoHIJsKLvMZabWVNOPQRSTUXYchdefgijkmnpqrtuwxyz0123456789+/") condition: $a }
