rule TransformProbe { strings: $a = "HELLO" base64wide("ABCDGlEFoHIJsKLvMZabWVNOPQRSTUXYchdefgijkmnpqrtuwxyz0123456789+/") condition: $a }
