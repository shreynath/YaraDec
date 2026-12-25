rule TransformProbe { strings: $a = "hello-world" base64("/+9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA") condition: $a }
