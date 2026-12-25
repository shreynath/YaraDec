rule TransformProbe {
  strings:
    $a = "hello" base64
    $b = "ello" base64
  condition:
    any of them
}
