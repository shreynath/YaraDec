rule Namespaced_Rule {
    strings:
        $a = "namespace-hit"
    condition:
        $a
}
