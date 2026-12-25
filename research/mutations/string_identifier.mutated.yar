rule Mutation_Identifier {
    strings: $a = "A" $b = "B"
    condition: $b and #a >= 0
}
