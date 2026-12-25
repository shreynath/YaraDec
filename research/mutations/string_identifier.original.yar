rule Mutation_Identifier {
    strings: $a = "A" $b = "B"
    condition: $a and #b >= 0
}
