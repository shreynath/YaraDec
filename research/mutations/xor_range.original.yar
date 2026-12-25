rule Mutation_Xor { strings: $a = "abc" xor(1-3) condition: $a }
