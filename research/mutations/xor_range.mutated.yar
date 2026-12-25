rule Mutation_Xor { strings: $a = "abc" xor(1-4) condition: $a }
