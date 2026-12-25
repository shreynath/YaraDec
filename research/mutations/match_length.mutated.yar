rule Mutation_Length { strings: $a = "abc" condition: !a[1] == 4 }
