import "math"
rule Mutation_Numeric { condition: math.deviation(0, filesize, 89.0) >= 0.0 }
