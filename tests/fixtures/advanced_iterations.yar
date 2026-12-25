rule Nested_Integer_Iterations
{
    condition:
        for any i in (0..2) : (
            for all j in (0..1) : (uint8(i + j) == 0x41)
        )
}

rule Sequential_Iterations
{
    condition:
        (for any i in (0..1) : (uint8(i) == 0x41)) and
        (for any j in (2..3) : (uint8(j) == 0x42))
}

import "pe"

rule PE_Array_Iteration
{
    condition:
        for any section in pe.sections : (
            section.name == ".text"
        )
}

rule PE_Dictionary_Iteration
{
    condition:
        for any key, value in pe.version_info : (
            key == "CompanyName" and value == "Example"
        )
}
