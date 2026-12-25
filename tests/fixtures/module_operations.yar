import "math"
import "pe"

rule Module_Function_Call
{
    condition:
        math.entropy(0, filesize) >= 0.0
}

rule Array_And_Dictionary_Lookup
{
    condition:
        pe.sections[0].name == ".text" or
        pe.version_info["CompanyName"] == "Example"
}

rule Math_Data_Overloads
{
    condition:
        math.deviation(0, filesize, 89.0) >= 0.0 and
        math.entropy(0, filesize) >= 0.0 and
        math.mean(0, filesize) >= 0.0
}

rule Math_String_Overloads
{
    condition:
        math.deviation("YWJj", 89.0) >= 0.0 and
        math.entropy("YWJj") >= 0.0 and
        math.mean("YWJj") >= 0.0
}
