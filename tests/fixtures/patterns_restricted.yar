rule Restricted_Hex_Patterns
{
    strings:
        $literal = { 4D 5A 90 00 }
        $wild = { 4D 5A ?? 00 }
        $masked = { 4D 5A A? ?F }
        $gap = { 4D 5A [2-4] 50 45 }
        $internal_atom = { 49 89 E0 48 83 F8 30 0F 84 70 00 00 00 49 01 C0 49 8B 10 48 83 C0 08 66 85 D2 75 E4 BF ?? ?? 60 00 48 8B 3C 17 48 BE 6E 6D 69 5F 6D 61 78 5F }
        $backward_gap = { 11 22 [2-4] 49 89 E0 48 83 F8 30 0F 84 70 00 00 00 49 01 C0 49 8B 10 }
        $chain = { 01 02 03 04 [200-300] 05 06 07 08 }
        $unbounded_chain = { 10 20 30 40 [201-] 50 60 70 80 }
    condition:
        any of them
}

rule Restricted_Regex_Patterns
{
    strings:
        $literal = /malware/
        $wild = /ab.c/
        $class = /[A-F0-9]{2}/
        $alt = /cat|dog/
        $anchor = /^MZ/
        $nested_alt = /pre(a|b(c|d))post/
        $star = /ab(cd)*ef/
        $plus = /x(yz)+q/
        $optional = /foo(bar)?baz/
    condition:
        any of them
}

rule Structured_Repetition_Patterns
{
    strings:
        $bounded_literal = /a(bc){2,4}d/
        $class_repeat = /x[A-F]{3,5}y/
        $alternate_repeat = /p(ab|cd){2,3}q/
        $nested_repeat = /r((ab){1,2}c){2,3}s/
        $ungreedy = /u(ab){2,4}?v/
        $adjacent = /a(bc){2,4}(de){1,3}f/
        $zero_lower = /a(bc){0,3}d/
    condition:
        any of them
}

rule Pattern_Decoder_Regressions
{
    strings:
        $operand_boundary = /\b\w+(:|\s-+>)\s%s(:%d)?\s\t(\w+)?:\s%s\s\t(\w+)?:\s%s/
        $multi_program = /(\beval[\t ]{0,500}\([^)]|\bassert[\t ]{0,500}\([^)])/ nocase wide ascii
    condition:
        any of them
}
