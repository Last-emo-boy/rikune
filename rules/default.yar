/*
    Default YARA Rule Set

    Clean structural rules for basic binary format identification.
*/

rule PE_File
{
    meta:
        description = "Detects PE files by MZ header magic"
        author = "Rikune"

    strings:
        $mz = "MZ"

    condition:
        $mz at 0
}

rule ELF_File
{
    meta:
        description = "Detects ELF binaries by 0x7F ELF magic"
        author = "Rikune"

    strings:
        $elf = { 7F 45 4C 46 }

    condition:
        $elf at 0
}

rule MachO_File
{
    meta:
        description = "Detects Mach-O and Fat Mach-O binaries by header magic"
        author = "Rikune"

    strings:
        $mh_magic = { FE ED FA CE }
        $mh_cigam = { CE FA ED FE }
        $mh_magic_64 = { FE ED FA CF }
        $mh_cigam_64 = { CF FA ED FE }
        $fat_magic = { CA FE BA BE }
        $fat_cigam = { BE BA FE CA }

    condition:
        $mh_magic at 0 or
        $mh_cigam at 0 or
        $mh_magic_64 at 0 or
        $mh_cigam_64 at 0 or
        $fat_magic at 0 or
        $fat_cigam at 0
}
