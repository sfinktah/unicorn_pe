# Unicorn PE · sfinktah's fork

Upstream could already emulate a Windows PE, dump its image, repair imports and
process VMProtect strings and imports. I wanted to ask a less tedious question.
**What did this particular function do to memory?** Apparently the price of an
answer was a second career in the funerary administration of bytes.

This fork can run selected x64 routines in a mapped image, trace their reads
and writes, and save the results by function. It also adds signature searches,
instruction-history matching and an expanded unpacking workflow. The original
README survives [below](#unicorn-pe), in the exact condition in which I exhumed it.

## Running individual functions

Give `--start` a hexadecimal virtual address. Repeat it for several routines,
or supply a file of whitespace-separated hexadecimal addresses. Quote the
file form lest your shell develop literary ambitions.

```powershell
.\x64\Release\unicorn_pe.exe sample.exe --start=0x140001000 --start=0x140002000 --disasm
.\x64\Release\unicorn_pe.exe sample.exe "--start=<addresses.txt" --save-written=writes
```

The addresses are illustrative. I have yet to be entrusted with the contents
of your executable.

Each selected routine gets a call prologue and a register reset. **Explicit
starts share memory.** The manual execution loop turns off write restoration,
so the second routine can inherit whatever indignities the first inflicted
on the image. The balance-function loop normally restores tracked writes
after each result. `--no-sandbox` disables that restoration. The word
“sandbox” here describes an undo log. Kindly refrain from entrusting it
with the security of your workstation.

- `--entry` overrides the image entry point. `--start` queues individual calls.
- The parser accepts `--rax` through `--r15`, including the stack and base
  registers. Startup subsequently clears the initial register structure and
  sets its own defaults. Your wishes have been received and ceremonially interred.
- The emulator normalises image addresses for analysis. Some paths assume
  a base of `0x140000000`. Check the image before canonising the output.

## Memory traces and extracted data

| Option | What survives the autopsy |
| --- | --- |
| `--save-read=DIR` | Binary blobs assembled from contiguous reads |
| `--save-written=DIR` | Binary blobs assembled from contiguous writes |
| `--save-read-ranges=DIR` | Bitmap-derived read coverage in `.ranges.py` files |
| `--save-written-ranges=DIR` | Equivalent coverage for writes |
| `--dwords` | A diagnostic showing addresses present in both the read and write maps, with the recorded values |

Use the range summaries to see **where** a routine touched the image. Keep
the blobs when you need **what** it read or wrote. The function batch runner
loads and updates `files.json` in the write directory, indexing results by
address and length with references to the originating function and output.
This spares you the traditional scholarly exercise of opening four hundred
anonymous binary files and hoping one of them looks familiar.

## Finding functions and putting names to them

- `--find` searches for known checks. `--find-ref` accepts repeatable search
  expressions with [brace expansion](unicorn_pe/BraceExpander.cpp). The
  search code also supports recursive traversal with `-r` and relative
  address resolution.
- `--find-balance` (alias `--decrypt`) scans for a specific instruction
  signature, follows relative targets, sorts and deduplicates the addresses,
  then queues the matching routines for emulation. The alias gives a rather
  grand account of its qualifications. It knows a particular family of
  routines. It has no general insight into the mysteries of cryptography.
- [MegaFunc](unicorn_pe/MegaFunc.cpp) maintains a persistent function index,
  checks whether its source has changed and provides lookups in both
  directions. For `sample.exe`, the loader looks for `sample.funcs.json`
  and falls back to `default.funcs.json`. It also reads numeric address
  entries from `sample.names.json` for diagnostic labels.

## Instruction history and deobfuscation

`--disasm` displays executed instructions. The experimental `--obfu` path
keeps a rolling history of 32 instructions and matches sequences using
mnemonics and operands. It can recognise recurring obfuscation patterns,
suppress stretches of disassembly and mark the omission. A line of dots is
occasionally the most charitable possible review of a compiler's work.

The relevant anatomy is in [FuncTailInsn](unicorn_pe/FuncTailInsn.h),
[multimatch](unicorn_pe/multimatch.cpp), the
[match definitions](unicorn_pe/multimatches.cpp) and
[s_multimatch](unicorn_pe/s_multimatch.cpp). The 2024 refactor also added
an [instruction interface](unicorn_pe/InsnShimInterface.h) and an experimental
[diStorm adapter](unicorn_pe/distorm_plug.cpp) alongside Capstone.

## Unpacking, patches and image reconstruction

`--unpack` adds a whole-image workflow alongside upstream's `--packed`
handling. It can also record individual written blobs. `--dump` and
`--save-dump` request a PE dump. A collection of writes and a reconstructed
executable are different specimens. Label the jars.

| Options | Purpose |
| --- | --- |
| `--patch`, `--nasm` | Apply byte patches or assemble input with YASM before execution |
| `--mem` | Experimental memory-expression parser |
| `--rebuild-size`, `--rebuild-sections` | Recalculate image and section sizes in the dump |
| `--no-aslr` | Clear the dynamic-base flag in the output PE header |
| `--patch-runtime`, `--skip-second-call`, `--skip-4th-call` | Target-specific runtime patches and call handling |

Several paths contain hard-coded signatures, addresses and assumptions about
call order. The second call in an unrelated program is under no ecclesiastical
obligation to serve the same purpose.

## Windows emulation and build notes

The fork modifies BlackBone's PE loader and manual mapper, adjusts emulated
process and thread IDs, and adds [API handlers](unicorn_pe/emuapi.cpp) for
`GetCurrentProcess`, `VirtualProtect`, `VirtualQuery`, `VirtualQueryEx` and
`GetSystemInfo`. These are partial models of Windows. The entire operating
system has mercifully been left out of the repository.

Open [unicorn_pe.sln](unicorn_pe.sln) in Visual Studio with the **v142 C++
toolset** and build **x64 Release** or **x64 Debug**. The application uses
C++17. The tree includes Unicorn, Capstone, BlackBone, local vcpkg headers
and libraries under `vendor/`, and copies of `unicorn_pe.exe` and `yasm.exe`
under `x64/Release/`. A checked-in executable is evidence of a past build.
It is a remarkably poor witness under cross-examination about the current one.

The supporting code includes the `argh` option parser, repeatable arguments,
a whitespace and expression tokeniser, logging, hex dumps, filesystem and
temporary-file helpers, string utilities, memory wrappers and JSON serialisation.
The principal execution paths live in [unicorn_pe.cpp](unicorn_pe/unicorn_pe.cpp).
Yes, still in the one file.

## Provenance

This fork descends from [hzqst/unicorn_pe at 592bed6](https://github.com/hzqst/unicorn_pe/commit/592bed62735d746c910609546c0db00c5771ae01)
(7 January 2022). The [first 20 fork commits](https://github.com/sfinktah/unicorn_pe/compare/592bed6...8fd4af1)
changed 319 files, adding 82,284 lines and removing 2,699. Of the additions,
65,720 were under `vendor/`. I decline to accept personal responsibility for
every line of a third-party header. The application directory accounted for
15,948 additions and 2,067 deletions.

| Period | Work |
| --- | --- |
| 12–25 May 2022 | Instruction history, sequence matching, search and disassembly |
| 27–28 May 2022 | Brace expansion, refactoring, dependencies and memory expressions |
| 2–12 June 2022 | Balance-function discovery and JSON indexing of writes |
| 21 October 2022 | Further changes recorded under the exhaustively descriptive commit title “meh” |
| 13 October 2024 | Matcher refactoring, diStorm integration and build updates |

---

# Unicorn PE
Unicorn PE is an [unicorn](https://github.com/unicorn-engine/unicorn) based instrumentation project/framework designed to emulate code execution for windows PE files, especially packed ones.

## Feature

Dump PE image from emu-memory into file, fix import table, decrypt VMProtect strings, decrypt VMProtect imports.

Partial support for exception. (only #DB and #BP)

Show disasm for all instructions that is being executed.

Update BlackBone to latest ver (2020.4.5).

## TODO

Feature: x86 (low priority) -- 0%

## Build
Visual Studio 2017 or 2019

Open unicorn_pe.sln with Visual Studio

Build project "unicorn_pe" as x64/Release or x64/Debug. (No x86 support for now)

## Usage

unicorn_pe (filename or filepath) [-k for kernel mode driver emulation] [-disasm for displaying disasm] [-dump for binary dump] [-packed for packed binary] [-boundcheck for memory access bound check, may slower the execution]

## Programming

...to be documented

## Snapshots

### original driver
![1](https://github.com/hzqst/unicorn_pe/raw/master/img/img1.png)

### vmprotect packed driver
![2](https://github.com/hzqst/unicorn_pe/raw/master/img/img2.png)

### vmprotect is fixing encrypted IAT
![3](https://github.com/hzqst/unicorn_pe/raw/master/img/img3.png)

### vmprotect goes back to original entry point
![4](https://github.com/hzqst/unicorn_pe/raw/master/img/img4.png)

### vmprotect packed DLL, full user-mode emulation.
![4](https://github.com/hzqst/unicorn_pe/raw/master/img/img5.png)

## License
This software is released under the MIT License, see LICENSE.

## Dependencies 
A modification of https://github.com/DarthTon/Blackbone is done for PE manual-mapping.

https://github.com/unicorn-engine/unicorn for emulation.

https://github.com/aquynh/capstone for disasm.
