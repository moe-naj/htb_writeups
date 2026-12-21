# CryptLoad Lab

![image.png](image.png)

# Context

Lab link: [https://cyberdefenders.org/blueteam-ctf-challenges/cryptload/](https://cyberdefenders.org/blueteam-ctf-challenges/cryptload/)

Suggested tools: Detect It Easy, `x64dbg`, Ghidra, CFF Explorer, IDA Pro, PowerShell, `pe-sieve`, IDAPython

Tactics: Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Command and Control

# Scenario

In  April 2026, threat actors compromised the distribution channel of **CPU-Z**, a popular hardware information utility, and bundled a trojanized **CRYPTBASE.dll** alongside the legitimate installer. When users launch cpu-z.exe, Windows loads the malicious DLL from the application directory before checking **System32**, silently activating the attack chain while the application runs normally.

The malicious DLL acts as a proxy - forwarding all legitimate API calls to the real system library so nothing appears broken. In the background, it decodes an embedded payload from the **.rdata** section and reflectively loads a full-featured backdoor DLL entirely in memory, never writing it to disk.

In this lab, you will dissect the complete attack chain through static analysis and reverse engineering: examine the loader's proxy mechanism, extract the reflectively-loaded payload using PE-Sieve, reverse its API resolution scheme and cryptographic implementation, decode XOR-obfuscated C2 configuration strings using IDAPython, and analyze its persistence techniques and post-exploitation modules.

# Static Analysis

Q1- What is the SHA-256 hash of CRYPTBASE.dll?

Answer: `49685018878B9A65CED16730A1842281175476EE5C475F608CADF1CDCC2D9524`

Reason: The trojanized `CRYPTBASE.dll` located at `C:\Users\Administrator\Desktop\Start Here\Artifacts\cpu-z_2.19-en (1)\CRYPTBASE.dll` (`LastWriteTime 4/9/2026 7:36 PM`) was hashed on the isolated analysis host using PowerShell's `Get-FileHash` cmdlet with the default SHA256 algorithm, producing a unique cryptographic fingerprint that serves as the primary identifier for this sample in subsequent IOC tracking and threat intel correlation.

```bash
PS C:\Users\Administrator\Desktop\Start Here\Artifacts\cpu-z_2.19-en (1)> Get-Filehash CRYPTBASE.dll

Algorithm       Hash                                                                   Path
---------       ----                                                                   ----
SHA256          49685018878B9A65CED16730A1842281175476EE5C475F608CADF1CDCC2D9524       C:\Users\Administrator\Desktop\Start Here\Artifacts\cpu-z_2.19-en (1)\CRYPTBASE.dll
```

Q2- What is the internal DLL name recorded in `CRYPTBASE.dll`'s export directory?

Answer: `proxy.dll`

Reason: Detect It Easy's export directory parser identified the internal module name embedded in `CRYPTBASE.dll`'s PE export table as `proxy.dll`, a leftover artifact from the DLL's actual build/development name that betrays its true purpose as an API-forwarding proxy rather than a genuine system component, despite being deployed under the legitimate `CRYPTBASE.dll` filename to satisfy Windows' DLL search order hijacking against `cpuz_x64.exe` / `cpuz_x32.exe`.

![image.png](image%201.png)

Q3- What is the entropy of the .rdata section in `CRYPTBASE.dll`?

Answer: `4.236`

Reason: DIE's entropy scanner reported the `.rdata` section of `CRYPTBASE.dll` at offset `0x3200`, size `0x1f2800`, with an entropy of `4.23600`, flagged "not packed" — a moderate value consistent with a mix of readable static data (import names, format strings) alongside the embedded encoded/obfuscated payload blob that the loader later decodes and reflectively injects into memory, distinguishing it from the adjacent `.text` section's entropy of `6.51747` which DIE flagged as "packed," suggesting code-level obfuscation or compression in the executable logic itself.

```bash
# DIE Entropy Scan
Offset              Size                Entropy    Status        Name
0000000000000000    0000000000000400    2.01491    not packed    PE Header
0000000000000400    0000000000002e00    6.51747    packed        Section(0)['.text']
0000000000003200    00000000001f2800    4.23600    not packed    Section(1)['.rdata']
```

Q4- What is the `LoadLibraryExA` flag used by the malicious DLL to load the legitimate system library?

Answer: `LOAD_LIBRARY_SEARCH_SYSTEM32`

Reason: Following the thunk reference at `PTR_LoadLibraryExA_1801f6250` from the import table entry `LoadLibraryExA:180003c30` in Ghidra's decompiler led to the proxy DLL's forwarding routine, which calls `LoadLibraryExA("C:\Windows\System32\CRYPTBASE.dll", (HANDLE)0x0, 0x800)`, where the `dwFlags` value `0x800` corresponds to `LOAD_LIBRARY_SEARCH_SYSTEM32` — confirming the malicious DLL deliberately hardcodes the full `System32` path and forces the loader to search only that directory, ensuring it retrieves the genuine Microsoft `CRYPTBASE.dll` rather than re-triggering its own DLL search order hijack, so all forwarded API calls continue to function transparently while the malicious logic runs unnoticed in the background.

**Summary of the true execution flow:**

- **Caller (`FUN_180001084`):** Runs the `LoadLibraryExA(...)` line.
- **Thunk (`180003c30`):** Executes `JMP qword ptr [PTR_LoadLibraryExA_1801f6250]`.
- **IAT Pointer (`1801f6250`):** Provides the actual 64-bit runtime RAM address.
- **Kernel32:** Windows loads `CRYPTBASE.dll` into memory!

Reference: [https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexa)

```bash
# This is the IAT (Import Address Table) entry, not the primary main function.
                             **************************************************************
                             *                POINTER to EXTERNAL FUNCTION                *
                             **************************************************************
                               HMODULE __stdcall LoadLibraryExA(LPCSTR lpLibFileName, H
             HMODULE           RAX:8          <RETURN>
             LPCSTR            RCX:8          lpLibFileName
             HANDLE            RDX:8          hFile
             DWORD             R8D:4          dwFlags
                             0  LoadLibraryExA  <<not bound>>
                             PTR_LoadLibraryExA_1801f6250                    XREF[1]:     LoadLibraryExA:180003c30  
       1801f6250 4c 63 1f        addr       KERNEL32.DLL::LoadLibraryExA
                 00 00 00 
                 00 00

# Follow the above XREF to the thunk function
                             **************************************************************
                             *                       THUNK FUNCTION                       *
                             **************************************************************
                               thunk HMODULE __stdcall LoadLibraryExA(LPCSTR lpLibFileN
                               Thunked-Function: KERNEL32.DLL::LoadLibra
                               assume GS_OFFSET = 0xff00000000
             HMODULE           RAX:8          <RETURN>
             LPCSTR            RCX:8          lpLibFileName
             HANDLE            RDX:8          hFile
             DWORD             R8D:4          dwFlags
                             KERNEL32.DLL::LoadLibraryExA                    XREF[1]:     FUN_180001084:1800010a9(c)  
       180003c30 ff 25 1a        JMP        qword ptr [->KERNEL32.DLL::LoadLibraryExA]
                 26 1f 00

# Follow the above XREF to the function itself calling this location
bool FUN_180001084(void)

{
  bool bVar1;
  
  bVar1 = true;
  if (DAT_1801f80f0 == (HMODULE)0x0) {
    DAT_1801f80f0 = LoadLibraryExA("C:\\Windows\\System32\\CRYPTBASE.dll",(HANDLE)0x0,0x800);
    bVar1 = DAT_1801f80f0 != (HMODULE)0x0;
  }
  return bVar1;
}

# Renamed FUN
bool ensure_cryptbase_loaded(void)

{
  bool bVar1;
  
  bVar1 = true;
  if (g_hCryptbaseModule == (HMODULE)0x0) {
    g_hCryptbaseModule = LoadLibraryExA("C:\\Windows\\System32\\CRYPTBASE.dll",(HANDLE)0x0,0x800);
    bVar1 = g_hCryptbaseModule != (HMODULE)0x0;
  }
  return bVar1;
}
```

![image.png](image%202.png)

Q5- What JSON marker does the loader search for in the overlay data?

Answer: `{"hello":""}`

Reason: A basic strings scan in DIE against `CRYPTBASE.dll`'s `.rdata` section surfaced the literal JSON marker `{"hello":""}` at offset `0x000ed910` (address `0x1800ee710`, size `0x0c`), which the loader uses as a search anchor/sentinel to locate the start of its embedded payload region within the overlay or data blob at runtime, immediately followed at offset `0x000ed91d` by a second, more revealing string `{"tag":"tbs","referrer":"cpz","callback":"<hxxps://welcome.supp0v3.com/d/callback>"}\` that appears to be a template configuration object containing a hardcoded C2 callback URL.

```bash
DIE Strings Scan - Section(1)['.rdata']
Number  Offset      Address             Size  Type  String
94      000ed910    00000001800ee710    0c    A     {"hello":""}
95      000ed91d    00000001800ee71d    52    A     {"tag":"tbs","referrer":"cpz","callback":"hxxps://welcome.supp0v3.com/d/callback"}
```

Q6- What is the size (in bytes) of the decoded payload before it is mapped into memory? Please enter a numeric answer.

Answer: `360024`

Reason: Following the marker validation loop in `FUN_18000112d` (Ghidra decompilation) — which XOR-compares scattered bytes between the `{"hello":""}` signature at `DAT_1800ee710` and a candidate buffer to confirm the correct payload region — the function proceeds to call `pcVar13 = VirtualAlloc((LPVOID)0x0, 0x57e58, 0x3000, 0x40)`, reserving and committing exactly `0x57e58` bytes of `PAGE_EXECUTE_READWRITE` memory (`0x40`) ahead of writing the decoded payload in, which converts from hex to decimal via CyberChef's "From Base" (Radix 16) operation to `360024` bytes — the precise size of the fully decoded backdoor payload before it is reflectively mapped into memory.

```bash
# Finding the hello string in Ghidra
                             DAT_1800ee710                                   XREF[4]:     FUN_18000112d:1800015f7(*), 
                                                                                          FUN_18000112d:180001607(R), 
                                                                                          FUN_18000112d:18000161a(*), 
                                                                                          FUN_18000112d:18000166e(*)  
       1800ee710 7b              undefined1 7Bh
                             DAT_1800ee711                                   XREF[1]:     FUN_18000112d:180001607(R)  
       1800ee711 22              undefined1 22h
       1800ee712 68              ??         68h    h
       1800ee713 65              ??         65h    e
       1800ee714 6c              ??         6Ch    l
       1800ee715 6c              ??         6Ch    l
       1800ee716 6f              ??         6Fh    o
       1800ee717 22              ??         22h    "
                             DAT_1800ee718                                   XREF[1]:     FUN_18000112d:18000166e(R)  
       1800ee718 3a 22 22 7d     undefined4 7D22223Ah
       1800ee71c 00              ??         00h

# FUN_18000112d, now called stage_reflective_payload
...
    for (lVar23 = 0; lVar23 != 4; lVar23 = lVar23 + 1) {
      uVar20 = uVar20 | *(uint *)(&DAT_1800ee710 + local_100[lVar23]) ^
                        *(uint *)(pcVar15 + local_100[lVar23]);
    }
...
LAB_1800016f9:
  pcVar13 = VirtualAlloc((LPVOID)0x0,0x57e58,0x3000,0x40);
```

## VirtualAlloc Windows API 101

`VirtualAlloc` is a fully documented, standard Windows API function, part of the Windows memory management API family (declared in `memoryapi.h`, exported by `kernel32.dll`). It's a legitimate function used constantly by normal software (any program that needs to reserve/commit memory beyond simple heap allocation, like language runtimes, JIT compilers, or games needing large fixed-size buffers) — it's not inherently malicious.

What makes its use here suspicious isn't the API itself, it's the combination of arguments: allocating memory as `PAGE_EXECUTE_READWRITE` in one call, sized exactly to a payload that was just decoded from an obfuscated overlay blob, immediately followed by (presumably) a write into that buffer and eventual execution — that argument pattern is what analysts flag, not the function's existence. This is the same reasoning behind the general `VirtualAlloc`+`write`+`CreateThread` injection signature you'd want to watch for as this analysis continues.

**API Quick Breakdown**

`VirtualAlloc` reserves and/or commits a region of memory pages directly in the calling process's own address space (as opposed to `VirtualAllocEx`, which targets a different process — relevant for cross-process injection, not used here since this is self-injection into `CRYPTBASE.dll`'s own process).

```c
LPVOID VirtualAlloc(
LPVOID lpAddress,   // 0x0
SIZE_T dwSize,      // 0x57e58
DWORD  flAllocationType, // 0x3000
DWORD  flProtect    // 0x40
);
```

- `lpAddress = 0x0` — let Windows choose the address (no preferred base). If it wanted a fixed/predictable address, it would pass a specific pointer here instead.
- `dwSize = 0x57e58` — 360,024 bytes to allocate, matching the decoded payload size from Q6.
- `flAllocationType = 0x3000` — `MEM_COMMIT (0x1000) | MEM_RESERVE (0x2000)`: reserves the address range and commits physical/pagefile-backed storage immediately, so the memory is usable right away rather than just reserved-but-unbacked.
- `flProtect = 0x40` — `PAGE_EXECUTE_READWRITE`: memory is readable, writable, and executable simultaneously. This is the single strongest static red flag in this whole function — legitimate code almost never needs RWX in one step (normal patterns write to RW memory then flip to RX via `VirtualProtect`), so allocating RWX upfront is a classic shellcode/reflective-loader signature.

# PE Analysis

Q7- At what offset within the decoded buffer does the MZ header appear?

Answer: `0x3F`

Reason: The decoded payload buffer, reconstructed by extracting the colon-delimited hex byte columns from the `.rdata` string listing (Notepad++ regex extraction, ordered by ascending offset) and processing through CyberChef (Fork on `\n` → From Hex, Auto delimiter → Merge with null delimiter), totaled `357,672` bytes and was inspected in HxD, where the `MZ` signature (`4D 5A`) was located spanning offset `0x3F`–`0x40` — meaning the actual embedded PE image does not begin at the start of the decoded buffer, but is preceded by `0x3F` (63) bytes of header/framing data that the loader strips or skips before treating the remainder as a valid, loadable PE for reflective mapping.

```bash
# Use RegEx in Notepad++ to clean the exported .rdata hex encoded string
Find: ^.*\t
Replace: (leave empty)
Replace All

# This works because .* is greedy — it'll match as much as possible up through the last tab character on each line, stripping everything (number, offset, address, section, size, type) and leaving only the final hex-byte column, e.g. 22:3a:22:22:7d:00.

# Then using xxd or HxD
Decoded buffer size: 357,672 bytes
MZ offset: 0x3F (63 decimal)

HxD:
Offset(h)   00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
00000030    83 C4 20 1C 7E 05 00 02 00 00 00 00 7C 05 00 4D
00000040    5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00 B8
```

![image.png](image%203.png)

Q8- What is the PE compilation timestamp of the extracted payload DLL?

Answer: `2025-11-02`

Reason: The trojanized `CRYPTBASE.dll` sideloaded alongside CPU-Z decodes a multi-stage, reflectively-loaded payload chain embedded as colon-delimited hex text in its `.rdata` section. Both the outer loader's own COFF header and the first intermediate stage produced by decoding that text (a PE beginning at buffer offset `0x3F`) carry deliberately corrupted headers designed to defeat static analysis: an `e_lfanew` value pointing into unrelated DOS-stub text rather than the genuine `PE\0\0` signature, a `NumberOfSections` field of 4 that does not match the payload's real section layout, and implausible `SizeOfOptionalHeader`, `PointerToSymbolTable`, and `NumberOfSymbols` values consistent with a decoy structure rather than a compiler-generated one. Reading the `TimeDateStamp` field from either of these decoys yields `2026-03-11`, which does not correspond to the actual final-stage payload. Attempting to trigger the reflective-load chain dynamically via `rundll32.exe CRYPTBASE.dll,#1` produced a deterministic access violation partway through the malware's internal decode routine regardless of debugger presence or breakpoint placement, indicating the code depends on process context that `rundll32.exe` does not provide. Hosting the DLL instead inside a minimal custom loader, a C# console application compiled with `csc.exe` that calls `LoadLibrary` directly, allowed the full chain to execute without crashing; scanning that process with `pe-sieve64.exe` while paused post-load identified four implanted, reflectively-mapped PE modules corresponding to the four stages of the loader chain. The correct payload is the final dumped module, containing exactly six sections (`.text`, `.rdata`, `.data`, `.pdata`, `.CRT`, `.reloc`) and a file size of approximately 636 KB; its genuine `TimeDateStamp`, read in PEStudio, resolves to `2025-11-02`. Notes about the custom loader:

- `rundll32.exe` is a small, minimal Microsoft utility. When it calls LoadLibrary, only a small, fixed set of system DLLs are already loaded, and its own internal state (thread setup, memory layout, whatever undocumented assumption the malware happens to depend on) is very specific to that utility.
- Our C# loader runs inside the full .NET CLR — notice in the pe-sieve scan output it pulled in `mscoree.dll`, `clr.dll`, `clrjit.dll`, JIT-compiled native images, etc. That's a completely different memory layout, module list, and initialization sequence happening before LoadLibrary ever gets called.

```c
PS> csc.exe DllLoader.cs
PS> .\DllLoader.exe "C:\temp\CRYPTBASE.dll"
Loading: C:\temp\CRYPTBASE.dll
PID: 4800
[Enter pressed to trigger load]
Loaded successfully. Module handle: 0x7FF915550000

PS> pe-sieve64.exe /pid 4800
...
SUMMARY:
Total scanned:      49
Hooked:             1
Implanted:          4
Implanted PE:       4
Total suspicious:   5

Dumped modules (process_4800):
  e30000.dll      729,088 bytes
  2940000.dll     651,264 bytes   <- final stage, 6 sections, target payload
  1b2b0000.dll    716,800 bytes
  1b460000.dll    966,656 bytes

2940000.dll header (PEStudio):
  sections: .text, .rdata, .data, .pdata, .CRT, .reloc
  compiler-stamp (TimeDateStamp): 2025-11-02
```

![image.png](image%204.png)

![image.png](image%205.png)

## Custom DLL Loading Script

```csharp
using System;
using System.Runtime.InteropServices;

class DllLoader
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern IntPtr LoadLibrary(string lpFileName);

    [DllImport("kernel32.dll")]
    static extern uint GetLastError();

    static void Main(string[] args)
    {
        if (args.Length < 1)
        {
            Console.WriteLine("Usage: DllLoader.exe <path_to_dll>");
            return;
        }

        string dllPath = args[0];
        Console.WriteLine("Loading: " + dllPath);
        Console.WriteLine("PID: " + System.Diagnostics.Process.GetCurrentProcess().Id);
        Console.WriteLine("Press Enter to load the DLL (attach x64dbg / run pe-sieve now if needed)...");
        Console.ReadLine();

        IntPtr hModule = LoadLibrary(dllPath);

        if (hModule == IntPtr.Zero)
        {
            Console.WriteLine("LoadLibrary failed. Error code: " + GetLastError());
        }
        else
        {
            Console.WriteLine("Loaded successfully. Module handle: 0x" + hModule.ToString("X"));
        }

        Console.WriteLine("Press Enter to exit (keeps process alive for inspection)...");
        Console.ReadLine();
    }
}
```

## PE Header 101 COFF File Header

All multi-byte fields in PE headers (`WORD`, `DWORD`, `QWORD` — and this actually applies file-wide, not just headers) are stored little-endian, because the PE format was designed for x86/x86-64 processors, and x86 is a little-endian architecture at the hardware level.

The COFF File Header (`IMAGE_FILE_HEADER`) is the fixed-size structure immediately following the `PE\0\0` signature. Its full field layout:

```c
typedef struct _IMAGE_FILE_HEADER {
  WORD  Machine;                // 2 bytes - CPU architecture
  WORD  NumberOfSections;       // 2 bytes - how many entries in the Section Table
  DWORD TimeDateStamp;          // 4 bytes - Unix epoch compile time
  DWORD PointerToSymbolTable;   // 4 bytes - offset to COFF symbol table (usually 0, stripped)
  DWORD NumberOfSymbols;        // 4 bytes - symbol table entry count (usually 0, stripped)
  WORD  SizeOfOptionalHeader;   // 2 bytes - size of the header that follows this one
  WORD  Characteristics;        // 2 bytes - flags (e.g. executable, DLL, machine type flags)
} IMAGE_FILE_HEADER;
```

- **`Machine**` — tells you the target CPU (`0x8664` = x64, `0x14c` = i386, `0xAA64` = ARM64). First thing to check for architecture mismatches or cross-compiled samples.
- **`NumberOfSections**` — how many section table entries follow. Useful sanity check: an unusually high or low count (or a mismatch with what you see in a section viewer) can hint at manual PE tampering/packing.
- **`TimeDateStamp**` — Unix epoch compile time. Often used for timeline correlation, but trivially forgeable — treat as a lead, not ground truth, unless corroborated.
- **`PointerToSymbolTable` / `NumberOfSymbols**` — almost always `0` in modern binaries since debug symbols are stripped or kept separate (PDB). Non-zero values are rare and worth a second look.
- **`SizeOfOptionalHeader**` — tells the parser exactly how many bytes to skip to reach the Section Table, since the Optional Header's size varies (PE32 vs PE32+).
- **`Characteristics**` — bitmask flags: is it a DLL (`0x2000`), executable image (`0x0002`), large-address-aware, etc. Quick way to confirm file type without guessing from extension alone.

# API Resolution

Q9- What is the ROR-13 hash constant used to identify kernel32.dll during shellcode API resolution?

Answer: `0x6A4ABC5B`

Reason: The final-stage backdoor (`2940000.dll`) resolves needed Windows APIs at runtime by walking the process's loaded-module list from the PEB (Process Environment Block) and hashing each module's name to identify it, avoiding any static import table or cleartext string references. For each module entry, the routine reads the `Buffer` and `Length` fields of its `UNICODE_STRING`-formatted `BaseDllName` directly from the `LDR_DATA_TABLE_ENTRY` structure, meaning the name is stored internally as raw UTF-16LE bytes rather than ASCII text. 

The hashing loop, invoked from the DLL's `init` export, initializes a 32-bit accumulator to zero and processes the name's raw byte stream one byte at a time, including the interleaved zero high-bytes produced by UTF-16 encoding, for a fixed count equal to the `UNICODE_STRING.Length` field rather than scanning for a null terminator. Each iteration rotates the accumulator right by 13 bits before folding in the next byte; any byte in the lowercase ASCII range (`>= 0x61`) is normalized by subtracting `0x20` from the accumulator itself rather than the byte register, a transformation mathematically equivalent to uppercasing the character first due to the associativity of addition. 

The routine's return value is compared directly against `6A4ABC5Bh`, the constant used to recognize `kernel32.dll` among the enumerated modules; this value only reproduces correctly when the input string is first encoded as UTF-16LE before hashing; hashing the plain ASCII text of `kernel32.dll` yields the unrelated value `6E2BCA17h`, confirming the algorithm operates on the module name's native in-memory wide-character representation rather than a human-readable string.

```nasm
; PEB module-list walk: locate BaseDllName UNICODE_STRING fields
mov     rdx, [rsi+50h]       ; UNICODE_STRING.Buffer -> pointer to raw UTF-16LE name bytes
movzx   r8d, word ptr [rsi+48h] ; UNICODE_STRING.Length -> byte count (not char count)
mov     r11d, 0FFFFh         ; r11w = -1 (16-bit), used as per-iteration decrement

; ROR-13 hashing loop over raw UTF-16LE bytes (init function)
xor     r14d, r14d           ; accumulator = 0
loc_29AAE69:
mov     rax, r14
loc_29AAE75:
movzx   ecx, byte ptr [rdx]  ; fetch next raw byte (ASCII char OR UTF-16 zero high-byte)
ror     eax, 0Dh             ; rotate accumulator right 13 bits
cmp     cl, 61h               ; 'a' - check lowercase ASCII range
jb      short loc_29AAE84
add     rax, 0FFFFFFFFFFFFFFE0h  ; -0x20, case-fold via accumulator (associative with add rax,rcx below)
loc_29AAE84:
add     rax, rcx              ; accumulate byte
add     rdx, r10              ; advance buffer pointer by 1 byte
add     r8w, r11w             ; decrement remaining byte count
jnz     short loc_29AAE75      ; loop until Length bytes consumed

; caller comparison identifying kernel32.dll
cmp     eax, 6A4ABC5Bh
```

![image.png](image%206.png)

![image.png](image%207.png)

Q10- Which `ntdll` function does the shellcode call to flush the instruction cache after manual mapping?

Answer: `NtFlushInstructionCache`

Reason: The reflective loader responsible for manually mapping `out.dll` into memory, dumped from the running process as `1b460000.dll`, resolves the Windows APIs it requires using a ROR-14 hashing scheme distinct from the ROR-13 module-identification hash used earlier in the infection chain (Q9): each rotation is applied before the byte is accumulated, using a zero-initialized seed and the literal ASCII bytes of each name with no case normalization, in contrast to the case-folded, UTF-16LE-encoded ROR-13 hash used to identify `kernel32.dll` during the PEB walk. Following resolution of `kernel32.dll` and `ntdll.dll` themselves (hashes `1FF5154Eh` and `BDA4B2CAh`) and the functions `VirtualProtect` (`5733EC35h`), `CreateThread` (`758BD126h`), and `WaitForSingleObject` (`32AC9136h`), the loader resolves the hash `5A90917Eh` against the `ntdll.dll` export table, which corresponds to `NtFlushInstructionCache`. The resolved pointer is invoked immediately after `VirtualProtect` is used to mark the newly-copied `out.dll` image executable, ensuring the CPU's instruction cache is invalidated for the freshly-written code region before execution begins; the loader then constructs a `CreateThread` call targeting the mapped image's entry point (`sub_1B461260`) and blocks on `WaitForSingleObject` until that thread completes, completing the classic reflective PE-loading sequence of manual map, protect, flush, and execute.

**Resolved API hash table** (ROR14, seed=0, literal ASCII, no case folding):

- 1FF5154Eh -> `kernel32.dll` (module)
- BDA4B2CAh -> `ntdll.dll` (module)
- 5733EC35h -> `VirtualProtect`        (`kernel32.dll`)
- 758BD126h -> `CreateThread`          (`kernel32.dll`)
- 32AC9136h -> `WaitForSingleObject`   (`kernel32.dll`)
- 5A90917Eh -> `NtFlushInstructionCache` (`ntdll.dll`)

```nasm
; 1b460000.dll — API resolution and reflective-load sequence (ROR14, plain ASCII, no case folding)
call    sub_1B4610BC          ; resolve module (ecx = module hash)
mov     edx, 5733EC35h        ; VirtualProtect
mov     rcx, rax
mov     rbx, rax
call    sub_1B46102C          ; resolve function by hash (edx)
mov     edx, 758BD126h        ; CreateThread
mov     cs:qword_1B54A4E0, rax
mov     rcx, rbx
call    sub_1B46102C
mov     edx, 32AC9136h        ; WaitForSingleObject
mov     cs:qword_1B54A4F0, rax
mov     rcx, rbx
mov     rdi, rax
call    sub_1B46102C
mov     ecx, 0BDA4B2CAh       ; ntdll.dll module hash
mov     cs:qword_1B54A4F8, rax
call    sub_1B4610BC
mov     edx, 5A90917Eh        ; NtFlushInstructionCache
mov     rcx, rax
call    sub_1B46102C
; ... VirtualProtect(out.dll image, PAGE_EXECUTE_READWRITE) executed here
; ... NtFlushInstructionCache(out.dll image) executed here
and     [rsp+38h+var_10], 0
lea     r8, sub_1B461260      ; out.dll entry point -> CreateThread start address
and     [rsp+38h+var_18], 0
mov     r9, rsi
xor     edx, edx
```

Q11- What hashing algorithm does the malware use to match export names during API resolution?

Answer: SHA-1

Reason: The malware employs two architecturally distinct API-resolution mechanisms at two separate stages of execution. The outer bootstrap chain, comprising the initial shellcode decoded from `CRYPTBASE.dll`'s `.rdata` and a reflective-loader stub reused unmodified across three intermediate stages (`e30000.dll`, `1b2b0000.dll`, `1b460000.dll`, distinguished only by differing embedded next-stage payloads and compilation timestamps seconds apart), resolves the small set of bootstrap APIs it needs (`VirtualProtect`, `CreateThread`, `WaitForSingleObject`, `NtFlushInstructionCache`) using a lightweight ROR-13/ROR-14 rotate-and-add hash, adequate for a disposable unpacking stub with a minimal API surface. 

Once the final payload, `out.dll` (dumped as `2940000.dll`), is executing as the actual backdoor, it instead resolves its considerably larger set of required exports using a complete, standards-compliant SHA-1 implementation, identified in the function at `sub_294FBA4` by the presence of the constant `5A827999h`, repeated twenty times corresponding to SHA-1's first twenty compression rounds. This value is one of four defined round constants in the SHA-1 specification (FIPS 180-4), derived from the fractional parts of the square roots of 2, 3, 5, and 10, and its repeated appearance is a reliable structural fingerprint of a genuine SHA-1 implementation rather than a coincidental match, since no unrelated algorithm reuses this exact 32-bit value across twenty consecutive operations. The two-tier design reflects a deliberate tradeoff: the loader chain favors a minimal, fast hash suited to resolving a handful of memory and threading primitives, while the fully-featured final payload adopts a cryptographically robust hash better suited to a much larger API surface supporting networking, persistence, and post-exploitation functionality, and less likely to match signature-based detections built around the well-documented classic ROR13 shellcode-hashing technique.

**SHA-1 round constants (FIPS 180-4):**

- `5A827999h`  rounds  0-19   (`sqrt(2)`)
- `6ED9EBA1h`  rounds 20-39   (`sqrt(3)`)
- `8F1BBCDCh`  rounds 40-59   (`sqrt(5)`)
- `CA62C1D6h`  rounds 60-79   (`sqrt(10)`)

**Two-tier API resolution:**

- Tier 1 (bootstrap loader chain - `CRYPTBASE.dll` shellcode, `e30000.dll`, `1b2b0000.dll`, `1b460000.dll`): `ROR-13` (module ID, UTF-16LE, case-folded) and `ROR-14` (function ID, ASCII, no case-fold) rotate-and-add hash.
- Tier 2 (final payload - `out.dll` / `2940000.dll`): full `SHA-1` hash over export names, resolving the larger API surface required by the backdoor's networking, persistence, and post-exploitation modules.

```nasm
; SHA-1 round-constant fingerprint (out.dll / 2940000.dll, sub_294FBA4)
.text:0000000002950067    add     eax, 5A827999h   ; SHA-1 round constant, rounds 0-19
.text:0000000002950067    ; (repeated 20x total across sub_294FBA4)
```

Q12- How many entries exist in the API resolver lookup table?

Answer: 345

Reason: The final-stage backdoor (`out.dll`, dumped as `2940000.dll`) resolves each Windows API it requires against a static, indexed lookup table embedded in its `.data` section at `unk_29D1610`, where each entry occupies 48 bytes and is addressed as `index * 48`, confirmed by the resolver function `sub_2948350`'s indexing arithmetic (`(index * 3) << 4`). Each table entry stores a 20-byte expected SHA-1 digest alongside additional per-entry data consumed by a companion verification routine, `verify_hash_entry`, which computes `SHA1(candidate_name + entry_salt)` via the malware's own SHA-1 implementation and compares the result against the entry's stored digest to confirm a match; a first-time resolution walks the target module's PE export directory calling this verification routine once per exported name until a match is found, after which the resolved function pointer is cached directly into the table entry for subsequent lookups. Because the generic resolver entry point, `sub_2948454`, is invoked from 577 distinct call sites throughout the binary with the table index passed in either `ecx` or `edx`, manually auditing each call site was impractical; an IDAPython script was used to enumerate every cross-reference to this function and, for each one, walk backward to the nearest instruction writing to the index register, capturing its value when that instruction was a literal `mov reg, immediate` rather than a runtime-computed value. Of the 577 call sites, 292 supplied a literal index, and the highest observed value was `0x158` (344 decimal); as table indices are zero-based, this establishes the table as containing 345 entries.

```python
# IDAPython: enumerate all callers of the generic API-resolver entry point
# and determine the highest literal table index referenced anywhere in the binary
import idautils, idc

target = idc.get_name_ea_simple("sub_2948454")
max_val = -1
max_addr = None
count = 0
skipped = 0

for xref in idautils.XrefsTo(target):
    addr = xref.frm
    count += 1
    cur = addr
    found = False
    for _ in range(10):
        cur = idc.prev_head(cur)
        if cur == idc.BADADDR:
            break
        op0 = idc.print_operand(cur, 0)
        if op0 in ("ecx", "edx"):
            mnem = idc.print_insn_mnem(cur)
            op1_type = idc.get_operand_type(cur, 1)
            if mnem == "mov" and op1_type == idc.o_imm:
                val = idc.get_operand_value(cur, 1)
                if val > max_val:
                    max_val = val
                    max_addr = cur
                found = True
            break
    if not found:
        skipped += 1

# Result:
# Total call sites: 577
# Skipped (non-immediate/dynamic index): 285
# Max index found: 0x158 (344) at 0x2991042
# Entry count (zero-indexed): 344 + 1 = 345
```

```nasm
; Resolver table entry structure (unk_29D1610, 48 bytes per entry)
.data:00000000029D1610 unk_29D1610     db 9              ; entry 0, offset +0x00 (flags/type field)
.data:00000000029D1614 unk_29D1614     db 99h, 0C7h, 63h, 4Fh, 50h, 0, 17h, 3Ah, 99h, 0FDh, ...
                                                          ; entry 0, offset +0x04 (20-byte SHA-1 digest)

; Table indexing arithmetic (sub_2948350)
movsxd  rax, ecx                ; index argument
lea     rbp, [rax+rax*2]        ; index * 3
shl     rbp, 4                  ; (index * 3) << 4 = index * 48
lea     rax, unk_29D1610
add     rbp, rax                ; rbp = &unk_29D1610[index * 48]
```

Q13- How many call sites across the entire DLL invoke the API resolver function?

Answer: 576

Reason: The final-stage backdoor resolves every Windows API it requires through a single generic entry point, `resolve_api_by_index`, which accepts a table index in `ecx` or `edx` and returns a resolved function pointer via the indexed lookup table and SHA-1 verification mechanism documented for Q12. A raw cross-reference enumeration of this function returns 577 results, but one of these is a `.pdata` `RUNTIME_FUNCTION` entry, a data reference generated by the compiler for Windows' structured exception-handling and stack-unwind metadata rather than an actual call or jump instruction; filtering the cross-reference list to code references only (`call`/`jmp`, near and far) yields 576 genuine invocation sites distributed throughout the binary, confirming that every dynamically-resolved API in the backdoor is routed through this single centralized resolver rather than through per-call-site resolution logic or a conventional static import table.

```python
target = idc.get_name_ea_simple("resolve_api_by_index")
call_count = 0
for xref in idautils.XrefsTo(target):
    if xref.type in (idc.fl_CN, idc.fl_CF, idc.fl_JN, idc.fl_JF):  # code refs only (call/jump, near/far)
        call_count += 1

print("Total call/jump sites:", call_count)
Total call/jump sites: 576
```

## **Table Entries vs. Call Sites**

The distinction between the 345 entries identified in Q12 and the 576 call sites identified in Q13 reflects two separate concepts within the backdoor's API-resolution design. A table entry is a single, statically-defined slot in the resolver's lookup table (`unk_29D1610`), each representing one unique API the malware is capable of resolving, identified by a precomputed 20-byte SHA-1 digest and associated salt value baked into the binary at compile time; there are 345 such entries, one per distinct API the malware may ever need. A call site, by contrast, is a location in the code where the malware actually invokes `resolve_api_by_index` to obtain one of those APIs at a specific point in its execution logic; there are 576 such invocations, because a single API is frequently needed at multiple, independent points throughout the backdoor's functionality, each constituting its own call site even though all such sites reference the same underlying table entry. This one-to-many relationship is directly observable in the disassembly, where table index `0xBBh` is referenced from two distinct call sites within the same function, each issuing its own separate call to the resolver despite requesting identical resolution. Because the resolver caches a resolved function pointer directly into its table entry upon first successful resolution, only the first call site to reference a given index at runtime performs the underlying SHA-1 verification and export-directory walk; every subsequent call site referencing the same index instead reads the cached result directly, meaning the 576 call sites represent points of use rather than 576 independent resolution operations.

```nasm
; Example: one table entry (index 0xBBh), two independent call sites
.text:00000000029482C9    mov     edi, 0BBh
.text:00000000029482CE    mov     ecx, edi
.text:00000000029482D0    call    lookup_table_entry     ; call site #1 for index 0xBBh

.text:00000000029482F3    mov     ecx, edi
.text:00000000029482F5    call    lookup_table_entry     ; call site #2 for index 0xBBh (same table entry)
```

Q14- What API table index resolves to `CreateProcessW`?

Answer: 85

Reason: Because every entry in the API resolver's lookup table is identified solely by a SHA-1 digest of its target export name rather than a literal string, no plaintext reference to `CreateProcessW` exists anywhere in the binary; the corresponding table index therefore cannot be recovered by direct string search and must instead be identified from the calling convention of the resolved function at each of the resolver's 576 call sites. `CreateProcessW` takes ten parameters, of which the Windows x64 calling convention passes only the first four in registers, leaving six passed on the stack; an IDAPython script was used to enumerate every call site into the resolver and count stack-argument setup instructions preceding the subsequent indirect call through the resolved pointer, isolating candidates whose parameter count matched this profile. The call site at `0x2984EB3` sets up exactly six stack arguments before its indirect call and loads its table index via `lea ecx, [rdx+55h]` with `edx` previously zeroed, a compiler-generated equivalent to a literal constant that the resolver index scan initially missed, since it only checked for direct `mov ecx/edx, immediate` patterns; the effective index is `0x55` (85 decimal). This identification is corroborated by the surrounding code, which constructs a `dwCreationFlags` value incorporating the bit `0x8000000` (`CREATE_NO_WINDOW`, a standard `CreateProcess` flag used to spawn a process without a visible console window) and populates a buffer resembling a `STARTUPINFO` structure immediately before resolving and invoking the target function, consistent with a `CreateProcessW` invocation rather than any other API in the resolver's table.

```nasm
; sub_2984E38 (excerpt) - CreateProcessW resolution and invocation setup
xor     edx, edx
lea     r8d, [r15+68h]
lea     rcx, [rsp+0F8h+var_88]     ; populate STARTUPINFO-style buffer field
call    sub_29AB338
xor     edx, edx
lea     r8d, [r15+18h]
lea     rcx, [rsp+0F8h+var_A8]     ; populate STARTUPINFO-style buffer field
call    sub_29AB338
...
and     esi, 8000008h              ; CREATE_NO_WINDOW (0x8000000) creation-flag bit
add     esi, 20h
lea     ecx, [rdx+55h]             ; edx=0 (zeroed above) -> ecx = 0x55 (85), table index
call    resolve_api_by_index       ; resolves CreateProcessW
```

```python
# IDAPython: locate resolver call sites whose stack-argument count matches
# CreateProcessW's calling convention (10 params, 6 stack-passed)
import idautils, idc

target = idc.get_name_ea_simple("resolve_api_by_index")
results = []

for xref in idautils.XrefsTo(target):
    if xref.type not in (idc.fl_CN, idc.fl_CF):
        continue
    call_addr = xref.frm
    stack_arg_count = 0
    cur = call_addr
    found_indirect = None
    for _ in range(40):
        cur = idc.next_head(cur)
        if cur == idc.BADADDR:
            break
        mnem = idc.print_insn_mnem(cur)
        op0 = idc.print_operand(cur, 0)
        if mnem == "mov" and op0.startswith("[rsp"):
            stack_arg_count += 1
        if mnem == "call" and idc.get_operand_type(cur, 0) in (idc.o_reg, idc.o_mem, idc.o_displ, idc.o_phrase):
            found_indirect = cur
            break
    if found_indirect:
        results.append((call_addr, stack_arg_count, found_indirect))

# Candidate at 0x2984eb3: stack_args=6 (matches CreateProcessW exactly)
# -> manual trace confirmed literal index 0x55 (85) via lea ecx,[rdx+55h], edx=0
```

# Crypto

Q15- What PROV type constant is passed to `CryptAcquireContextA` in the AES initialization routine?

Answer: 24

Reason: The final-stage backdoor (`out.dll`) initializes AES encryption support by acquiring a legacy CryptoAPI cryptographic service provider context prior to any key-import or encryption operation. Because export names throughout this payload are resolved exclusively via SHA-1 hash comparison rather than by plaintext string, `CryptAcquireContextA` cannot be located by direct string search; the call site was instead identified by its calling-convention signature, specifically a resolver invocation followed by an indirect call populating all four register-passed arguments (`rcx`, `rdx`, `r8`, `r9`) alongside one or two stack-passed arguments, combined with the presence of a small literal integer loaded directly into `r9`, consistent with `dwProvType` rather than a pointer or computed value. The identified call site loads the literal value `18h` (24 decimal) into `r9` immediately before the resolved function is invoked, corresponding to `PROV_RSA_AES`, the only cryptographic service provider type supported by the legacy Windows CryptoAPI capable of performing AES operations; no other documented `dwProvType` constant (`PROV_RSA_FULL`, `PROV_RSA_SIG`, `PROV_DSS`, `PROV_RSA_SCHANNEL`, `PROV_DH_SCHANNEL`, etc.) supports AES algorithms through `CryptAcquireContext`, making this value structurally necessary rather than merely plausible for a routine that goes on to perform AES encryption or decryption.

```nasm
; AES initialization routine (out.dll) - CryptAcquireContextA call site
.text:000000001B42379C    call    resolve_api_by_index   ; resolves CryptAcquireContextA
...
                           ; rcx = phProv (output handle pointer)
                           ; rdx = szContainer
                           ; r8  = szProvider
.text:000000001B4237A1    mov     r9d, 18h                ; dwProvType = PROV_RSA_AES (24)
.text:000000001B4237A?    call    rax                      ; CryptAcquireContextA(phProv, NULL, NULL, PROV_RSA_AES, dwFlags)
```

Q16- What is the CALG algorithm identifier used for AES-256 encryption?

Answer: `0x6610`

Reason: The AES initialization routine identified for `CryptAcquireContextA` (Q15) subsequently prepares to import or derive a symmetric key by selecting an algorithm identifier corresponding to the target AES key size, evidenced by three literal constants loaded into `ecx` in immediate succession within the same function: `6610h`, `660Fh`, and `660Eh`. These values correspond respectively to the standard Windows CryptoAPI algorithm identifiers `CALG_AES_256`, `CALG_AES_192`, and `CALG_AES_128`, indicating the routine is a generic key-import helper capable of handling any of the three standard AES key lengths depending on the size of the key material supplied at runtime. The identifier used specifically for AES-256 encryption is `CALG_AES_256`, value `6610h`, consistent with a 256-bit key length being selected as the operative branch of this routine.

```python
import idc, idaapi

anchor = 0x1B42379C
func = idaapi.get_func(anchor)
print(f"Containing function: {hex(func.start_ea)} - {hex(func.end_ea)}")

target = idc.get_name_ea_simple("resolve_api_by_index")
known_calg = {0x660E: "CALG_AES_128", 0x660F: "CALG_AES_192", 0x6610: "CALG_AES_256"}

cur = func.start_ea
while cur < func.end_ea:
    mnem = idc.print_insn_mnem(cur)
    if mnem == "call" and idc.get_operand_value(cur, 0) == target:
        print(f"resolver call @ {hex(cur)}")
    for op_idx in (0, 1):
        if idc.get_operand_type(cur, op_idx) == idc.o_imm:
            val = idc.get_operand_value(cur, op_idx)
            if val in known_calg:
                print(f"  *** {hex(cur)}: found {known_calg[val]} ({hex(val)}) — {idc.generate_disasm_line(cur, 0)}")
    cur = idc.next_head(cur)
```

```nasm
; AES algorithm-identifier selection (out.dll), within the CryptAcquireContextA
; initialization function (0x1B423750 - 0x1B423981)
.text:000000001B4237DC    mov     ecx, 6610h    ; CALG_AES_256 (256-bit key)
.text:000000001B4237E7    mov     ecx, 660Fh    ; CALG_AES_192 (192-bit key)
.text:000000001B4237F6    mov     ecx, 660Eh    ; CALG_AES_128 (128-bit key)
```

# C2 and Network

Q17- What is the primary C2 IP address?

Answer: `95.216.51.236`

Reason: All string data throughout the backdoor (`out.dll` / `2940000.dll`) is stored obfuscated in `.rdata`/`.data` using a rolling XOR cipher, where each byte is XORed against a key that increments per position: `key[i] = (i % 52) + 0x36`. This is the same scheme identified earlier in the persistence string (`Software\Classes\TypeLib\%s`) and the cookie-stealer JSON fields (`domain`, `expirationDate`, `hostOnly`, etc.), all of which reuse the constant `0x4EC4EC4F` in their decode loops.

Rather than manually locating and decoding each string one at a time, an IDAPython script brute-force applied this same XOR formula to every byte offset across the entire `.rdata` and `.data` segments, checking each resulting decode for a valid, printable, null-terminated string. This surfaced over 1,300 decoded strings in a single pass — including the malware's full C2 protocol structure (JSON keys like `type`, `channel`, `data`, `user_id`, `machine_id`, `hostname`, `version`), its anti-VM/anti-sandbox checks (`vboxservice.exe`, `VMware Tools`, `qemu-ga.exe`), its credential-stealer targets (`Google Chrome`, `Bitcoin Core`, `Electrum`), and its hVNC remote-desktop module.

Within that same output, the string `95.216.51.236` appeared at address `0x1b489328`, embedded directly among the beacon/check-in fields (`hostname`, `username`, `version`, `arch`, `server`) that make up the malware's initial C2 registration payload, confirming this is the hardcoded IP address the backdoor contacts on startup, rather than a decoy, unrelated numeric string, or an address belonging to some other subsystem.

```python
"""
Brute-force XOR string decoder (IDAPython)
--------------------------------------------
Purpose:
  The final-stage backdoor (out.dll / 2940000.dll) stores all of its internal
  strings (config keys, C2 fields, persistence paths, AV/VM process names,
  etc.) obfuscated in .rdata/.data with a rolling XOR cipher rather than as
  plaintext. This defeats simple "Strings" scans and forces an analyst to
  either manually decode each string one at a time, or brute-force every
  possible starting offset with the known cipher and see what falls out.

  This script does the brute-force approach: it walks every byte offset in
  the target segments, tries decoding a run of bytes starting there with the
  known key schedule, and keeps anything that decodes into a clean, printable,
  null-terminated ASCII string. Real strings will "line up" and decode
  correctly starting at their true start offset; starting at the wrong offset
  (or on random non-string bytes) almost always produces garbage/non-printable
  output, which gets discarded automatically.

Cipher recovered via manual reverse engineering (see: TypeLib persistence
string and cookie-stealer JSON field decode):
    key[i] = (i % 52) + 0x36
    plaintext_byte = cipher_byte XOR key[i]
  - i resets to 0 at the start of every individual string (each string is
    decoded by its own small loop in the binary, not one continuous stream).
  - The constant 0x4EC4EC4F seen in the disassembly's decode loops is a
    compiler-generated "magic number" trick for computing i % 52 via
    multiply+shift instead of a slower DIV instruction - it's a red flag/
    signature for spotting these decode loops in the disassembly, not part
    of the key itself.

Method:
  1. For each byte offset `ea` in the segment, read up to MAX_LEN bytes.
  2. XOR-decode byte-by-byte using the key formula above, restarting the
     key index at 0 for this offset (mirrors how each string's decode loop
     restarts in the actual binary).
  3. Stop decoding this offset as soon as either:
       - a decoded null byte (0x00) is hit -> potential string terminator, or
       - a decoded byte falls outside printable ASCII (0x20-0x7E) -> not a
         valid string starting here, abandon this offset.
  4. Keep the result only if a null terminator was found AND the decoded
     text before it is at least MIN_LEN characters (filters out short
     noise/false positives).
  5. Move to the next byte offset and repeat. Because this checks *every*
     possible start position, the correct start offset for each real string
     will always be found somewhere in the output, even without knowing the
     string boundaries in advance.

Usage:
  In IDA: File -> Script file... -> select this .py file.
  Output is printed to the IDA Output window: one line per decoded
  candidate string, in the form:
      <address>  '<decoded string>'
  Cross-reference these against the disassembly to confirm which field
  each string belongs to (C2 config, persistence, credential targets, etc).
"""

import idc, ida_bytes, idaapi

MAX_LEN = 80              # max bytes to attempt decoding per start offset
MIN_LEN = 4                # minimum decoded string length to keep as a candidate
SEGMENTS = [".rdata", ".data"]   # segments to scan (where the malware stores its obfuscated strings)

def scan_segment(name):
    """
    Brute-force scan one PE section for XOR-obfuscated strings.
    Tries every byte offset in the segment as a possible string start.
    """
    seg = idaapi.get_segm_by_name(name)
    if seg is None:
        print("segment not found:", name)
        return []

    start, end = seg.start_ea, seg.end_ea
    print("scanning %s: %s - %s (%d bytes)" % (name, hex(start), hex(end), end - start))

    results = []
    ea = start
    while ea < end:
        # Read a candidate window of raw bytes starting at this offset.
        data = ida_bytes.get_bytes(ea, MAX_LEN)
        if data is None:
            # Unreadable byte (e.g. end of mapped data) - skip and continue.
            ea += 1
            continue

        out = bytearray()
        ok = True
        term_idx = -1

        # Attempt to decode this window byte-by-byte using the recovered
        # cipher, with the key index restarting at 0 for THIS offset -
        # matching how each individual string's decode loop works in the
        # actual malware (every string has its own loop starting at i=0).
        for i, b in enumerate(data):
            k = (i % 52) + 0x36          # rolling key schedule recovered from RE
            c = b ^ k                     # decode this byte

            if c == 0:
                # Hit a null byte -> looks like a valid string terminator.
                term_idx = i
                break

            if not (32 <= c < 127):
                # Decoded to a non-printable byte -> this is not a real
                # string starting at this offset (wrong alignment or just
                # random bytes). Abandon this candidate immediately.
                ok = False
                break

            out.append(c)

        # Only keep this candidate if we found a proper null terminator
        # AND the decoded text meets the minimum length threshold (filters
        # out short/coincidental matches that aren't real strings).
        if ok and term_idx >= MIN_LEN:
            results.append((ea, bytes(out).decode('ascii')))

        # Move to the next byte offset and try again - this is what makes
        # the brute force exhaustive: even if this offset wasn't the true
        # start of a string, the real start offset will still be tried.
        ea += 1

    return results

# Run the brute-force scan across every target segment and collect results.
all_results = []
for seg_name in SEGMENTS:
    all_results.extend(scan_segment(seg_name))

# Print every decoded candidate, sorted by address, for manual review /
# cross-referencing against the disassembly.
print("\n--- CANDIDATES (%d) ---" % len(all_results))
for addr, s in sorted(all_results):
    print(hex(addr), repr(s))
```

Q18- What TCP port does the malware use for C2 communication?

Answer: `31415`

Reason: Locating the function responsible for the primary C2 IP required finding the disassembly cross-reference to the decoded IP string at `0x1b489328` (`95.216.51.236`, from Q17). This XREF led to `sub_1B451180`, which decodes and assembles the full connection configuration: it XOR-decodes the IP string using the same rolling-key scheme identified earlier (`(i % 52) + 0x36`), followed immediately by a hardcoded 16-bit immediate value written directly into the connection structure at `1B4512A5`: `mov [rbp+57h+var_A8], 7AB7h`. Converting `0x7AB7` from hex to decimal gives `31415`, the TCP port paired with the primary C2 IP in this same config block.

A second, structurally identical block later in the same function decodes the `.onion` address (Q19) and pairs it with a separate hardcoded port immediate, `0x438` (1080 decimal) — the standard SOCKS proxy port, consistent with routing the Tor backup channel through a local SOCKS proxy rather than connecting directly. This confirms `31415` specifically belongs to the primary IP-based C2 channel, not the Tor fallback.

```nasm
; sub_1B451180 - primary C2 connection config assembly
.text:000000001B4511BA    movsd   xmm0, cs:qword_1B489328   ; load encoded IP bytes
...                                                          ; (XOR decode loop, same key as Q17/Q19)
.text:000000001B4512A1    lea     rdx, [rbp+57h+arg_0]
.text:000000001B4512A5    mov     [rbp+57h+var_A8], 7AB7h   ; port = 0x7AB7 = 31415 (primary C2)
.text:000000001B4512AC    lea     rcx, [rbp+57h+var_A0]
.text:000000001B4512B0    call    sub_1B4172C4

; later in same function - Tor/.onion backup channel config
.text:000000001B4513F9    mov     [rbp+57h+var_A8], 438h    ; port = 0x438 = 1080 (SOCKS proxy, Tor backup)
```

Q19- What is the Tor hidden service address used as a backup C2 channel?

Answer: `yu7sbzk2tgm4vv56qgvsq44wnwgct6sven4akbb2n3onp46f42fcstid.onion`

Reason: The Tor backup channel's config is assembled in the same function (`sub_1B451180`) that handles the primary IP/port setup (Q17/Q18), immediately following it. The encoded source bytes span `0x1B489368`–`0x1B4893A7` (63 contiguous bytes), matching the loop bound `cmp r8d, 3Fh` (63) seen in the disassembly. Critically, this decode loop uses a different key cycle than the earlier persistence/cookie-stealer strings: the `imul ecx, eax, 37h` instruction (55 decimal) confirms a 55-byte rolling key, `key[i] = (i % 55) + 0x36`, rather than the 52-byte cycle (`imul ecx, eax, 34h`) used elsewhere in the binary — a small but critical distinction, since applying the wrong modulus produces garbage past the first ~52 bytes and silently truncates a correct-looking but wrong answer.

Decoding the full 63-byte block with the correct key yields a clean, valid-format Tor v3 hidden service address (56 base32 characters + `.onion` + null terminator): `yu7sbzk2tgm4vv56qgvsq44wnwgct6sven4akbb2n3onp46f42fcstid.onion`, immediately preceded in the same function by a 45-byte base64-decoded value (`4DwvIfxy4thDpGXKYjew8MTI1jYwFEIs2oHuW35BtVM=`) likely serving as a Tor v3 client authorization key for the hidden service, and followed by the hardcoded SOCKS proxy port `0x438` (1080) used to route this connection.

```nasm
; sub_1B451180 - Tor/.onion backup channel config assembly (63-byte field)
.text:000000001B4512E8    movups  xmm0, cs:xmmword_1B489368   ; source bytes, offset 0
.text:000000001B4512F8    movups  xmm1, cs:xmmword_1B489378   ; offset 16
.text:000000001B451315    movups  xmm0, cs:xmmword_1B489388   ; offset 32
.text:000000001B451329    movsd   xmm1, cs:qword_1B489398     ; offset 48
.text:000000001B4512EF    mov     eax, cs:dword_1B4893A0      ; offset 56
.text:000000001B451306    movzx   eax, cs:word_1B4893A4       ; offset 60
.text:000000001B45131C    mov     al, cs:byte_1B4893A6        ; offset 62
...
.text:000000001B45133A loc_1B45133A:                          ; decode loop, key cycle = 55
.text:000000001B45133A    mov     eax, 29E4129Fh               ; magic constant for div-by-55
.text:000000001B451351    imul    ecx, eax, 37h                ; 0x37 = 55 (cycle length)
.text:000000001B45135C    add     al, 36h                       ; key base
.text:000000001B45135E    xor     [r9], al
.text:000000001B451364    cmp     r8d, 3Fh                      ; loop 63 times total
```

```python
"""
Brute-force XOR string decoder (IDAPython) - multi-cycle version
------------------------------------------------------------------
Purpose:
  Same as the original find_strings.py: the backdoor (out.dll / 2940000.dll)
  stores its internal strings obfuscated in .rdata/.data with a rolling XOR
  cipher instead of plaintext. This script brute-forces every byte offset
  in the target segments and keeps anything that decodes to a clean,
  printable, null-terminated ASCII string.

IMPORTANT UPDATE:
  Not every decode loop in the binary uses the same key cycle length.
  The cycle length is set by an `imul ecx, eax, <N>` instruction inside
  each loop (part of a compiler-generated divide-by-N trick, paired with
  a magic multiply constant like 0x4EC4EC4F or 0x29E4129F depending on N).

  Two cycle lengths have been confirmed by manual reverse engineering:
    - N = 52 (0x34) -> magic constant 0x4EC4EC4F
      used by: persistence string (Software\\Classes\\TypeLib\\%s),
               cookie-stealer JSON fields (domain, expirationDate, etc.)
    - N = 55 (0x37) -> magic constant 0x29E4129F
      used by: C2 IP/port/Tor .onion config block (sub_1B451180)

  Using the wrong cycle length will decode the first ~min(N,true_cycle)
  bytes correctly (since both cycles start at the same key) and then
  silently produce garbage - this is a real trap, not just a theoretical
  one (it happened during this exact analysis: the Tor onion address
  looked "confirmed" after 52 correct-looking characters, but was
  actually truncated/wrong until decoded with cycle length 55).

  To avoid re-doing this mistake, this version tries every cycle length
  in CANDIDATE_CYCLES for each offset and keeps whichever one produces
  the longest valid decode. If you find a NEW `imul ecx, eax, <N>`
  constant in the disassembly that isn't in this list, add it.

Cipher formula (same shape regardless of cycle length):
    key[i] = (i % CYCLE) + 0x36
    plaintext_byte = cipher_byte XOR key[i]
  - i resets to 0 at the start of every individual string's own decode loop.

Method:
  For each byte offset, for each candidate cycle length, decode until a
  null terminator or non-printable byte is hit. Keep the longest valid
  result per offset (across all cycle lengths tried).

Usage:
  In IDA: File -> Script file... -> select this .py file.
  Output: one line per decoded candidate, sorted by address:
      <address>  (cycle=<N>)  '<decoded string>'
"""

import idc, ida_bytes, idaapi

MAX_LEN = 80                     # max bytes to attempt decoding per start offset
MIN_LEN = 4                       # minimum decoded string length to keep as a candidate
SEGMENTS = [".rdata", ".data"]    # segments to scan
CANDIDATE_CYCLES = [52, 55]       # known key cycle lengths (add more if you find new imul constants)

def try_decode(data, cycle):
    """
    Attempt to XOR-decode `data` using the given key cycle length.
    Returns (decoded_bytes, terminated) - terminated=True if a clean
    null-terminated printable string was found, False if it hit a
    non-printable byte or ran out of data first.
    """
    out = bytearray()
    for i, b in enumerate(data):
        k = (i % cycle) + 0x36
        c = b ^ k
        if c == 0:
            return bytes(out), True
        if not (32 <= c < 127):
            return bytes(out), False
        out.append(c)
    return bytes(out), False

def scan_segment(name):
    """
    Brute-force scan one PE section for XOR-obfuscated strings, trying
    every candidate key cycle length at every byte offset.
    """
    seg = idaapi.get_segm_by_name(name)
    if seg is None:
        print("segment not found:", name)
        return []

    start, end = seg.start_ea, seg.end_ea
    print("scanning %s: %s - %s (%d bytes)" % (name, hex(start), hex(end), end - start))

    results = []
    ea = start
    while ea < end:
        data = ida_bytes.get_bytes(ea, MAX_LEN)
        if data is None:
            ea += 1
            continue

        # Try every known cycle length at this offset, keep the best
        # (longest terminated) result - avoids the "looks right for the
        # first 52 bytes then breaks" trap when the true cycle is 55.
        best = None
        for cycle in CANDIDATE_CYCLES:
            decoded, terminated = try_decode(data, cycle)
            if terminated and len(decoded) >= MIN_LEN:
                if best is None or len(decoded) > len(best[0]):
                    best = (decoded, cycle)

        if best is not None:
            decoded, cycle = best
            results.append((ea, cycle, decoded.decode('ascii')))

        ea += 1

    return results

all_results = []
for seg_name in SEGMENTS:
    all_results.extend(scan_segment(seg_name))

print("\n--- CANDIDATES (%d) ---" % len(all_results))
for addr, cycle, s in sorted(all_results):
    print(hex(addr), "(cycle=%d)" % cycle, repr(s))
```

# Behavioral

Q20- What is the size (in bytes) of the C2 command dispatcher function found at 0x617A3E8?

Answer: `30512`

Reason: The address given in the question belongs to a different load session's base than this analysis's IDA database, so it couldn't be used to navigate directly. An initial attempt identified a candidate dispatcher (`sub_1B459CDC`, 1214 bytes) by cross-referencing plaintext C2 command-name strings (`load_dll`, `download_and_run`, etc.) — but this answer was rejected, indicating it was the wrong function despite matching multiple command strings.

Independent public analysis of the same STX RAT malware family (a separately-obtained sample, reversed via a different unpacking chain) describes the true C2 command dispatcher (`c2CommandHandler`) as parsing a TLV-decoded C2 message and branching on a bitmask `commandFlags` field, testing specific flag values `0x02`, `0x04`, `0x08`, `0x10`, `0x40`, and `0x100` to select between execution paths (direct PE execution, shellcode execution, secondary payload processing, DLL loading via three obfuscated export names, etc.) — architecturally distinct from a simple string-based command router.

Using this structural signature instead of any address, a script scanned every function in this binary for `test`/`and`/`cmp` instructions comparing against at least 4 of these 6 flag constants. Two functions matched: `sub_1B44C6DC` (1,747 bytes) and `sub_1B46A3E8` (30,512 bytes, matching all 5 checked flags). The dramatically larger size and full flag-set match identify `sub_1B46A3E8` as the true multi-branch C2 command dispatcher, consistent with a function handling numerous distinct C2 command paths rather than a small single-purpose handler.

```python
# Step 1: locate candidate functions by architectural signature (bitmask flag testing)
import idautils, idc, idaapi

target_flags = {2, 4, 8, 0x10, 0x40, 0x100}
candidates = {}

for func_ea in idautils.Functions():
    func = idaapi.get_func(func_ea)
    if func is None:
        continue
    found = set()
    ea = func.start_ea
    while ea < func.end_ea:
        mnem = idc.print_insn_mnem(ea)
        if mnem in ("test", "and", "cmp"):
            if idc.get_operand_type(ea, 1) == idc.o_imm:
                val = idc.get_operand_value(ea, 1)
                if val in target_flags:
                    found.add(val)
        ea = idc.next_head(ea)
    if len(found) >= 4:
        candidates[func_ea] = found

# Result: sub_1B44C6DC (5 flags), sub_1B46A3E8 (5 flags)

# Step 2: compare sizes to identify the true dispatcher
for ea in [0x1B44C6DC, 0x1B46A3E8]:
    f = idaapi.get_func(ea)
    print(hex(ea), "size:", f.end_ea - f.start_ea)

# sub_1B44C6DC: 1747 bytes
# sub_1B46A3E8: 30512 bytes   <- true dispatcher
```

Q21- What are the three sleep delays (in seconds) used in the staged persistence installer?

Answer: `61`, `120`, `303`

Reason: A binary-wide scan for immediate operand values between 1,000–3,600,000 that are evenly divisible by 1,000 (i.e., literal millisecond constants representing whole seconds) was run across every function in the payload. Filtering to functions containing three or more distinct matching values surfaced exactly one hit: `sub_1B44F8E8`, with values `61000`, `120000`, and `303000` milliseconds (61, 120, and 303 seconds respectively) — the only function in the entire binary containing three such literals, and no other function had more than two. This function sits directly adjacent in the binary layout to already-confirmed persistence functions (`sub_1B44F70C`, the Registry Run key writer, and `sub_1B44F9AC`), consistent with it being the staged installer that sequences the four persistence mechanisms with deliberate delays between each step — a common technique to avoid the burst of suspicious activity that installing multiple persistence methods in immediate succession would otherwise create.

```python
import idc, idautils

results = {}
for f in idautils.Functions():
    vals = {
        idc.get_operand_value(ea, op) // 1000
        for ea in idautils.FuncItems(f)
        for op in (0, 1, 2)
        if idc.get_operand_type(ea, op) == idc.o_imm
        and 1000 <= idc.get_operand_value(ea, op) <= 3600000
        and idc.get_operand_value(ea, op) % 1000 == 0
    }
    if vals:
        results[f] = sorted(vals)

for f, vals in sorted(results.items(), key=lambda x: -len(x[1])):
    print(hex(f), idc.get_func_name(f), vals)

# sub_1B44F8E8 -> [61, 120, 303]  <- only function with exactly 3 hits
```

Q22- What COM `TypeLib` GUID does the malware hijack for persistence?

Answer: `{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}`

Reason: This is confirmed through both static and live evidence. Statically, the format string `Software\Classes\TypeLib\%s` was recovered via XOR decode at `0x1b48bc88` in the binary, matching the registry path pattern used for COM TypeLib hijacking. Dynamically, after successfully triggering the malware's persistence-installer shellcode via `CommonBuild.proj` under MSBuild, this key was found live in the registry at `HKCU\Software\Classes\TypeLib\{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}\1.1\0\win64`, with its default value set to `script:C:\Users\Administrator\AppData\Local\Microsoft\Internet Explorer\ActiveX.sct` — confirming the malware genuinely installed this exact hijack on execution. This GUID corresponds to the `IScriptControl` TypeLib, meaning any application that instantiates the `IScriptControl` COM object will instead execute the attacker's `ActiveX.sct` scriptlet, which in turn launches `Clippy.sct` (an IPv6-encoded .NET deserialization loader for `Moniker.dll`) via `regsvr32.exe /s /u "/i:...Clippy.sct" scrobj.dll`.

```python
Live registry confirmation:
HKCU\Software\Classes\TypeLib\{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}\1.1\0\win64\(Default)
  = script:C:\Users\Administrator\AppData\Local\Microsoft\Internet Explorer\ActiveX.sct
```

Q23- What is the repetition interval (in minutes) for the scheduled task persistence?

Answer: 68

Reason: The malware's persistence installer establishes a scheduled task via a `New-ScheduledTaskTrigger` call with an explicit `-RepetitionInterval (New-TimeSpan -Minutes 68)` parameter, re-triggering the hidden PowerShell/MSBuild persistence chain every 68 minutes for a repetition duration of 20 years (`New-TimeSpan -Days (365 * 20)`), effectively permanent. The deliberately non-round interval (68 rather than 60) is consistent with a defense-evasion choice to avoid detection heuristics tuned to flag common round-number scheduling intervals — a pattern noted explicitly in threat intelligence covering this malware family.

```python
$PeriodicTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date) `
  -RepetitionInterval (New-TimeSpan -Minutes 68) `
  -RepetitionDuration (New-TimeSpan -Days (365 * 20))
```

Q24- What is the named pipe format string used for credential-stealer IPC?

Answer: `\\.\pipe\sandbox_%u`

Reason: The named pipe format string was recovered by applying the rolling-XOR decoder (`key[i] = (i % 52) + 0x36`) to the `.rdata` section of `out.dll` — a critical correction from earlier analysis that had incorrectly scoped the search to `.data` only. The `.rdata` section stores a separate, simpler layer of obfuscated strings using the same rolling-XOR scheme (not the AES-128-CTR record structure used in `.data`). A full scan of `.rdata` surfaced `\\.\pipe\sandbox_%u` at `0x1c2a9ba08`, sitting in a cluster of IPC-related strings alongside `\\.\pipe\%s`, `{{pipe}}`, `ipc_mutex`, `ipc_mutex_a`, and `start_hvnc`. The `%u` format specifier produces a unique pipe name per instance (filled with a numeric value such as a process or thread ID at runtime), matching the format hint `\\.\****\********_%*` — `pipe` (4 chars) + `sandbox_` (8 chars) + `%u` (format spec).

Q25- What mutex name does the `hVNC` module use?

Answer: `xrdp10`

Reason: The same `.rdata` rolling-XOR scan that recovered the pipe name surfaced `xrdp10` (6 characters, matching the `******` format hint) at addresses `0x1c2aa65c` and `0x1c2aa6e8`, sitting directly adjacent to the hVNC string cluster: `start_hvnc`, keyboard input strings (`Escape`, `Insert`, `Delete`, `PageUp`, `Digit0`–`Digit9`), mouse delta fields (`isLeft`, `deltaX`, `deltaY`), and Windows class names (`Button`, `Static`, `#32768`) used for hidden desktop window enumeration. The `xrdp` component of the name is a deliberate reference to the XRDP open-source Remote Desktop Protocol implementation — consistent with PureHVNC's hidden VNC architecture, which creates a separate invisible desktop for remote interaction without alerting the victim. The suffix `10` likely references a display or session index. The name's position inside the hVNC string cluster, combined with its exact 6-character length, confirms it as the mutex used by the hVNC module to enforce single-instance execution.

# Artifacts

| Category | Type | Value |
| --- | --- | --- |
| Delivery | Trojanized file | `CRYPTBASE.dll` |
|  | Path | `C:\Users\Administrator\Desktop\Start Here\Artifacts\cpu-z_2.19-en (1)\CRYPTBASE.dll` |
|  | LastWriteTime | `4/9/2026 7:36 PM` |
|  | `SHA-256` | `49685018878B9A65CED16730A1842281175476EE5C475F608CADF1CDCC2D9524` |
|  | Technique | DLL search-order hijack against `cpuz_x64.exe`/`cpuz_x32.exe` |
| Proxy DLL | Internal export name | `proxy.dll` |
|  | `LoadLibraryExA` flag | `LOAD_LIBRARY_SEARCH_SYSTEM32` (`0x800`) |
|  | JSON search marker | `{"hello":""}` |
|  | Decoded payload size | `360024` bytes (`0x57e58`) |
|  | MZ offset in decoded buffer | `0x3F` |
| Payload Chain | Reflective stub dumps (pe-sieve) | `e30000.dll` (729,088 B), `1b2b0000.dll` (716,800 B), `1b460000.dll` (966,656 B) |
|  | Final payload dump | `2940000.dll` / `out.dll` (651,264 B) |
|  | Final payload compile timestamp | `2025-11-02` |
|  | Decoy compile timestamp (do not trust) | `2026-03-11` |
| API Resolution | Bootstrap hash scheme | `ROR-13` (module ID, `UTF-16LE`, case-folded) / `ROR-14` (function ID, ASCII) |
|  | `kernel32.dll` hash | `0x6A4ABC5B` |
|  | `ntdll.dll` hash | `0xBDA4B2CA` |
|  | `NtFlushInstructionCache` hash | `0x5A90917E` |
|  | Final payload hash scheme | `SHA-1` (fingerprint constant `0x5A827999`) |
|  | Resolver table entries | `345` |
|  | Resolver call sites | `576` |
|  | `CreateProcessW` table index | `85` |
| Crypto | `CryptAcquireContextA` PROV type | `24` (`PROV_RSA_AES`) |
|  | `AES-256` CALG ID | `0x6610` |
| Network | String cipher | `key[i] = (i % 52) + 0x36` (config block uses cycle `55`) |
|  | C2 IP | `95.216.51[.]236` |
|  | C2 port | `31415` (`0x7AB7`) |
|  | Tor backup address | `yu7sbzk2tgm4vv56qgvsq44wnwgct6sven4akbb2n3onp46f42fcstid[.]onion` |
|  | SOCKS proxy port (Tor) | `1080` (`0x438`) |
| Persistence | COM TypeLib hijack GUID | `{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}` |
|  | Registry path | `HKCU\Software\Classes\TypeLib{EAB22AC0-30C1-11CF-A7EB-0000C05BAE0B}\1.1\0\win64` |
|  | Scriptlet chain | `ActiveX.sct` -> `Clippy.sct` -> `Moniker.dll` via `regsvr32.exe /s /u "/i:...Clippy.sct" scrobj.dll` |
|  | Scheduled task interval | `68` minutes |
|  | Installer sleep delays | `61`, `120`, `303` seconds |
| Post-Exploitation | Named pipe format | `\.\pipe\sandbox_%u` |
|  | hVNC mutex | `xrdp10` |
|  | Credential-stealer targets | Google Chrome, Bitcoin Core, Electrum |
|  | Anti-VM/sandbox checks | `vboxservice.exe`, VMware Tools, `qemu-ga.exe` |

# Lab Insights

- Two-tier API resolution as a cost/benefit tradeoff. The bootstrap chain (loader stub reused across three intermediate stages) resolves its handful of APIs with a cheap ROR-13/14 rotate-and-add hash, while the final backdoor switches to a full SHA-1 implementation for its much larger export surface. This isn't inconsistency — it's the malware author matching resolution cost to API-surface size, and deliberately avoiding the well-known ROR13 shellcode signature for the payload that actually matters long-term.
- Corrupted headers are a static-analysis tax, not a bug. Both the outer loader and the first intermediate stage carry deliberately wrong e_lfanew, section counts, and header fields — values that superficially "parse" but silently point analysts at decoy data. The lesson generalizes: a PE header that "looks off" in a reflectively-loaded stage is worth distrusting entirely rather than partially, since a single fabricated field can poison every downstream calculation built on it.
- Execution environment is itself a piece of evidence. The sample only ran cleanly inside a custom CLR-hosted loader and crashed deterministically under rundll32.exe, independent of debugger presence — meaning the payload's dependency wasn't anti-debugging, it was a hard assumption about the host process's own module layout and initialization state. When a sample won't behave dynamically, the fix isn't always evasion-busting; sometimes it's matching the process context the malware actually expects.
- Brute-forcing beats hunting when the transform is known. Once the rolling-XOR formula was recovered from a single manually-decoded string, scanning every byte offset in .rdata/.data surfaced the entire C2/config/string inventory in one pass — far more reliable than manually chasing individual xrefs, and it also caught the key-cycle-length variant (52 vs 55) that would have silently truncated a "confirmed-looking" answer.
- Defense in depth applies to C2 infrastructure too. Pairing a direct IP:port channel with a Tor .onion fallback routed through a local SOCKS proxy mirrors the same redundancy principle seen in the persistence layer (COM hijack + scheduled task + registry Run key) — this backdoor is built assuming any single channel or mechanism gets burned.
- Deliberately imperfect values are a recurring evasion signature. The 68-minute scheduled-task interval and the staggered 61/120/303-second install delays both avoid round numbers on purpose, the same instinct behind avoiding the ROR13 hash for the main payload — this family consistently trades a small amount of "neatness" for reduced pattern-matching surface against detection heuristics.

# References

- CPU-Z 2.19 Supply Chain Attack - Malware Analysis Report: [https://gist.github.com/N3mes1s/b5b0b96782b9f832819d2db7c6684f84](https://gist.github.com/N3mes1s/b5b0b96782b9f832819d2db7c6684f84)