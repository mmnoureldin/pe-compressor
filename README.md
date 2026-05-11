# PeCompressor_Rust
 
**What:** Compresses a PE file with LZW. Output is `PeFileCompressed.lzw` which gets embedded in PePacker's .rsrc section via `resources.rc`.
 
**Build:**
```
cargo build --release
```
 
**Usage:**
```
PeCompressor.exe mimikatz.exe
```
 
**Output:** `PeFileCompressed.lzw` in current directory. Copy this to the PePacker/PePackerDll project root before building.
 
**Output format:** `[LZW compressed data][original PE size as u64 LE]`
 
---
