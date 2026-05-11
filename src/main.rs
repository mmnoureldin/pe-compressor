// ============================================================================
// PeCompressor - LZW PE Compression Tool
// ============================================================================
//
// [PURPOSE]
// Compresses a PE file (EXE or DLL) using the LZW algorithm and writes
// the compressed output as "PeFileCompressed.lzw". This file is then
// embedded into PePacker's .rsrc section via resources.rc.
//
// [OUTPUT FORMAT]
// The output file has this layout:
//   [ LZW compressed data ] [ original PE size as u64 (8 bytes, little-endian) ]
//
// The last 8 bytes store the original uncompressed PE size. PePacker reads
// these 8 bytes at runtime to know how much memory to allocate for decompression.
//
// [USAGE]
//   PeCompressor.exe <path_to_pe_file>
//   Example: PeCompressor.exe mimikatz.exe
//   Output:  PeFileCompressed.lzw (in current directory)
//
// [SOURCE TRACKING]
// NEW - Rust port of C PePacker/PeCompressor/main.c + lzw.c
// This is a standard Rust application (uses std) unlike PePacker itself (no_std).
// The LZW algorithm is ported from the lzw-eddy library:
//   https://github.com/eloj/lzw-eddy
//   Copyright (c) 2020-2022, Eddy L O Jansson. Licensed under The MIT License.
//
// [FLOW]
//   1. Read PE file from disk
//   2. Verify it's a valid x64 PE (check MZ + PE signature + characteristics)
//   3. Compress the PE data using LZW
//   4. Append the original PE size as 8 bytes at the end
//   5. Write "PeFileCompressed.lzw" to disk
// ============================================================================

use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;

/// Output filename - must match what resources.rc references
const OUTPUT_NAME: &str = "PeFileCompressed.lzw";

// ============================================================================
// LZW COMPRESSION ENGINE
// ============================================================================
//
// [PORTED FROM]
// C PePacker/PeCompressor/lzw.c (lzw-eddy library)
//
// [HOW LZW COMPRESSION WORKS]
// LZW builds a dictionary of previously-seen byte sequences:
//   1. Start with 256 single-byte entries (one per byte value 0x00-0xFF)
//   2. Read input bytes and find the longest prefix already in the dictionary
//   3. Output the code for that prefix
//   4. Add (prefix + next byte) as a new dictionary entry
//   5. When dictionary fills up (4096 entries at 12-bit codes), emit CODE_CLEAR
//      to reset and start building a new dictionary
//   6. At end of input, emit CODE_EOF
//
// The output is a stream of variable-width codes (9-12 bits), packed into bytes.

mod lzw {
    // Configuration constants (must match decompressor in PePacker/Lzw.rs)
    const LZW_MIN_CODE_WIDTH: u32 = 9;   // Starting code width
    const LZW_MAX_CODE_WIDTH: u32 = 12;  // Maximum code width
    const LZW_MAX_CODES: usize = 1 << LZW_MAX_CODE_WIDTH; // 4096

    const SYMBOL_BITS: u32 = 8;
    const SYMBOL_MASK: u32 = (1 << SYMBOL_BITS) - 1;
    const PARENT_SHIFT: u32 = SYMBOL_BITS;
    const PARENT_MASK: u32 = (1 << LZW_MAX_CODE_WIDTH) - 1;
    const PREFIXLEN_SHIFT: u32 = LZW_MAX_CODE_WIDTH + SYMBOL_BITS;
    const PREFIXLEN_MASK: u32 = (1 << LZW_MAX_CODE_WIDTH) - 1;

    const CODE_CLEAR: u32 = 1 << SYMBOL_BITS;     // 256 - reset dictionary
    const CODE_EOF: u32 = CODE_CLEAR + 1;          // 257 - end of stream
    const CODE_FIRST: u32 = CODE_CLEAR + 2;        // 258 - first user code

    type LzwNode = u32;

    // ---- Node field accessors ----
    // Each node packs: [prefix_len:12][parent:12][symbol:8] into a u32

    fn lzw_node_symbol(node: LzwNode) -> u8 {
        (node & SYMBOL_MASK) as u8
    }

    fn lzw_node_parent(node: LzwNode) -> u16 {
        ((node >> PARENT_SHIFT) & PARENT_MASK) as u16
    }

    fn lzw_node_prefix_len(node: LzwNode) -> u16 {
        ((node >> PREFIXLEN_SHIFT) & PREFIXLEN_MASK) as u16
    }

    fn lzw_make_node(symbol: u8, parent: u16, len: u16) -> LzwNode {
        ((len as u32) << PREFIXLEN_SHIFT) | ((parent as u32) << PARENT_SHIFT) | (symbol as u32)
    }

    fn mask_from_width(width: u32) -> u32 {
        (1u32 << width) - 1
    }

    // ---- LZW string table ----

    struct LzwStringTable {
        code_width: u32,
        next_code: u16,
        prev_code: u16,
        node: Vec<LzwNode>,
    }

    // ---- LZW compressor state ----

    struct LzwState {
        tree: LzwStringTable,
        was_init: bool,
        must_reset: bool,
        rptr: usize,        // Read pointer into source data
        wptr: usize,        // Write pointer into destination buffer
        bitres: u32,         // Bit reservoir for variable-width code packing
        bitres_len: u32,     // Number of valid bits in reservoir
        longest_prefix: usize,
        longest_prefix_allowed: usize,
    }

    impl LzwState {
        fn new() -> Self {
            LzwState {
                tree: LzwStringTable {
                    code_width: LZW_MIN_CODE_WIDTH,
                    next_code: CODE_FIRST as u16,
                    prev_code: CODE_EOF as u16,
                    node: vec![0u32; LZW_MAX_CODES],
                },
                was_init: false,
                must_reset: false,
                rptr: 0,
                wptr: 0,
                bitres: 0,
                bitres_len: 0,
                longest_prefix: 0,
                longest_prefix_allowed: 0,
            }
        }
    }

    // ---- Reset dictionary to initial state ----

    fn lzw_reset(state: &mut LzwState) {
        state.tree.prev_code = CODE_EOF as u16;
        state.tree.next_code = CODE_FIRST as u16;
        state.tree.code_width = LZW_MIN_CODE_WIDTH;
        state.must_reset = false;
    }

    // ---- Initialize compressor (fill first 256 entries) ----

    fn lzw_init(state: &mut LzwState) {
        for i in 0..(1u32 << SYMBOL_BITS) {
            state.tree.node[i as usize] = lzw_make_node(i as u8, 0, 0);
        }
        state.rptr = 0;
        state.bitres = 0;
        state.bitres_len = 0;
        state.was_init = true;
        lzw_reset(state);
    }

    // ---- Output a code to the bit reservoir ----

    fn lzw_output_code(state: &mut LzwState, code: u16) {
        state.bitres |= (code as u32) << state.bitres_len;
        state.bitres_len += state.tree.code_width;
        state.tree.prev_code = code;
    }

    // ---- Flush packed bits to the output buffer ----

    fn lzw_flush_reservoir(state: &mut LzwState, dest: &mut [u8], is_final: bool) {
        // Flush complete bytes
        while state.bitres_len >= 8 {
            dest[state.wptr] = (state.bitres & 0xFF) as u8;
            state.wptr += 1;
            state.bitres >>= 8;
            state.bitres_len -= 8;
        }
        // On final flush, write any remaining partial byte
        if is_final && state.bitres_len > 0 {
            dest[state.wptr] = state.bitres as u8;
            state.wptr += 1;
            state.bitres = 0;
            state.bitres_len = 0;
        }
    }

    // ---- Look up a prefix in the string table ----
    // Returns true if the prefix exists, with its code in *code

    fn lzw_string_table_lookup(state: &LzwState, prefix: &[u8], code: &mut u16) -> bool {
        let len = prefix.len();
        if len == 0 { return false; }

        // Single-byte prefix: always in the initial 256 entries
        if len == 1 {
            *code = state.tree.node[prefix[0] as usize] as u16;
            return true;
        }

        // Search backwards through user-defined codes
        let mut i = state.tree.next_code as usize;
        while i > CODE_FIRST as usize {
            i -= 1;
            let mut node = state.tree.node[i];

            if len - 1 == lzw_node_prefix_len(node) as usize {
                let mut matched = true;
                let mut current_node = node;
                for j in 0..len {
                    if prefix[len - j - 1] != lzw_node_symbol(current_node) {
                        matched = false;
                        break;
                    }
                    if lzw_node_prefix_len(current_node) == 0 {
                        if j == len - 1 {
                            *code = i as u16;
                            return true;
                        }
                        matched = false;
                        break;
                    }
                    current_node = state.tree.node[lzw_node_parent(current_node) as usize];
                }
            }
        }

        false
    }

    // ---- Core LZW compression function ----
    // Processes source data and writes compressed codes to dest.
    // Returns number of bytes written, or 0 when done.

    fn lzw_compress(state: &mut LzwState, src: &[u8], dest: &mut [u8]) -> isize {
        let slen = src.len();
        let dlen = dest.len();

        if !state.was_init {
            lzw_init(state);
            lzw_output_code(state, CODE_CLEAR as u16);
        }

        let mut code: u16 = CODE_EOF as u16;
        let mut prefix_end: usize = 0;
        state.wptr = 0;

        // Process input data
        while state.rptr + prefix_end < slen {
            // Check if output buffer has room
            if state.wptr + (state.tree.code_width >> 3) as usize + 1 + 2 + 2 > dlen {
                return state.wptr as isize;
            }

            prefix_end += 1;

            // Check if prefix is too long
            let overlong = state.longest_prefix_allowed > 0
                && prefix_end >= state.longest_prefix_allowed;

            // Look up current prefix in dictionary
            let existing_code = lzw_string_table_lookup(
                state,
                &src[state.rptr..state.rptr + prefix_end],
                &mut code,
            );

            // If prefix not in dictionary (or too long), output the code and add new entry
            if !existing_code || overlong {
                let symbol = src[state.rptr + prefix_end - 1];
                let parent = code;
                let parent_len = 1 + lzw_node_prefix_len(state.tree.node[parent as usize]);

                // Output the longest matching code
                lzw_output_code(state, parent);

                // Check if we need to increase code width or reset dictionary
                if state.tree.next_code as u32 == (1u32 << state.tree.code_width) {
                    if state.tree.code_width < LZW_MAX_CODE_WIDTH {
                        state.tree.code_width += 1;
                    } else {
                        // Dictionary full - emit CLEAR code and reset
                        lzw_flush_reservoir(state, dest, false);
                        lzw_output_code(state, CODE_CLEAR as u16);
                        lzw_reset(state);
                        lzw_flush_reservoir(state, dest, false);
                        state.tree.next_code = CODE_EOF as u16;
                    }
                }

                // Add new dictionary entry: prefix + next symbol
                state.tree.node[state.tree.next_code as usize] =
                    lzw_make_node(symbol, parent, parent_len);
                state.tree.next_code += 1;

                if parent_len as usize > state.longest_prefix {
                    state.longest_prefix = parent_len as usize;
                }

                state.rptr += parent_len as usize;
                prefix_end = 0;

                lzw_flush_reservoir(state, dest, false);
            }
        }

        // Flush any remaining prefix
        if prefix_end != 0 {
            lzw_output_code(state, code);
            lzw_flush_reservoir(state, dest, false);
            state.rptr += prefix_end;
        }

        // Write EOF code if we've consumed all input
        if (state.rptr == slen && state.tree.prev_code != CODE_EOF as u16)
            || (state.wptr == 0 && state.bitres_len > 0)
        {
            lzw_output_code(state, CODE_EOF as u16);
            lzw_flush_reservoir(state, dest, true);
        }

        state.wptr as isize
    }

    // ============================================================================
    // PUBLIC API: compress_data
    // ============================================================================
    // [PORTED FROM C PePacker/PeCompressor/lzw.c LzwCompressData]
    //
    // Takes raw PE data and returns LZW-compressed data.
    // The compressed output can then be decompressed by PePacker's LzwDecompressData.

    pub fn compress_data(raw_data: &[u8]) -> Option<Vec<u8>> {
        let mut state = LzwState::new();

        // Allocate output buffer (same size as input - LZW should compress)
        let mut compressed = vec![0u8; raw_data.len()];
        let mut total_written: usize = 0;

        // Compress in a loop (may need multiple passes if output buffer fills)
        loop {
            let result = lzw_compress(&mut state, raw_data, &mut compressed);
            if result <= 0 { break; }
            if total_written > raw_data.len() { return None; }
            total_written += result as usize;
        }

        if total_written == 0 { return None; }

        // Truncate to actual compressed size
        compressed.truncate(total_written);
        Some(compressed)
    }
}

// ============================================================================
// PE VERIFICATION
// ============================================================================
// [PORTED FROM C PePacker/PeCompressor/main.c VerifyPeFile]
//
// Checks that the input file is a valid x64 PE:
//   1. Starts with "MZ" (DOS header magic)
//   2. Has valid PE signature at e_lfanew offset
//   3. Has IMAGE_FILE_EXECUTABLE_IMAGE characteristic
//   4. Has IMAGE_NT_OPTIONAL_HDR64_MAGIC (0x020B) for x64

fn verify_pe_file(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }

    // Step 1: Check DOS header magic "MZ" (0x5A4D)
    let dos_magic = u16::from_le_bytes([data[0], data[1]]);
    if dos_magic != 0x5A4D {
        eprintln!("[!] Invalid DOS header (not MZ)");
        return false;
    }

    // Step 2: Read e_lfanew (offset to PE header) at offset 0x3C
    let e_lfanew = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if e_lfanew + 6 >= data.len() {
        eprintln!("[!] e_lfanew points outside file");
        return false;
    }

    // Step 3: Check PE signature "PE\0\0" (0x00004550)
    let pe_sig = u32::from_le_bytes([
        data[e_lfanew], data[e_lfanew + 1], data[e_lfanew + 2], data[e_lfanew + 3],
    ]);
    if pe_sig != 0x00004550 {
        eprintln!("[!] Invalid PE signature");
        return false;
    }

    // Step 4: Check Characteristics (offset +22 from PE sig) for EXECUTABLE_IMAGE (0x0002)
    let characteristics = u16::from_le_bytes([data[e_lfanew + 22], data[e_lfanew + 23]]);
    if characteristics & 0x0002 == 0 {
        eprintln!("[!] Not an executable image");
        return false;
    }

    // Step 5: Check Optional Header magic for x64 (0x020B)
    let opt_magic = u16::from_le_bytes([data[e_lfanew + 24], data[e_lfanew + 25]]);
    if opt_magic != 0x020B {
        eprintln!("[!] Not a 64-bit PE (magic: 0x{:04X})", opt_magic);
        return false;
    }

    true
}

// ============================================================================
// MAIN - Compression Pipeline
// ============================================================================
// [PORTED FROM C PePacker/PeCompressor/main.c]
//
// Flow:
//   1. Parse command line arguments
//   2. Read the input PE file from disk
//   3. Verify it's a valid x64 PE
//   4. Compress with LZW
//   5. Append original PE size as u64 (8 bytes, little-endian) at the end
//   6. Write PeFileCompressed.lzw to disk
//
// The appended size is critical: PePacker reads these last 8 bytes at runtime
// to know how much memory to allocate for decompression.

fn main() {
    let args: Vec<String> = env::args().collect();

    // Step 1: Validate command line arguments
    if args.len() != 2 {
        let exe_name = Path::new(&args[0])
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        println!("[!] Please Input PE File Name To Compress");
        println!("\t> Example: {} mimikatz.exe", exe_name);
        std::process::exit(-1);
    }

    let input_path = &args[1];
    let file_name = Path::new(input_path)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();

    // Step 2: Read the PE file from disk
    print!("[i] Reading {} From The Disk ... ", file_name);
    std::io::stdout().flush().unwrap();

    let raw_data = match fs::read(input_path) {
        Ok(data) => data,
        Err(e) => {
            println!("\n\t[!] Failed to read file: {}", e);
            std::process::exit(-1);
        }
    };
    println!("[+] DONE");

    // Step 3: Verify it's a valid x64 PE file
    if !verify_pe_file(&raw_data) {
        println!("[!] Enter A Valid x64 PE File (EXE, DLL)");
        std::process::exit(-1);
    }

    let raw_size = raw_data.len();

    // Step 4: Compress with LZW
    print!("[i] Compressing Payload ... ");
    std::io::stdout().flush().unwrap();

    let compressed = match lzw::compress_data(&raw_data) {
        Some(data) => data,
        None => {
            println!("\n[!] LzwCompressData Failed");
            std::process::exit(-1);
        }
    };
    println!("[+] DONE");

    let compressed_size = compressed.len();

    // Step 5: Append original PE size as u64 (8 bytes, little-endian)
    // This is what PePacker reads at runtime:
    //   *psDecompressedPeSize = *(pCompressedPe + sCompressedPeSize - 8) as SIZE_T
    let mut output = compressed;
    output.extend_from_slice(&(raw_size as u64).to_le_bytes());

    let total_output_size = output.len();

    // Print compression statistics
    let ratio = (1.0 - (compressed_size as f64 / raw_size as f64)) * 100.0;
    println!("[*] Compressed Data Size: {} [ Was: {} ]", total_output_size, raw_size);
    println!("[*] Compression Ratio: {:.1}%", ratio);

    // Step 6: Write PeFileCompressed.lzw to disk
    print!("[i] Writing \"{}\" To The Disk ... ", OUTPUT_NAME);
    std::io::stdout().flush().unwrap();

    match fs::write(OUTPUT_NAME, &output) {
        Ok(_) => println!("[+] DONE"),
        Err(e) => {
            println!("\n\t[!] Failed to write file: {}", e);
            std::process::exit(-1);
        }
    }

    println!("[*] The Payload Is Ready To Go!");
}
