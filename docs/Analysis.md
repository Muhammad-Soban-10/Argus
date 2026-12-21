# How Argus reads a file

The dashboard and Node adapter call the same scan function. Browser file selection is local. The CLI accepts regular files and leaves directory selection to the dashboard.

## From bytes to evidence

1. Check the size and read a single file. Browser reads and digest requests have a 15-second deadline each. An interrupted scan cannot produce a completed verdict.
2. Parse only bounded fields. Use the file's suffix as a comparison hint after identifying its contents. Unknown binary formats remain unclassified.
3. Compute the SHA-256 digest with Web Crypto. Its first byte selects one of 256 catalog buckets. The fixed x86 routine compares complete candidates.
4. Process 64 KiB blocks. Overlap by the longest marker length minus one so that split matches are included. Only the core of each block contributes to the histogram. Record the first occurrence of each marker as a zero-based offset.
5. Group complete rows with matching digests within the current session. A repeated scan of the same file counts as another copy. This is a content comparison, not a count of unique physical files.

## Interpretation limits

| Input | What Argus reads |
| --- | --- |
| Windows PE | DOS and PE headers, section table bounds, raw sizes and file offsets. An MZ prefix alone remains unverified. |
| ELF | Identification bytes and selected machine identifiers. |
| ZIP and Office | Classic ZIP central directory and local record bounds. Word, Excel and PowerPoint labels reflect package names only. No XML rendering or content extraction. |
| Images and media | PNG and GIF dimensions where available. Header clues for JPEG, WebP, WAVE, AVI and ISO media. |
| Documents and data | PDF version and end marker, SQLite page size, selected archive headers and WebAssembly magic. |
| Text | UTF-8 sample of up to 8 KiB or a UTF-16 byte order mark. Small UTF-8 text files can also show line counts and JSON shape. |

The ZIP reader stops at 4,096 entries or 4 MiB of directory data. It displays at most 32 names, shortened to 160 characters each. Multi-part and ZIP64 inventories are unsupported. Legacy non-ASCII names may be omitted. Directory sizes are untrusted declarations. Internal file data, CRCs and package semantics are not verified. Raw marker checks cover the bytes of the selected file only.

Shannon entropy is computed from the whole file in bits per byte. The chart groups byte values into 16 adjacent ranges. Each bar is scaled to the most frequent range in that file. Empty inputs have no entropy value. Compressed media can have high entropy.

## Reporting and privacy

TXT and CSV summarize the filtered rows. JSON adds format fields, directory names, section metadata and aggregate byte counts. The first 64 bytes and raw custom marker values stay out of the report. Rule names and offsets are included. A duplicate flag refers to the whole session even if only one copy is visible. The app renders untrusted labels as text and quotes spreadsheet cells with formula-like prefixes.

The page uses a content security policy that blocks network connections. The standalone build computes the required hashes for its inline scripts and style. External references open only on request.

## Design references

- [file-type](https://github.com/sindresorhus/file-type) for format identification by byte signatures.
- [yauzl](https://github.com/thejoshwolfe/yauzl) and the [ZIP specification](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) for directory-based inspection.
- [PNG specification](https://www.w3.org/TR/png-3/) and [Windows PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) for header layout.

The additional readers are implemented locally. These projects are references and are not runtime dependencies.
