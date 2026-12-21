# Argus

**Offline static file analyzer** · [Muhammad Soban](https://github.com/Muhammad-Soban-10) · JavaScript, x86 MASM and Python

What kind of file is this, does its name match its contents, and have I seen these bytes before? Argus answers those questions locally. Select files or a folder, inspect the evidence and export the results. The dashboard needs no installation, server or API key.

[User guide](docs/guide.md) · [Portable dashboard](build/Argus-Standalone.html) · [Analysis details](docs/Analysis.md) · [Verification](docs/Testing.md) · [Sources and credits](docs/Source-review.md)

![Argus desktop dashboard with file and folder selection](docs/images/dashboard.png)

## Try it in a minute

1. Download the repository ZIP and extract it. Open **build/Argus-Standalone.html** in Chrome or Edge. You can also download that single file using GitHub's **Download raw file** button and open it locally.
2. Choose **Try a sample → Postcard.txt**. The extension says text, but the PNG header describes a 32 × 16 image. Expand **Byte distribution & hex preview** to inspect the first 64 bytes.
3. Choose **Archive.zip**. Expand **Archive inventory** to see the three declared entries. Select the same sample again and filter by **Duplicates** to see both copies.
4. Choose **Export → JSON report** to save just the filtered records. Clear history when finished.

For a larger example, choose the included **Samples** folder. All 15 fixtures are synthetic. The original console executable and build objects are excluded from this edition.

## What you can inspect

| Question | Evidence |
| --- | --- |
| Does this match a trusted copy? | SHA-256 and a local comparison against a checksum you provide |
| What does the header say? | Format clues, selected PE sections, ELF architecture, image dimensions and PDF version |
| What's in the package? | Bounded ZIP directory inventory, declared sizes, encryption flags and common Office layouts |
| Are there unusual properties? | Extension notes, incomplete headers, byte distribution and a hex preview |
| Has it appeared before? | Session duplicates and exact lookup against 3,100 historical published fingerprints |
| Can I reproduce a result? | First marker offsets, scan stages and filtered TXT, CSV or JSON reports |

![ZIP directory inventory for a synthetic three-entry archive](docs/images/archive.png)

[View a filename mismatch](docs/images/review.png) · [View the phone layout](docs/images/mobile.png)

## What a result means

A **Known hash** identifies a specific entry in the bundled historical catalog. **Type demo** and the three built-in text markers illustrate matching with harmless examples. **No matches** means only that these checks found nothing. Neither entropy nor a filename mismatch establishes malicious intent.

Argus reads selected bytes as data. It does not execute the input, extract archive contents, verify publisher signatures or monitor processes. It cannot certify that a file is safe. File selection and scanning need no network access. Following a source citation opens an external page.

**Limits** · 192 MiB per file, 300 files per batch. Each file is read into memory. Incomplete and cancelled scans remain distinct from completed checks. The browser retains the current session until you clear it or reload. Up to six custom markers can persist in local browser storage. Reports may contain private filenames and metadata. Review them before sharing.

## Optional command line

Use Node.js 24 to run the same engine without the dashboard. No package installation is required.

```sh
node argus.cjs "Samples/05 - File formats/Archive.zip" "Samples/05 - File formats/Postcard.txt"
```

The CLI accepts individual paths and writes an `argus/1` JSON report to standard output. It uses the bundled rules. Exit code 0 means all files were processed, 1 means at least one scan was incomplete, and 2 means invalid usage. Matches alone do not change the exit code.

## Engineering

The original CSC325 project implemented a byte matcher in 32-bit MASM. The browser and CLI simulate that fixed routine for comparisons. They never treat selected file data as instructions. JavaScript handles local I/O, format inspection and reporting. Python builds the fixtures, catalog and self-contained HTML.

- [Inspection engine](app/inspect.js) and [ZIP reader](app/archive.js)
- [Scan pipeline](app/scan.js), [assembly source](src/match.asm) and [instruction simulator](app/cpu.js)
- [Report and inspection UI](app/evidence.js) and [automated tests](tests/)

## Attribution

Maintained by **Muhammad Soban**. The historical catalog includes MOTIF-derived metadata and five published indicators from CISA and Microsoft. MOTIF portions copyright © Booz Allen Hamilton. All Rights Reserved. The adapted catalog is licensed under the [Booz Allen Public License v1.0](docs/MOTIF-LICENSE.md). The [data table](src/signatures.json) and [importer](src/import_motif.py) are included at no charge. See [source notes](docs/Source-review.md) for the original research and references.
