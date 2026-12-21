# Design review | 16 December 2026

The review covered selected source routines in four public GitHub repositories. These are links to moving upstream branches. The implementations were used to check design choices. No upstream source files were copied into the project.

| Source inspected | What the code does | Decision for Argus |
| --- | --- | --- |
| [YARA, scanner.c](https://github.com/VirusTotal/yara/blob/master/libyara/scanner.c#L481-L532) | The scanner iterates over memory blocks, fetches data, checks results and propagates iterator errors. | Keep block work visible and retain the block base for file offsets. Failed reads and cancelled work get an incomplete result. |
| [ClamAV, matcher-hash.c](https://github.com/Cisco-Talos/clamav/blob/main/libclamav/matcher-hash.c#L343-L396) | The hash matcher checks digest data against entries and can restrict lookup by file size. | Compare all 32 SHA-256 bytes. Index the references by their first byte, then use the assembly comparison on each candidate. |
| [pefile, pefile.py](https://github.com/erocarrera/pefile/blob/master/pefile.py#L2937-L2964) | The PE parser checks the DOS signature and validates the header pointer before parsing NT headers. | Bound every field read. Distinguish MZ-only input and check section ranges before reporting a PE. This remains a partial parser. |
| [LOKI, loki.py](https://github.com/Neo23x0/Loki/blob/master/loki.py#L390-L420) | Hash matching retains an indicator description and the exact hash as evidence. | Keep the digest, family, type and source together. A text marker never supplies a malware-family verdict. |

## Catalog provenance

The 3,100 published entries are 3,095 unique MOTIF SHA-256 values and five indicators from CISA and Microsoft. The MOTIF input contains 454 family labels. Normalizing names shared by the two sources gives 455 labels in the combined catalog. Only metadata was used.

Robert J. Joyce, Dev Amlani, Charles Nicholas and Edward Raff, [MOTIF, A Large Malware Reference Dataset with Ground Truth Family Labels](https://arxiv.org/abs/2111.15031), AICS 2022. The source report and date are preserved on each imported record. src/import_motif.py checks both input file digests, validates identifiers, rejects duplicates and associates each first alias with the corresponding family description. A small set of description prefixes supplies broad types. Unsupported descriptions retain the family label and leave the type unclassified.

MOTIF data portions copyright © Booz Allen Hamilton. All Rights Reserved. The derived catalog is governed by the [Booz Allen Public License v1.0](MOTIF-LICENSE.md). Its source table and transformation script are included at no charge in src/signatures.json and src/import_motif.py.

The remaining five published indicators come from the following reports. The full values are in src/signatures.json and available under Signatures. Public reference links open only when the user chooses them.

- [CISA MAR-10337802, pages 1–2](https://www.cisa.gov/sites/default/files/publications/MAR-10337802-1.v1.WHITE.pdf) identifies the DarkSide ransomware DLL. Only the DLL digest is included. The wallpaper and note are excluded.
- [Microsoft Security, March 13, 2025](https://www.microsoft.com/en-us/security/blog/2025/03/13/phishing-campaign-impersonates-booking-com-delivers-a-suite-of-credential-stealing-malware/) lists three DanaBot file hashes. The broad type used here is Trojan.
- [Microsoft Security, March 6, 2025](https://www.microsoft.com/en-us/security/blog/2025/03/06/malvertising-campaign-leads-to-info-stealers-hosted-on-github/) identifies a specific NetSupport RAT artifact. This label applies to the listed digest. Product names and ordinary remote support files by themselves do not trigger it.
- The header reader uses the [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) for the DOS header pointer, COFF header, optional-header magic and section table.

## Readiness and limitations

The dashboard is ready for a controlled classroom demonstration of matching on static file contents. It has no live threat feed or generalized malware classifier. A known file hash covers a specific file version. A match reports the published association. The three additional demo fingerprints label harmless text cards and cannot establish infection.

The course matcher is intentionally a straightforward nested loop. Continuous monitoring, quarantine, file execution, process analysis and production antivirus coverage are outside this build. No throughput or malware detection-rate claim is made.

