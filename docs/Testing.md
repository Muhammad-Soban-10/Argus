# Build and verification

The checked-in [portable HTML](../build/Argus-Standalone.html) runs directly. Only developers need the tools below. Run commands from the repository root using Python 3.13 and Node.js 24.

## Build

```sh
python src/catalog.py
python src/standalone.py
```

On Windows, use `py -3.13` if that is your Python launcher. The first command validates demo fingerprints and rebuilds the rules and fixture cards. The second bundles the dashboard and computes its content security policy. Rebuild the HTML after editing any dashboard asset.

The fixed x86 matcher bytes are already present. Reassembling them is optional and needs a Visual Studio x86 Developer Command Prompt with MASM. Run `python src/build.py` before the standalone step if the matching routine changes. Check the simulator instruction subset when making changes.

## Automated checks

```sh
node tests/test_browser_cpu.cjs
node tests/fast-check.cjs
node --test tests/inspection.cjs
python tests/packages.py
```

These cover 1,538 simulator comparisons, sample consistency, 1,500 deterministic byte searches, split markers, timeouts, cancellation, header parsing, truncated records, full-file statistics, CLI handling and report privacy. Generated ZIP fixtures exercise three Office layouts and the directory display limit. The tests do not require malware samples.

## Browser checks

Use a development checkout with Chrome and the Playwright package available. The following commands use PowerShell.

```powershell
npm install --no-save --package-lock=false playwright@1.58.2
node tests/browser.cjs
$env:SINGLE = (Resolve-Path build/Argus-Standalone.html).Path
node tests/browser.cjs
```

Set `ARGUS_BROWSER` to `msedge` for an installed Edge browser. The suite exercises the user interface, all catalog lookups, browser storage, a folder scan, simulated drag and drop, checksum comparisons, filtering, the batch limit and the three report formats. It checks layouts down to 320 CSS pixels and fails if the page makes a non-file request during the test.

[GitHub Actions](../.github/workflows/checks.yml) repeats the build and tests with Chrome on Linux. Passing the suite demonstrates the covered behaviors. It does not measure malware detection rates or certify all possible file formats.
