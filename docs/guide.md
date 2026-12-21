# Argus user guide

[Project overview](../README.md) · [How the engine works](Analysis.md) · [Test instructions](Testing.md)

Use the built-in samples to check a misleading filename, inspect an archive and save a report. The dashboard reads the selected bytes locally. You can complete this walkthrough without uploading anything or running the files you inspect.

## Open the dashboard

On the [repository page](https://github.com/Muhammad-Soban-10/Argus), choose **Code → Download ZIP**. Extract the ZIP, open the **build** folder and open **Argus-Standalone.html** in Chrome or Edge. If GitHub shows HTML source, use **Download raw file** on the [standalone file](../build/Argus-Standalone.html) and open the saved copy.

## 1. Check what a file contains

Choose **Try a sample → Postcard.txt**. The name suggests a text file. Expand **Byte distribution & hex preview** and read the first eight bytes.

```text
89 50 4E 47 0D 0A 1A 0A
```

That sequence identifies a PNG header. Argus also reports a width of 32 pixels and a height of 16. You can now explain the filename mismatch using the file itself. A mismatch alone tells you nothing about the sender's intent.

![Postcard.txt with a PNG header and a filename mismatch](images/review.png)

## 2. Inspect a ZIP and find duplicates

1. Select **Archive.zip** from the samples. Open **Archive inventory** and check the three entries. Argus reads directory information without extracting those files.
2. Select **Archive.zip** again. Choose **Duplicates** and compare the two SHA-256 values. They should match because you selected the same bytes twice.
3. Keep that filter active and choose **Export → JSON report**. Open the report in a text editor. Both archive records should appear and the postcard should be absent.

![Archive inventory for the three-entry sample](images/archive.png)

## 3. Review your own files

Clear the sample history, then select a file or folder. Limit each batch to 300 files and each file to 192 MiB. For a file from a known publisher, compare the displayed SHA-256 digest with one provided by the publisher through a trusted channel.

| Result | How to interpret it |
| --- | --- |
| No matches | The selected checks found no match. This does not establish that the file is safe. |
| Incomplete or cancelled | The scan did not finish. Try a smaller batch and check that the file is still accessible. |
| Duplicate | Another completed record in this session has the same digest. A repeated selection counts too. |
| Empty export | Clear the filters and confirm that completed records are visible before exporting again. |

Review filenames and metadata before sharing a report. Clear the session when you finish. Custom markers saved in the browser can persist across sessions.
