# Zip Bomb Detector

A defensive Python utility that detects potential zip bomb denial-of-service payloads by inspecting archive **metadata before extraction**. Untrusted content is never written to disk.

---

## What Is a Zip Bomb?

A **zip bomb** is a malicious archive designed to crash, hang, or exhaust the resources of any program that tries to unpack it. It's tiny on disk but expands to an enormous size.

The classic example, `42.zip`, is only **42 KB** on disk but expands to **4.5 petabytes** — enough to crash almost any system that naïvely decompresses it.

### How the Attack Works

Zip bombs exploit one or more of the following:

1. **Extreme compression ratios** — highly repetitive data (like a file of all zeros) compresses to a fraction of its size.
2. **Recursive nesting** — a zip inside a zip inside a zip, multiplying the expansion factor at each level.
3. **Overlapping streams** (newer variants) — a single compressed stream is referenced by many file entries in the central directory.

When a vulnerable service extracts the archive, it exhausts **disk, memory, or CPU**, resulting in a denial of service.

---

## Detection Strategy

This detector never extracts untrusted content. Instead, it reads the **central directory** of the zip file, which lists compressed and uncompressed sizes for every entry.

### Four Checks

| # | Check | Default Limit | Rationale |
|---|-------|---------------|-----------|
| 1 | Total uncompressed size | 1 GB | Caps aggregate expansion across all files |
| 2 | Per-file compression ratio | 100:1 | Legitimate files rarely exceed this; bombs are often 1000:1+ |
| 3 | File count | 10,000 | Detects "many small files" attack variants |
| 4 | Nested-archive recursion depth | 3 | Blocks zip-in-zip-in-zip bombs |

If any check fails, the scan returns immediately with a specific reason.

---

## Usage

### Command Line

```bash
python zip_bomb_detector.py suspicious.zip
```

Output for a safe file:
```
SAFE — 42 files, 1,234,567 bytes uncompressed, max ratio 3.2:1, depth 0
```

Output for a bomb:
```
UNSAFE — File 'payload.bin' has compression ratio 1042.7:1 (limit 100:1)
```

Exit codes: `0` = safe, `1` = unsafe, `2` = usage error.

### Programmatic

```python
from zip_bomb_detector import scan_zip

result = scan_zip("user_upload.zip")

if result.safe:
    # proceed with extraction
    ...
else:
    log.warning("Rejected upload: %s", result.reason)
    return 400
```

### Tuning for Your Environment

The defaults are conservative. Adjust based on context:

```python
result = scan_zip(
    "artifact.zip",
    max_uncompressed_size=10 * 1024**3,   # 10 GB — CI artifacts
    max_compression_ratio=200,             # allow higher ratios for text
    max_file_count=100_000,
    max_recursion_depth=2,
)
```

**Guidance:**

- **User-facing upload endpoints** — stick close to defaults or tighten them.
- **CI/CD artifact pipelines** — you can allow larger sizes but keep ratio and depth strict.
- **Mail/attachment gateways** — reduce total size cap significantly (e.g., 50 MB).

---

## What This Detector Does *Not* Catch

Be aware of the gaps and layer additional defenses for high-risk environments:

- **Overlapping-stream bombs** (the 2019 "flat" variant that avoids recursion). Signature-based scanners like ClamAV catch these.
- **Non-zip formats** — tar, gzip, bzip2, 7z, rar all need format-specific handling.
- **Zip64 edge cases** — extremely large legitimate archives may need Zip64-aware tuning.
- **Malicious payloads that aren't bombs** — this tool doesn't detect malware inside the archive, only resource-exhaustion attacks.

**Recommended layering** for production systems:

1. This detector (fast metadata check, first line of defense)
2. ClamAV or equivalent AV scanner (signature-based)
3. Sandboxed extraction with hard resource limits (`ulimit`, cgroups, containers)

---

## Threat Model & Design Notes

### Why Metadata-Only

Reading uncompressed sizes from the central directory is **O(1) per file** and requires no decompression. This means the detector itself cannot be DoS'd by the archive it's inspecting — a crucial property for a defensive tool.

### Why Recurse Into Nested Zips

A zip containing another zip may look benign at the outer level (small total size, reasonable ratio) but contain a bomb inside. The recursive scan reads each nested archive into memory (bounded by the outer size cap) and applies the same checks.

### Why the `MIN_COMPRESSED_SIZE_FOR_RATIO_CHECK` Threshold

Tiny files produce noisy ratios (a 10-byte file compressing to 1 byte is a 10:1 ratio but not a threat). Skipping files under 1 KB for ratio checks avoids false positives without opening a meaningful attack window.

---

## Standards & References

- **CWE-409**: Improper Handling of Highly Compressed Data (Data Amplification)
- **CAPEC-230**: Serialized Data with Nested Payloads
- Python `zipfile` documentation: https://docs.python.org/3/library/zipfile.html
- ClamAV zip bomb detection options: `--max-filesize`, `--max-scansize`, `--max-recursion`

---

## License & Disclaimer

Provided for defensive use. This is a starting point, not a complete security solution — production systems handling untrusted archives should combine this with sandboxing, signature-based scanning, and hard OS-level resource limits.
