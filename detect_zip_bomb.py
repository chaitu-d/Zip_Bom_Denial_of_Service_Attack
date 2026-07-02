"""
zip_bomb_detector.py

Detects potential zip bomb denial-of-service payloads by inspecting
archive metadata BEFORE extraction. Never extracts untrusted content
to disk — reads sizes from the central directory only.

Checks performed:
  1. Total uncompressed size cap
  2. Per-file compression ratio cap
  3. File count cap
  4. Nested-archive recursion depth cap
"""

import zipfile
import io
from dataclasses import dataclass
from typing import Optional


# Conservative defaults — tune for your environment
DEFAULT_MAX_UNCOMPRESSED_SIZE = 1 * 1024 * 1024 * 1024   # 1 GB total
DEFAULT_MAX_COMPRESSION_RATIO = 100                       # 100:1 per file
DEFAULT_MAX_FILE_COUNT = 10_000
DEFAULT_MAX_RECURSION_DEPTH = 3
DEFAULT_MIN_COMPRESSED_SIZE_FOR_RATIO_CHECK = 1024        # ignore tiny files


@dataclass
class ScanResult:
    safe: bool
    reason: Optional[str] = None
    total_uncompressed: int = 0
    file_count: int = 0
    max_ratio_seen: float = 0.0
    depth_reached: int = 0


def scan_zip(
    source,
    max_uncompressed_size: int = DEFAULT_MAX_UNCOMPRESSED_SIZE,
    max_compression_ratio: int = DEFAULT_MAX_COMPRESSION_RATIO,
    max_file_count: int = DEFAULT_MAX_FILE_COUNT,
    max_recursion_depth: int = DEFAULT_MAX_RECURSION_DEPTH,
    _current_depth: int = 0,
) -> ScanResult:
    """
    Scan a zip archive for zip-bomb indicators.

    `source` may be a filesystem path (str) or a file-like object
    (BytesIO, open file handle, etc). Never extracts to disk.
    """
    result = ScanResult(safe=True, depth_reached=_current_depth)

    if _current_depth > max_recursion_depth:
        return ScanResult(
            safe=False,
            reason=f"Nesting depth {_current_depth} exceeds limit {max_recursion_depth}",
            depth_reached=_current_depth,
        )

    try:
        zf = zipfile.ZipFile(source)
    except zipfile.BadZipFile as e:
        return ScanResult(safe=False, reason=f"Malformed zip: {e}")

    with zf:
        infos = zf.infolist()
        result.file_count = len(infos)

        if result.file_count > max_file_count:
            return ScanResult(
                safe=False,
                reason=f"File count {result.file_count} exceeds limit {max_file_count}",
                file_count=result.file_count,
            )

        for info in infos:
            result.total_uncompressed += info.file_size

            # Total uncompressed size check
            if result.total_uncompressed > max_uncompressed_size:
                return ScanResult(
                    safe=False,
                    reason=(
                        f"Total uncompressed size {result.total_uncompressed} "
                        f"exceeds limit {max_uncompressed_size}"
                    ),
                    total_uncompressed=result.total_uncompressed,
                    file_count=result.file_count,
                )

            # Per-file compression ratio check
            # Skip tiny files where ratios are noisy/meaningless
            if info.compress_size >= DEFAULT_MIN_COMPRESSED_SIZE_FOR_RATIO_CHECK:
                ratio = info.file_size / max(info.compress_size, 1)
                result.max_ratio_seen = max(result.max_ratio_seen, ratio)
                if ratio > max_compression_ratio:
                    return ScanResult(
                        safe=False,
                        reason=(
                            f"File '{info.filename}' has compression ratio "
                            f"{ratio:.1f}:1 (limit {max_compression_ratio}:1)"
                        ),
                        total_uncompressed=result.total_uncompressed,
                        file_count=result.file_count,
                        max_ratio_seen=ratio,
                    )

            # Recursively scan nested zips (read into memory, capped by outer checks)
            if info.filename.lower().endswith(".zip"):
                with zf.open(info) as nested:
                    nested_bytes = nested.read()
                nested_result = scan_zip(
                    io.BytesIO(nested_bytes),
                    max_uncompressed_size=max_uncompressed_size,
                    max_compression_ratio=max_compression_ratio,
                    max_file_count=max_file_count,
                    max_recursion_depth=max_recursion_depth,
                    _current_depth=_current_depth + 1,
                )
                if not nested_result.safe:
                    return nested_result
                result.depth_reached = max(result.depth_reached, nested_result.depth_reached)

    return result


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("Usage: python zip_bomb_detector.py <file.zip>")
        sys.exit(2)

    r = scan_zip(sys.argv[1])
    if r.safe:
        print(f"SAFE — {r.file_count} files, {r.total_uncompressed:,} bytes uncompressed, "
              f"max ratio {r.max_ratio_seen:.1f}:1, depth {r.depth_reached}")
        sys.exit(0)
    else:
        print(f"UNSAFE — {r.reason}")
        sys.exit(1)
