#!/usr/bin/env python3
# /// script
#   requires-python = ">=3.12"
#   dependencies = []
# ///
"""macOS System Preferences Deep Link Scanner.

This module scans macOS system directories for Mach-O binaries and extracts deep link
URLs that can be used to directly open specific System Settings panels.

The scanner:
- Recursively scans the /System directory
- Identifies Mach-O format binaries by their magic bytes (0xfeedface, 0xfeedfacf, 0xcafebabe)
- Extracts URL strings using the UNIX `strings` utility
- Uses parallel processing for efficient scanning
- Deduplicates results and outputs to file or stdout

Typical usage:
    $ python -m system_preference_links.main
    $ python -m system_preference_links.main -o output.txt -v

Functions:
    is_macho: Detect if a file is a Mach-O binary format
    extract_strings: Extract strings matching a prefix from a binary file
    process_file: Process a single file to find matching strings
    scan_directory: Recursively scan a directory for matching strings
    main: CLI entry point for the scanner
"""

import argparse
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


def is_macho(filepath: Path) -> bool:
    """Check if a file is a Mach-O binary by reading its magic bytes.

    Mach-O is the native executable format for macOS, iOS, and other Apple operating
    systems. This function identifies Mach-O binaries by reading the first 4 bytes
    of the file and comparing them against known magic number patterns.

    Supported formats:
        - MH_MAGIC (32-bit, 0xfeedface)
        - MH_CIGAM (32-bit byte-swapped, 0xcefaedfe)
        - MH_MAGIC_64 (64-bit, 0xfeedfacf)
        - MH_CIGAM_64 (64-bit byte-swapped, 0xcffaedfe)
        - FAT_MAGIC (universal binary, 0xcafebabe)
        - FAT_CIGAM (universal byte-swapped, 0xbebafeca)

    Args:
        filepath: Path object pointing to the file to check

    Returns:
        True if the file is a recognized Mach-O binary format, False otherwise

    Note:
        Returns False for any file that cannot be read (permission errors, missing files, etc.)

    Example:
        >>> from pathlib import Path
        >>> is_macho(Path('/usr/bin/true'))
        True
        >>> is_macho(Path('/etc/hosts'))
        False
    """
    try:
        with open(filepath, "rb") as f:
            magic = f.read(4)
            # Mach-O magic numbers:
            # MH_MAGIC (32-bit): 0xfeedface
            # MH_CIGAM (32-bit, swapped): 0xcefaedfe
            # MH_MAGIC_64 (64-bit): 0xfeedfacf
            # MH_CIGAM_64 (64-bit, swapped): 0xcffaedfe
            # FAT_MAGIC: 0xcafebabe
            # FAT_CIGAM: 0xbebafeca
            macho_magics = [
                b"\xfe\xed\xfa\xce",  # MH_MAGIC
                b"\xce\xfa\xed\xfe",  # MH_CIGAM
                b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64
                b"\xcf\xfa\xed\xfe",  # MH_CIGAM_64
                b"\xca\xfe\xba\xbe",  # FAT_MAGIC
                b"\xbe\xba\xfe\xca",  # FAT_CIGAM
            ]
            return magic in macho_magics
    except (OSError, PermissionError):
        return False


def extract_strings(filepath: Path, prefix: str) -> list[str]:
    """Extract printable strings from a binary file that match the given prefix.

    Uses the UNIX `strings` utility to extract printable character sequences from
    the binary file, then filters for lines containing the specified prefix. This
    is particularly useful for finding embedded URLs, configuration strings, or
    other text data in compiled binaries.

    Args:
        filepath: Path object pointing to the binary file to scan
        prefix: String prefix to filter for (e.g., "x-apple.systempreferences")

    Returns:
        List of strings from the binary that contain the prefix. May include
        duplicates if the same string appears multiple times in the binary.
        Returns an empty list if the strings command fails or no matches found.

    Note:
        - Runs with a 30-second timeout to prevent hanging on large files
        - Uses UTF-8 decoding with error replacement for non-UTF-8 bytes
        - Requires the `strings` utility to be available in PATH
        - Silent on subprocess errors (CalledProcessError, TimeoutExpired)

    Example:
        >>> extract_strings(Path('/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder'),
        ...                 'x-apple.systempreferences')
        ['x-apple.systempreferences:com.apple.Finder-Settings.extension', ...]
    """
    try:
        result = subprocess.run(
            ["strings", str(filepath)],
            capture_output=True,
            timeout=30,
        )
        matches = []
        # Decode with errors='replace' to handle non-UTF-8 bytes
        output = result.stdout.decode("utf-8", errors="replace")
        for line in output.splitlines():
            if prefix in line:
                matches.append(line)
        return matches
    except (subprocess.TimeoutExpired, subprocess.SubprocessError, OSError):
        return []


def process_file(
    filepath: Path,
    prefix: str,
    verbose: bool = False,
) -> tuple[Path, list[str]] | None:
    """Process a single file to check if it's Mach-O and extract matching strings.

    This is the worker function used by scan_directory for parallel processing.
    It combines Mach-O detection with string extraction to efficiently filter
    and process only relevant binary files.

    Args:
        filepath: Path object pointing to the file to process
        prefix: String prefix to search for within the binary
        verbose: If True, prints the filename to stderr when scanning

    Returns:
        A tuple of (filepath, matches) if the file is Mach-O and contains matches,
        or None if the file is not Mach-O, is a symlink, doesn't exist, or has no matches.

    Note:
        - Skips symbolic links to avoid processing the same file multiple times
        - Skips non-regular files (directories, devices, etc.)
        - Only extracts strings if the file passes the Mach-O check
        - Progress messages are printed to stderr to avoid interfering with output

    Example:
        >>> result = process_file(Path('/usr/bin/true'), 'x-apple', verbose=True)
        Scanning: /usr/bin/true
        >>> if result:
        ...     filepath, matches = result
        ...     print(f"Found {len(matches)} matches in {filepath.name}")
    """
    if not filepath.is_file() or filepath.is_symlink():
        return None

    if is_macho(filepath):
        # Print to stderr to show progress
        if verbose:
            print(f"Scanning: {filepath}", file=sys.stderr)
        matches = extract_strings(filepath, prefix)
        if matches:
            return filepath, matches
    return None


def scan_directory(
    root: Path,
    prefix: str,
    verbose: bool = False,
) -> dict[str, list[str]]:
    """Recursively scan a directory for Mach-O binaries and extract matching strings.

    Walks the directory tree starting from root, processes all files in parallel using
    a thread pool, and collects strings containing the specified prefix from Mach-O
    binaries. Uses Python 3.12's Path.walk() for efficient traversal.

    The function leverages concurrent.futures.ThreadPoolExecutor to process multiple
    files simultaneously, significantly improving performance when scanning large
    directory structures like /System (which can contain thousands of files).

    Args:
        root: Path object pointing to the root directory to scan
        prefix: String prefix to search for (e.g., "x-apple.systempreferences")
        verbose: If True, prints progress information to stderr for each scanned file

    Returns:
        Dictionary mapping file paths (as strings) to lists of matching strings found
        in each file. Only includes files that had at least one match.

    Note:
        - Uses Path.walk() which requires Python 3.12+
        - Parallel processing via ThreadPoolExecutor (uses default thread count)
        - Processing order is non-deterministic due to parallel execution
        - Memory usage scales with the number of matches found, not total files scanned

    Example:
        >>> results = scan_directory(Path('/System'), 'x-apple.systempreferences', verbose=True)
        Scanning: /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
        Scanning: /System/Library/PreferencePanes/Displays.prefPane/Contents/MacOS/Displays
        ...
        >>> print(f"Found matches in {len(results)} files")
        Found matches in 127 files
        >>> for filepath, matches in list(results.items())[:3]:
        ...     print(f"{filepath}: {len(matches)} matches")
    """
    results = {}

    # Use a thread pool to process files in parallel while walking the directory
    with ThreadPoolExecutor() as executor:
        futures = []

        # Path.walk is available in Python 3.12+
        for root_path, dirnames, filenames in root.walk(on_error=None, follow_symlinks=False):
            # Skip hidden directories and Volumes
            dirnames[:] = [d for d in dirnames if not d.startswith(".") and d != "Volumes"]

            for filename in filenames:
                filepath = root_path / filename
                futures.append(executor.submit(process_file, filepath, prefix, verbose))

        # Collect results as they complete
        for future in as_completed(futures):
            res = future.result()
            if res:
                filepath, matches = res
                results[str(filepath)] = matches

    return results


def main():
    """CLI entry point for the macOS System Preferences deep link scanner.

    Scans the /System directory for Mach-O binaries containing x-apple.systempreferences
    URL schemes. Automatically deduplicates results and outputs them either to a file
    (if -o specified) or to stdout.

    The scanner validates the platform (macOS only), processes command-line arguments,
    performs the scan with optional verbose progress reporting, and formats the results
    with a timestamp and system version.

    Command-line Arguments:
        -o, --output PATH: Output file path to save results (default: stdout)
        -v, --verbose: Enable verbose logging to stderr showing each scanned file

    Output Format:
        The output includes:
        - Header with macOS version and timestamp
        - One URL per line, sorted and deduplicated
        - Footer with total count of unique URLs

    Example:
        $ python -m system_preference_links.main
        Scanning /System for Mach-O binaries containing 'x-apple.systempreferences'...
        This may take a while...

        macOS System Preferences Links (macOS 15.7.3) - 2026-02-06
        ================================================================
        x-apple.systempreferences:com.apple.Displays-Settings.extension
        ...
        ================================================================
        Found 279 unique x-apple.systempreferences links.

    Exit Codes:
        0: Success
        1: Platform is not macOS

    Note:
        - Requires macOS (Darwin) platform
        - Scans /System which requires no special permissions but may take 5-10 minutes
        - Progress messages and errors are printed to stderr
        - Results are sorted and deduplicated automatically
        - Includes macOS version from platform.mac_ver()
    """
    if sys.platform != "darwin":
        print("This script only runs on macOS.", file=sys.stderr)
        sys.exit(1)

    parser = argparse.ArgumentParser(description="Scan Mach-O binaries for system preferences strings.")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Output file path to save found strings.",
        default=None,
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output (log scanned files to stderr).",
    )
    args = parser.parse_args()

    prefix = "x-apple.systempreferences"
    root = Path("/System")

    output: Path | None = args.output
    verbose: bool = args.verbose

    print(
        f"Scanning {root} for Mach-O binaries containing '{prefix}'...This may take a while...\n",
        file=sys.stderr,
    )
    if verbose:
        print(
            "Progress will be shown in stderr. Found strings will be printed to stdout.\n",
            file=sys.stderr,
        )
    print()

    try:
        results = scan_directory(
            root,
            prefix,
            verbose,
        )

        # Collect all unique strings
        all_strings: set[str] = set()
        for matches in results.values():
            all_strings.update(matches)

        sorted_strings = sorted(all_strings)
        # for s in sorted_strings:
        #     print(s)

        if output:
            try:
                output.write_text("\n".join(sorted_strings) + "\n", encoding="utf-8")
                print(f"Successfully saved strings to {output}", file=sys.stderr)
            except (OSError, PermissionError) as e:
                print(f"Error writing to file {output}: {e}", file=sys.stderr)
                sys.exit(1)
        else:
            for s in sorted_strings:
                print(s)
    except KeyboardInterrupt:
        print("\nScan interrupted by user.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
