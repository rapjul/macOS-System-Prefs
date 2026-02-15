# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-02-15

### Added
- Initial release of macOS System Preferences Deep Link Scanner
- Recursive scanning of macOS system binaries for deep link URLs
- Parallel processing using `ThreadPoolExecutor` for efficient scanning
- Support for Mach-O binary format detection
- Configurable output: stdout or file-based
- Verbose mode for progress tracking and debugging
- Comprehensive test coverage with `pytest`
- Full Disk Access permission documentation
- Command-line interface with `argparse`
- Timeout protection (30-second per binary) to prevent hangs
- Memory-efficient streaming of results
- Deduplicated URL output (sorted alphabetically)

### Technical Details
- Supports 64-bit macOS systems
- Enables programmatic navigation to System Settings panels
- Uses standard Unix `strings` command for string extraction
- Filters URLs by `x-apple.systempreferences` prefix
- Zero external dependencies
