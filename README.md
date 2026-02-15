# macOS System Preferences Deep Link Scanner

A Python utility that scans macOS system binaries to discover deep link URLs for System Settings preferences. This tool extracts all `x-apple.systempreferences` URL schemes embedded in macOS system files, enabling programmatic navigation to specific settings panels.

## Overview

macOS uses URL schemes (like `x-apple.systempreferences:com.apple.Displays-Settings.extension`) to enable deep linking directly to specific System Settings panels. This tool automatically discovers these URLs by:

1. Recursively scanning all Mach-O binaries in `/System`
2. Extracting strings containing `x-apple.systempreferences`
3. Outputting a sorted, deduplicated list of all discovered URLs

## Why This Is Useful

- **Automation**: Programmatically open specific System Settings panels in scripts or apps
- **Discovery**: Find undocumented or new settings URLs in each macOS version
- **Documentation**: Generate comprehensive lists of available settings URLs
- **Development**: Build tools that need to direct users to specific settings

## Requirements

- **macOS only** (Darwin platform required)
- **Python 3.12+**
- Root/System directory read access
- `strings` command (standard on macOS)

## ⚠️ Important: Full Disk Access Requirement

**Your terminal application must have Full Disk Access permissions to run this script successfully.**

On macOS, accessing the `/System` directory requires explicit permissions. To grant Full Disk Access to your terminal:

### Granting Full Disk Access

1. Open **System Settings** > **Privacy & Security** > **Full Disk Access**
2. Click the **+** button to add an application
3. Select your terminal application:
   - **Terminal.app** (if using the built-in Terminal)
   - **iTerm2** (if using iTerm2)
   - **Ghostty** (if using Ghostty)
   - **Alacritty** (if using Alacritty)
   - **Hyper** (if using Hyper)
   - **Kitty** (if using Kitty)
   - **Other terminal apps** (as appropriate for your setup)
4. Click **Open** to confirm

### Verifying Permissions

After granting permissions, restart your terminal application and try running the script. If you get permission errors, ensure:

- The correct terminal application is listed in Full Disk Access
- Your terminal app has been fully restarted (try `cmd+Q` to quit and relaunch)

## Installation

### Using `uv` (recommended) - Direct Installation

Install directly from the GitHub repository:

```bash
uv tool install git+https://github.com/rapjul/macOS-System-Prefs.git
```

Or after PyPI release:

```bash
uv tool install system_preference_links
```

This creates a standalone tool available globally as `system-preference-links`.

### Development Setup

Clone and set up locally with development dependencies:

```bash
git clone https://github.com/rapjul/macOS-System-Prefs.git
cd macOS-System-Prefs
uv sync --dev
```

### Running the Script

After installation, use the command-line tool:

```bash
system-preference-links [options]
```

Or run the module directly:

```bash
python -m system_preference_links.main [options]
```

## Usage

### Basic Usage

Scan system binaries and output results to stdout:

```bash
python -m system_preference_links.main
```

### Save to File

Save discovered URLs to a file:

```bash
python -m system_preference_links.main -o output/preferences.txt
```

### Verbose Mode

Show scanning progress (useful for monitoring long-running scans):

```bash
python -m system_preference_links.main -v -o output/preferences.txt
```

### Command-Line Options

```
-o, --output PATH    Save output to specified file path
-v, --verbose        Show scanning progress (logs to stderr)
-h, --help          Show help message
```

## Output Format

The tool outputs one URL per line, sorted alphabetically and deduplicated:

```
x-apple.systempreferences:com.apple.Accessibility-Settings.extension
x-apple.systempreferences:com.apple.Appearance-Settings.extension
x-apple.systempreferences:com.apple.Battery-Settings.extension
x-apple.systempreferences:com.apple.Displays-Settings.extension
...
```

### Example Output Uses

Open specific settings panels programmatically:

```bash
# Open Display settings
open "x-apple.systempreferences:com.apple.Displays-Settings.extension"

# Open Battery settings
open "x-apple.systempreferences:com.apple.Battery-Settings.extension"

# Open Accessibility settings
open "x-apple.systempreferences:com.apple.Accessibility-Settings.extension"
```

## How It Works

1. **Binary Detection**: Identifies Mach-O binaries by reading magic bytes (`0xfeedface`, `0xfeedfacf`, etc.)
2. **String Extraction**: Uses the `strings` command to extract readable text from binaries
3. **Pattern Matching**: Filters strings containing `x-apple.systempreferences`
4. **Parallel Processing**: Uses `ThreadPoolExecutor` to scan multiple files concurrently
5. **Deduplication**: Collects all unique URLs across all scanned binaries

### Performance Optimizations

- **Parallel scanning**: Processes multiple binaries simultaneously
- **Smart directory traversal**: Skips hidden directories and symlinks
- **Memory efficient**: Streams results as they're found
- **Timeout protection**: 30-second timeout per binary to prevent hangs

## Development

### Setup Development Environment

```bash
# Install with development dependencies
uv sync --dev

# Or with pip
pip install -e ".[dev]"
```

### Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=system_preference_links

# Run specific test
pytest tests/test_main.py -k test_is_macho
```

### Code Quality

```bash
# Format code
ruff format src/ tests/

# Lint code
ruff check src/ tests/

# Auto-fix issues
ruff check --fix src/ tests/
```

### Project Structure

```
macOS-System-Prefs/
├── src/
│   └── system_preference_links/
│       ├── __init__.py
│       └── main.py              # Main scanning logic
├── tests/
│   └── test_main.py             # Unit tests
├── output/                      # Default output directory
├── pyproject.toml               # Project configuration
└── README.md                    # This file
```

## Technical Details

### Mach-O Binary Detection

The tool detects Mach-O binaries by checking for these magic numbers:

- `0xfeedface` - 32-bit Mach-O (little-endian)
- `0xfeedfacf` - 64-bit Mach-O (little-endian)
- `0xcafebabe` - Universal/FAT binary (contains multiple architectures)

### Security Considerations

- Requires read access to `/System` directory
- Does not execute or modify any binaries
- Read-only operation using standard Unix `strings` command
- Handles permission errors gracefully

### Limitations

- **macOS only**: Uses Darwin-specific binary formats and paths
- **Processing time**: Full scan can take a few minutes depending on system
- **SIP protected**: Some files may be inaccessible due to System Integrity Protection
- **Version-specific**: URLs may vary between macOS versions

## Example Output

Sample URLs discovered:

- Display settings: `x-apple.systempreferences:com.apple.Displays-Settings.extension`
- Sound settings: `x-apple.systempreferences:com.apple.Sound-Settings.extension`
- Network settings: `x-apple.systempreferences:com.apple.Network-Settings.extension`
- Privacy settings: `x-apple.systempreferences:com.apple.preference.security`

## License

MIT License - See LICENSE file for details

## Changelog

See [CHANGELOG.md](./CHANGELOG.md) for detailed version history and changes.
