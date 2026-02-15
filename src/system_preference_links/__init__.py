"""macOS System Preferences Deep Link Scanner.

This package provides tools to discover macOS System Settings deep link URLs by
scanning system binaries for x-apple.systempreferences URL schemes.

The scanner identifies Mach-O format binaries in /System and extracts URL strings
using the `strings` utility, making it possible to discover deep links that can
be used to navigate directly to specific System Settings panels.

Example:
    >>> from system_preference_links.main import scan_directory
    >>> links = scan_directory('/System', 'x-apple.systempreferences')
    >>> print(f"Found {len(links)} unique deep links")

Modules:
    main: Core scanning functionality and CLI interface
"""

__version__ = "1.0.0"
