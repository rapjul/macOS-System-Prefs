"""Unit tests for macOS System Preferences deep link scanner.

This test suite validates the core functionality of the scanner:
- Mach-O binary format detection across different file types
- String extraction from binaries with prefix filtering
- Edge case handling (non-existent files, text files, etc.)

The tests use mocking to avoid subprocess dependencies and tmp_path
for filesystem isolation.
"""

from pathlib import Path
from unittest.mock import MagicMock, patch

from system_preference_links.main import extract_strings, is_macho


def test_is_macho_with_real_binary():
    """Test Mach-O detection with an actual system binary.

    Uses /usr/bin/true as a known Mach-O binary present on all macOS systems.
    This validates the function works with real-world binaries, not just test data.

    Expected Behavior:
        - Should return True when given a valid Mach-O binary path
        - Skips test gracefully if binary is missing (compatibility)
    """
    # /usr/bin/true is a small Mach-O binary on macOS
    true_binary = Path("/usr/bin/true")
    if true_binary.exists():
        assert is_macho(true_binary) is True


def test_is_macho_with_text_file(tmp_path):
    """Test Mach-O detection rejects plain text files.

    Verifies that non-binary files (text contents) are correctly identified
    as non-Mach-O by checking for magic byte absence.

    Args:
        tmp_path: Pytest fixture providing temporary directory

    Expected Behavior:
        - Should return False for files that don't start with Mach-O magic bytes
        - Text files should not be falsely identified as binaries
    """
    text_file = tmp_path / "test.txt"
    text_file.write_text("This is not a binary")
    assert is_macho(text_file) is False


def test_is_macho_with_non_existent_file():
    """Test Mach-O detection handles non-existent files gracefully.

    Ensures the function doesn't crash when given paths to files that don't exist,
    which can occur during directory traversal if files are deleted concurrently.

    Expected Behavior:
        - Should return False without raising exceptions
        - Handles FileNotFoundError internally
    """
    assert is_macho(Path("/non/existent/file")) is False


@patch("subprocess.run")
def test_extract_strings_success(mock_run):
    """Test successful string extraction with prefix matching.

    Mocks subprocess.run to simulate `strings` command output containing
    a matching URL. Verifies that only lines matching the prefix are returned.

    Args:
        mock_run: Mock of subprocess.run to avoid actual command execution

    Expected Behavior:
        - Should extract lines containing the specified prefix
        - Should filter out lines not matching the prefix
        - Should return a list with only matching strings
    """
    mock_run.return_value = MagicMock(
        stdout=b"some binary data\nx-apple.systempreferences.Something\nmore data\n", returncode=0
    )
    results = extract_strings(Path("fake_binary"), "x-apple.systempreferences")
    assert "x-apple.systempreferences.Something" in results
    assert len(results) == 1


@patch("subprocess.run")
def test_extract_strings_no_match(mock_run):
    """Test string extraction when no matching strings are found.

    Mocks subprocess.run to simulate `strings` output without any lines
    matching the specified prefix. Ensures empty list is returned.

    Args:
        mock_run: Mock of subprocess.run to avoid actual command execution

    Expected Behavior:
        - Should return empty list when no lines match the prefix
        - Should not raise exceptions or errors
        - Handles "no results" case gracefully
    """
    mock_run.return_value = MagicMock(stdout=b"nothing here\n", returncode=0)
    results = extract_strings(Path("fake_binary"), "x-apple.systempreferences")
    assert results == []
