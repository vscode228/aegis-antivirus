"""Static analysis engine for Aegis."""

from .hashes import hash_bytes, hash_file
from .pe import parse_pe
from .strings import extract_iocs, extract_strings

__all__ = ["hash_bytes", "hash_file", "parse_pe", "extract_iocs", "extract_strings"]
