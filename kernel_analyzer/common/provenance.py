"""Source identities shared by all modular engines."""
from pathlib import Path
import hashlib
import tempfile


def cache_directory():
    return Path(tempfile.gettempdir()) / 'kkudrok_kernel_analyzer'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_hashes():
    root = Path(__file__).resolve().parents[1]
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob('*.py'))}
