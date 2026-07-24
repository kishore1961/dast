## _wordlists.py
#
# Loads a bundled wordlist (or a RECON_WORDLIST_DIR override) for techniques that need
# word lists: web_application's content_bruteforce/vhosts/cms_enum (path wordlists) and
# domain_dns's subdomain_enum_active/permutation (subdomain-name wordlists). See
# tools.md section 5. `subdir` selects which domain's bundled wordlists/ directory to
# fall back to when RECON_WORDLIST_DIR doesn't have the requested file — each recon
# domain ships its own wordlists/<file> alongside its technique modules.

from __future__ import annotations

import os
import tempfile
from functools import lru_cache
from typing import List

from ._config import RECON_WORDLIST_DIR, log

_BUNDLED_FILENAME = "common-lite.txt"
_DEFAULT_SUBDIR = "web_application"


@lru_cache(maxsize=16)
def load_wordlist(name: str = _BUNDLED_FILENAME, subdir: str = _DEFAULT_SUBDIR) -> List[str]:
    path = None
    if RECON_WORDLIST_DIR:
        candidate = os.path.join(RECON_WORDLIST_DIR, name)
        if os.path.isfile(candidate):
            path = candidate
        else:
            log.warning(f"  ⚠ RECON_WORDLIST_DIR set but '{name}' not found at {candidate}, falling back to bundled list")
    if path is None:
        module_dir = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(module_dir, subdir, "wordlists", name)
    words: List[str] = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    words.append(line)
    except Exception as e:
        log.warning(f"  ⚠ Could not read wordlist {path}: {e}")
    return words


@lru_cache(maxsize=16)
def materialize_wordlist_file(name: str = _BUNDLED_FILENAME, subdir: str = _DEFAULT_SUBDIR) -> str:
    """Write a comment-free copy of load_wordlist(name, subdir) to a temp file and
    return its path — for external tools (ffuf/gobuster/feroxbuster/massdns) that read
    a wordlist file literally and don't skip '#' comment lines the way load_wordlist()
    does. Confirmed against a real ffuf run: pointing it straight at the bundled
    wordlist (which has a '#'-commented header) fed the comment lines to ffuf as
    brute-force candidates."""
    words = load_wordlist(name, subdir)
    fd, path = tempfile.mkstemp(suffix=".txt", prefix="recon_wordlist_")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(words) + "\n")
    return path
