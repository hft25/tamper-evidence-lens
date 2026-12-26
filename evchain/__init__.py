"""evchain: a zero-dependency tamper-evidence lens for evaluation logs.

Public pieces:

* :mod:`evchain.records`  — key grammar, record building/parsing/validation
* :mod:`evchain.store`    — versioned append-only in-memory store
* :mod:`evchain.scenario` — honest-run simulator + retry world
* :mod:`evchain.rebuild`  — rebuild events from records, late-version detection
* :mod:`evchain.compare`  — nested JSON Pointer attribution + bounded diff
* :mod:`evchain.checker`  — the verifier (findings / listings / exit code)
* :mod:`evchain.adversary`— the tamper alphabet and its detection matrix
* :mod:`evchain.report`   — CJK-width-aware tables and report rendering
* :mod:`evchain.bench`    — baseline vs attributed comparison benchmark
"""

__version__ = "0.1.0"
