"""An in-memory, versioned, append-only store that mimics the object store.

The real store is an S3 bucket in another account under Object Lock: the eval
host may only *add* objects. This module reproduces what the checker reads from
it (every version of every key, listed newest first, each body pinned by its
version id) and keeps the adversary's helpers (forced second version, delete
marker, in-place body rewrite) explicitly marked as such.
"""

from __future__ import annotations

from dataclasses import dataclass


class StoreError(Exception):
    """A write the store refuses (the key already exists)."""


@dataclass(frozen=True)
class Version:
    """One entry of the store's listing."""

    key: str
    version: str
    body: bytes | None
    deleted: bool
    arrival: int


class MemoryStore:
    """Every record ever added, kept with its versions.

    ``setup_problems`` is the hook where a real provider reports Object Lock
    misconfiguration; ``append_only_ok=False`` simulates that finding.
    """

    def __init__(self, append_only_ok: bool = True) -> None:
        self.append_only_ok = append_only_ok
        self._entries: list[Version] = []
        self._counter = 0

    # -- provider interface the checker reads ------------------------------ #
    def setup_problems(self) -> list[str]:
        if self.append_only_ok:
            return []
        return [
            "Object Lock is not enabled in COMPLIANCE mode: records could be "
            "overwritten or deleted."
        ]

    def versions(self) -> list[Version]:
        """Every entry under the prefix, **newest first** (the S3 listing order)."""
        return list(reversed(self._entries))

    def read(self, key: str, version: str | None) -> bytes:
        """The body pinned by ``version`` (the current body when ``None``)."""
        if version is None:
            for entry in reversed(self._entries):
                if entry.key == key and not entry.deleted:
                    assert entry.body is not None
                    return entry.body
            raise KeyError(key)
        for entry in self._entries:
            if entry.key == key and entry.version == version:
                if entry.deleted or entry.body is None:
                    raise StoreError(f"{key}@{version} is a delete marker")
                return entry.body
        raise KeyError(f"{key}@{version}")

    # -- writer interface: only add, never read/overwrite ------------------ #
    def write(self, key: str, body: bytes) -> None:
        """Create the record. Raises StoreError when the key already exists."""
        if any(e.key == key and not e.deleted for e in self._entries):
            raise StoreError(f"key exists: {key}")
        self._add(key, body)

    def _add(self, key: str, body: bytes) -> None:
        self._counter += 1
        live = sum(1 for e in self._entries if e.key == key and not e.deleted)
        self._entries.append(
            Version(
                key=key,
                version=f"v{live + 1}",
                body=body,
                deleted=False,
                arrival=self._counter,
            )
        )

    # -- TEST-ONLY adversary helpers (a host that got around the policy) -- #
    def force_version(self, key: str, body: bytes) -> None:
        """Write a second version of an existing key (must never happen)."""
        self._add(key, body)

    def add_delete_marker(self, key: str) -> None:
        """Record a delete (must never happen)."""
        self._counter += 1
        live = sum(1 for e in self._entries if e.key == key and not e.deleted)
        self._entries.append(
            Version(
                key=key,
                version=f"v{live + 1}",
                body=None,
                deleted=True,
                arrival=self._counter,
            )
        )

    def rewrite(self, key: str, body: bytes) -> None:
        """Replace the earliest version's body in place (a compromised store)."""
        for index, entry in enumerate(self._entries):
            if entry.key == key and not entry.deleted:
                self._entries[index] = Version(
                    key=entry.key,
                    version=entry.version,
                    body=body,
                    deleted=False,
                    arrival=entry.arrival,
                )
                return
        raise KeyError(key)

    def drop(self, key: str) -> None:
        """Remove every version of a key (a compromised store)."""
        self._entries = [e for e in self._entries if e.key != key]

    def keys(self) -> list[str]:
        seen: dict[str, None] = {}
        for entry in self._entries:
            if not entry.deleted:
                seen[entry.key] = None
        return list(seen)

    def clone(self) -> "MemoryStore":
        other = MemoryStore(self.append_only_ok)
        other._entries = list(self._entries)
        other._counter = self._counter
        return other
