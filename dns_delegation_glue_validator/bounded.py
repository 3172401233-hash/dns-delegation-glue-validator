"""Bounded maps and caches with explicit entry and deterministic byte limits."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple


class CapacityExceeded(RuntimeError):
    """Raised when a store cannot accept a record under its hard limits."""

    def __init__(
        self,
        store: str,
        reason: str,
        current_entries: int,
        max_entries: int,
        current_bytes: int,
        max_bytes: int,
    ) -> None:
        super().__init__(
            "%s capacity exceeded: %s (entries %s/%s, bytes %s/%s)"
            % (
                store,
                reason,
                current_entries,
                max_entries,
                current_bytes,
                max_bytes,
            )
        )
        self.store = store
        self.reason = reason
        self.current_entries = current_entries
        self.max_entries = max_entries
        self.current_bytes = current_bytes
        self.max_bytes = max_bytes


def byte_size(value: Any) -> int:
    """Deterministic accounting size used by the in-process resource model."""
    if hasattr(value, "memory_bytes"):
        return int(value.memory_bytes())
    if isinstance(value, str):
        return len(value.encode("utf-8")) + 49
    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(value) + 33
    if isinstance(value, bool):
        return 29
    if isinstance(value, int):
        return 28 + max(0, (abs(value).bit_length() + 7) // 8)
    if isinstance(value, float):
        return 24
    if value is None:
        return 16
    if isinstance(value, dict):
        total = 64
        for key, item in value.items():
            total += byte_size(key) + byte_size(item)
        return total
    if isinstance(value, (list, tuple, set, frozenset)):
        total = 56
        for item in value:
            total += byte_size(item)
        return total
    return len(repr(value).encode("utf-8")) + 64


@dataclass
class ResourceLimits:
    """Hard limits for the four required DNS state families."""

    ns_max_entries: int = 4096
    ns_max_bytes: int = 262_144
    glue_max_entries: int = 16_384
    glue_max_bytes: int = 1_048_576
    chain_max_entries: int = 4096
    chain_max_bytes: int = 524_288
    pending_max_entries: int = 512
    pending_max_bytes: int = 131_072
    quarantine_max_entries: int = 1024
    quarantine_max_bytes: int = 262_144

    def as_dict(self) -> Dict[str, int]:
        return {
            "ns_records_max_entries": self.ns_max_entries,
            "ns_records_max_bytes": self.ns_max_bytes,
            "glue_records_max_entries": self.glue_max_entries,
            "glue_records_max_bytes": self.glue_max_bytes,
            "delegation_chains_max_entries": self.chain_max_entries,
            "delegation_chains_max_bytes": self.chain_max_bytes,
            "pending_queries_max_entries": self.pending_max_entries,
            "pending_queries_max_bytes": self.pending_max_bytes,
            "quarantine_max_entries": self.quarantine_max_entries,
            "quarantine_max_bytes": self.quarantine_max_bytes,
        }


class BoundedMap:
    """Dictionary-like store enforcing both count and accounted byte limits."""

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int,
    ) -> None:
        if max_entries < 1 or max_bytes < 1:
            raise ValueError("capacity limits must be positive")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._data: Dict[str, Any] = {}
        self._sizes: Dict[str, int] = {}
        self.current_bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.rejections = 0

    def _record_size(self, key: str, value: Any) -> int:
        return byte_size(key) + byte_size(value)

    def put(self, key: str, value: Any) -> None:
        if not isinstance(key, str) or not key:
            raise ValueError("store key must be a non-empty string")
        size = self._record_size(key, value)
        old_size = self._sizes.get(key, 0)
        projected_entries = len(self._data) + (0 if key in self._data else 1)
        projected_bytes = self.current_bytes - old_size + size
        if projected_entries > self.max_entries or projected_bytes > self.max_bytes:
            self.rejections += 1
            raise CapacityExceeded(
                self.name,
                "hard limit",
                projected_entries,
                self.max_entries,
                projected_bytes,
                self.max_bytes,
            )
        self._data[key] = value
        self._sizes[key] = size
        self.current_bytes = projected_bytes
        self.peak_entries = max(self.peak_entries, len(self._data))
        self.peak_bytes = max(self.peak_bytes, self.current_bytes)

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def require(self, key: str) -> Any:
        return self._data[key]

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.put(key, value)

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __len__(self) -> int:
        return len(self._data)

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def keys(self) -> KeysViewStr:
        return self._data.keys()

    def values(self) -> Iterable[Any]:
        return self._data.values()

    def items(self) -> Iterable[Tuple[str, Any]]:
        return self._data.items()

    def delete(self, key: str) -> bool:
        if key not in self._data:
            return False
        self.current_bytes -= self._sizes.pop(key)
        del self._data[key]
        return True

    def pop(self, key: str) -> Any:
        value = self._data.pop(key)
        self.current_bytes -= self._sizes.pop(key, 0)
        return value

    def clear(self) -> None:
        self._data.clear()
        self._sizes.clear()
        self.current_bytes = 0

    def remove_prefix(self, prefix: str) -> int:
        removed = 0
        for key in list(self._data):
            if key.startswith(prefix):
                self.delete(key)
                removed += 1
        return removed

    def remove_if(self, predicate) -> int:
        removed = 0
        for key in list(self._data):
            if predicate(key, self._data[key]):
                self.delete(key)
                removed += 1
        return removed

    def usage(self) -> Dict[str, int]:
        return {
            "name": self.name,
            "entries": len(self._data),
            "max_entries": self.max_entries,
            "bytes": self.current_bytes,
            "max_bytes": self.max_bytes,
            "peak_entries": self.peak_entries,
            "peak_bytes": self.peak_bytes,
            "rejections": self.rejections,
        }


class KeysViewStr:
    """Small type alias helper for read-only key views."""


@dataclass
class CacheEntry:
    key: str
    value: Any
    created_at_ms: int
    expires_at_ms: int
    last_used_at_ms: int
    size_bytes: int

    def memory_bytes(self) -> int:
        return (
            byte_size(self.key)
            + byte_size(self.value)
            + 4 * 28
            + self.size_bytes
        )

    def expired(self, now_ms: int) -> bool:
        return now_ms >= self.expires_at_ms


class BoundedCache(BoundedMap):
    """TTL + LRU cache that evicts expired/oldest entries before rejection."""

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int,
        default_ttl_ms: int = 60_000,
    ) -> None:
        super().__init__(name, max_entries, max_bytes)
        self.default_ttl_ms = default_ttl_ms
        self.evictions = 0

    def put(
        self,
        key: str,
        value: Any,
        now_ms: int,
        ttl_ms: Optional[int] = None,
    ) -> None:
        ttl = self.default_ttl_ms if ttl_ms is None else ttl_ms
        if ttl < 0:
            raise ValueError("ttl_ms must be non-negative")
        expires = now_ms + ttl
        raw_size = self._record_size(key, value)
        entry = CacheEntry(
            key=key,
            value=value,
            created_at_ms=now_ms,
            expires_at_ms=expires,
            last_used_at_ms=now_ms,
            size_bytes=raw_size,
        )
        projected_size = byte_size(entry)
        old_entry = self._data.get(key)
        old_size = self._sizes.get(key, 0)
        projected_entries = len(self._data) + (0 if key in self._data else 1)
        projected_bytes = self.current_bytes - old_size + projected_size
        while (
            projected_entries > self.max_entries
            or projected_bytes > self.max_bytes
        ) and self._data:
            victim = self._select_victim(now_ms, skip_key=key)
            if victim is None:
                break
            self.delete(victim)
            self.evictions += 1
            projected_entries = len(self._data) + (0 if key in self._data else 1)
            projected_bytes = self.current_bytes + projected_size
        if projected_entries > self.max_entries or projected_bytes > self.max_bytes:
            self.rejections += 1
            raise CapacityExceeded(
                self.name,
                "cache value exceeds cap after eviction",
                projected_entries,
                self.max_entries,
                projected_bytes,
                self.max_bytes,
            )
        super().put(key, entry)

    def get(self, key: str, now_ms: Optional[int] = None, default: Any = None) -> Any:
        entry = self._data.get(key)
        if entry is None:
            return default
        if now_ms is not None and entry.expired(now_ms):
            self.delete(key)
            return default
        if now_ms is not None:
            entry.last_used_at_ms = now_ms
        return entry.value

    def get_entry(self, key: str, now_ms: Optional[int] = None) -> Optional[CacheEntry]:
        entry = self._data.get(key)
        if entry is None:
            return None
        if now_ms is not None and entry.expired(now_ms):
            self.delete(key)
            return None
        if now_ms is not None:
            entry.last_used_at_ms = now_ms
        return entry

    def purge_expired(self, now_ms: int) -> int:
        removed = 0
        for key in list(self._data):
            entry = self._data[key]
            if entry.expired(now_ms):
                self.delete(key)
                removed += 1
        return removed

    def _select_victim(self, now_ms: int, skip_key: Optional[str] = None) -> Optional[str]:
        expired = [
            key
            for key, entry in self._data.items()
            if key != skip_key and entry.expired(now_ms)
        ]
        if expired:
            return min(expired, key=lambda k: (self._data[k].expires_at_ms, k))
        candidates = [key for key in self._data if key != skip_key]
        if not candidates:
            return None
        return min(
            candidates,
            key=lambda k: (self._data[k].last_used_at_ms, self._data[k].created_at_ms, k),
        )

    def usage(self) -> Dict[str, int]:
        result = super().usage()
        result["evictions"] = self.evictions
        return result
