import unittest

from dns_delegation_glue_validator.bounded import (
    BoundedCache,
    BoundedMap,
    CapacityExceeded,
    ResourceLimits,
)
from dns_delegation_glue_validator.names import canonical_name, normalize_ip


class NameNormalizationTest(unittest.TestCase):
    def test_absolute_lowercase_and_root(self):
        self.assertEqual(canonical_name("Example.COM"), "example.com.")
        self.assertEqual(canonical_name("example.com."), "example.com.")
        self.assertEqual(canonical_name("."), ".")
        self.assertEqual(canonical_name(""), ".")

    def test_invalid_names_rejected(self):
        with self.assertRaises(ValueError):
            canonical_name("bad..label.example")
        with self.assertRaises(ValueError):
            canonical_name("a" * 64 + ".example.com")

    def test_ip_normalization_families(self):
        self.assertEqual(normalize_ip("2001:DB8::1"), "2001:db8::1")
        self.assertEqual(normalize_ip("192.0.2.10"), "192.0.2.10")
        with self.assertRaises(ValueError):
            normalize_ip("999.1.1.1")


class BoundedMapTest(unittest.TestCase):
    def test_entry_limit_is_hard_and_does_not_mutate(self):
        store = BoundedMap("test", max_entries=2, max_bytes=10_000)
        store.put("a", "value-a")
        store.put("b", "value-b")
        with self.assertRaises(CapacityExceeded):
            store.put("c", "value-c")
        self.assertEqual(set(store), {"a", "b"})
        self.assertEqual(store.rejections, 1)
        usage = store.usage()
        self.assertLessEqual(usage["entries"], usage["max_entries"])
        self.assertLessEqual(usage["bytes"], usage["max_bytes"])

    def test_byte_limit_is_hard(self):
        store = BoundedMap("bytes", max_entries=100, max_bytes=64)
        with self.assertRaises(CapacityExceeded):
            store.put("big", "x" * 500)
        self.assertEqual(len(store), 0)

    def test_replace_existing_key_accounts_once(self):
        store = BoundedMap("replace", max_entries=10, max_bytes=1_000)
        store.put("k", "short")
        first_bytes = store.current_bytes
        store.put("k", "a much longer value")
        self.assertEqual(len(store), 1)
        self.assertGreater(store.current_bytes, first_bytes)
        store.delete("k")
        self.assertEqual(store.current_bytes, 0)


class BoundedCacheTest(unittest.TestCase):
    def test_ttl_expiry(self):
        cache = BoundedCache("ttl", max_entries=10, max_bytes=10_000)
        cache.put("k", {"v": 1}, now_ms=0, ttl_ms=100)
        self.assertEqual(cache.get("k", now_ms=99), {"v": 1})
        self.assertIsNone(cache.get("k", now_ms=100))
        self.assertEqual(len(cache), 0)

    def test_lru_eviction_keeps_entry_cap(self):
        cache = BoundedCache("lru", max_entries=3, max_bytes=100_000)
        for index in range(20):
            cache.put("k-%02d" % index, index, now_ms=index, ttl_ms=10_000)
        self.assertLessEqual(len(cache), 3)
        usage = cache.usage()
        self.assertLessEqual(usage["entries"], usage["max_entries"])
        self.assertGreater(cache.evictions, 0)

    def test_oversized_value_rejected_after_eviction(self):
        cache = BoundedCache("big", max_entries=10, max_bytes=128)
        with self.assertRaises(CapacityExceeded):
            cache.put("big", "x" * 1_000, now_ms=0, ttl_ms=1_000)

    def test_resource_limits_declare_four_families(self):
        limits = ResourceLimits()
        as_dict = limits.as_dict()
        for prefix in ("ns_records", "glue_records", "delegation_chains", "pending_queries"):
            self.assertIn(prefix + "_max_entries", as_dict)
            self.assertIn(prefix + "_max_bytes", as_dict)
