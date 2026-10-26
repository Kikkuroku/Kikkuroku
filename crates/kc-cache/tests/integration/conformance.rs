kc_storage::conformance_tests!(kc_cache::CachedStore::new(
    kc_storage_memory::MemoryStore::new(),
    kc_cache::CacheConfig::default()
));
