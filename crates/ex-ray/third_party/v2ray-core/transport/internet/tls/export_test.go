package tls

import "time"

// DeleteECHCacheEntryForTest removes a domain from the process-wide ECH DoH cache
// so an external-package test that triggered a RefreshECHCache write can clean up
// and not leak into sibling tests.
func DeleteECHCacheEntryForTest(domain string) {
	mutex.Lock()
	defer mutex.Unlock()
	delete(dnsCache, domain)
}

// SeedECHCacheEntryForTest puts a live ECH config for domain into the cache, as a
// finished DoH lookup would, so a test reaches the cached path with no network.
// Pair it with DeleteECHCacheEntryForTest.
func SeedECHCacheEntryForTest(domain string, config []byte) {
	mutex.Lock()
	defer mutex.Unlock()
	dnsCache[domain] = record{record: config, refresh: time.Now().Add(time.Hour)}
}
