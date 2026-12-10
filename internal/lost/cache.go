// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"container/list"
	"crypto/sha256"
	"sync"
	"time"
)

// cacheKey is a digest of the service and the exact location: the cache holds no location, and the call is not part of it.
type cacheKey [sha256.Size]byte

func keyOf(service string, l Location) cacheKey {
	return sha256.Sum256([]byte(service + "\x00" + l.profile + "\x00" + l.xml))
}

type entry struct {
	key     cacheKey
	uris    []string
	expires time.Time
}

// cache is a bounded least recently used store of answers.
type cache struct {
	mu    sync.Mutex
	max   int
	order *list.List // of entry; front: used last
	byKey map[cacheKey]*list.Element
}

func newCache(maxEntries int) *cache {
	return &cache{max: maxEntries, order: list.New(), byKey: map[cacheKey]*list.Element{}}
}

func (c *cache) get(k cacheKey) (entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byKey[k]
	if !ok {
		return entry{}, false
	}
	c.order.MoveToFront(e)
	v, ok := e.Value.(entry)
	return v, ok
}

func (c *cache) put(v entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byKey[v.key]; ok {
		e.Value = v
		c.order.MoveToFront(e)
		return
	}
	c.byKey[v.key] = c.order.PushFront(v)
	for c.order.Len() > c.max {
		if old, ok := c.order.Remove(c.order.Back()).(entry); ok {
			delete(c.byKey, old.key)
		}
	}
}

func (c *cache) drop(k cacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.byKey[k]; ok {
		c.order.Remove(e)
		delete(c.byKey, k)
	}
}

func (c *cache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
