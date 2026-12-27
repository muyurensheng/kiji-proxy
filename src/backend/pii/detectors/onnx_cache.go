package pii

import (
	"container/list"
	"crypto/sha256"
	"encoding/binary"
)

const (
	maxChunkBytes   = 32 << 20
	maxChunkEntries = 384
)

// The detector mutex protects both LRUs. Only misses are inserted.
type detectorLRU[K comparable, V any] struct {
	entries map[K]*list.Element
	recent  list.List
	used    int
}

type cacheEntry[K comparable, V any] struct {
	key   K
	value V
	size  int
}

func (c *detectorLRU[K, V]) get(key K) (V, bool) {
	if e := c.entries[key]; e != nil {
		c.recent.MoveToFront(e)
		return e.Value.(cacheEntry[K, V]).value, true
	}
	var zero V
	return zero, false
}

func (c *detectorLRU[K, V]) put(key K, value V, size, limit, budget int) {
	if size > budget {
		return
	}
	if c.entries == nil {
		c.entries = make(map[K]*list.Element)
	}
	for len(c.entries) >= limit || c.used+size > budget {
		old := c.recent.Remove(c.recent.Back()).(cacheEntry[K, V])
		delete(c.entries, old.key)
		c.used -= old.size
	}
	c.entries[key] = c.recent.PushFront(cacheEntry[K, V]{key, value, size})
	c.used += size
}

// Batch is one, length determines shape and the attention mask is all ones.
func chunkKey(ids []uint32) [32]byte {
	var buf [maxSeqLen * 4]byte
	for i, id := range ids {
		binary.LittleEndian.PutUint32(buf[i*4:], id)
	}
	return sha256.Sum256(buf[:len(ids)*4])
}
