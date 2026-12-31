package server

import (
	"sync"
	"time"
)

// cache keeps answers for some time. Several requests at once may work out the same answer.
type cache[K comparable, V any] struct {
	age  time.Duration
	most int

	mu    sync.Mutex
	items map[K]cached[V]
}

type cached[V any] struct {
	value V
	until time.Time
}

func newCache[K comparable, V any](age time.Duration, most int) *cache[K, V] {
	return &cache[K, V]{age: age, most: most, items: map[K]cached[V]{}}
}

// peek returns an answer that is there.
func (c *cache[K, V]) peek(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hit, ok := c.items[key]
	return hit.value, ok && time.Now().Before(hit.until)
}

func (c *cache[K, V]) get(key K, make func() (V, error)) (V, error) {
	if v, ok := c.peek(key); ok {
		return v, nil
	}
	v, err := make()
	if err != nil {
		return v, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) >= c.most {
		for old := range c.items {
			delete(c.items, old)
			break
		}
	}
	c.items[key] = cached[V]{v, time.Now().Add(c.age)}
	return v, nil
}

func (c *cache[K, V]) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.items)
}
