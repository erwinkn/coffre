package coffre

import (
	"context"
	"sync"
)

// cache shares a listing and its fetch among the callers of one Terraform operation.
type cache[T any] struct {
	mu      sync.Mutex
	entries map[string]*fetch[T]
}

type fetch[T any] struct {
	done    chan struct{}
	value   T
	err     error
	waiters int
	cancel  context.CancelFunc
}

func (c *cache[T]) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}

func (c *cache[T]) get(ctx context.Context, key string, fresh bool, load func(context.Context) (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	c.mu.Lock()
	entry := c.entries[key]
	if entry == nil || fresh {
		if c.entries == nil {
			c.entries = make(map[string]*fetch[T])
		}
		shared, cancel := context.WithCancel(context.WithoutCancel(ctx))
		entry = &fetch[T]{done: make(chan struct{}), cancel: cancel}
		c.entries[key] = entry
		go func() {
			value, err := load(shared)
			cancel()
			c.mu.Lock()
			defer c.mu.Unlock()
			entry.value, entry.err = value, err
			entry.cancel = nil
			if err != nil && c.entries[key] == entry {
				delete(c.entries, key)
			}
			close(entry.done)
		}()
	}
	if entry.cancel == nil {
		c.mu.Unlock()
		return entry.value, entry.err
	}
	entry.waiters++
	c.mu.Unlock()

	select {
	case <-entry.done:
		return entry.value, entry.err
	case <-ctx.Done():
		c.mu.Lock()
		defer c.mu.Unlock()
		entry.waiters--
		if entry.waiters == 0 && entry.cancel != nil {
			entry.cancel()
			if c.entries[key] == entry {
				delete(c.entries, key)
			}
		}
		return zero, ctx.Err()
	}
}
