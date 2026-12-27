package boundary

import (
	"fmt"
	"sync"
	"testing"
)

func TestLocalCourierMissingSessionID(t *testing.T) {
	c := NewLocalCourier()
	if err := c.PutSessionRelay("", map[string]any{"k": "v"}); err == nil {
		t.Fatal("expected error for empty session_id")
	}
}

func TestLocalCourierDeleteMakesSessionNotFound(t *testing.T) {
	c := NewLocalCourier()
	if err := c.PutSessionRelay("s-del", map[string]any{"qr": "1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetSessionRelay("s-del"); err != nil {
		t.Fatalf("expected session to exist, got %v", err)
	}
	c.DeleteSessionRelay("s-del")
	if _, err := c.GetSessionRelay("s-del"); err == nil {
		t.Fatal("expected error after DeleteSessionRelay")
	}
}

func TestLocalCourierConcurrentAccess(t *testing.T) {
	c := NewLocalCourier()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("sess-%d", id)
			if err := c.PutSessionRelay(key, map[string]any{"n": id}); err != nil {
				t.Errorf("PutSessionRelay(%s): %v", key, err)
				return
			}
			got, err := c.GetSessionRelay(key)
			if err != nil {
				t.Errorf("GetSessionRelay(%s): %v", key, err)
				return
			}
			if got["n"] != id {
				t.Errorf("GetSessionRelay(%s): expected %d, got %v", key, id, got["n"])
			}
			c.DeleteSessionRelay(key)
		}(i)
	}
	wg.Wait()
}
