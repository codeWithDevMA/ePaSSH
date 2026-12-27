package boundary

import (
	"errors"
	"sync"
)

// Courier is the minimal interface separating the Central boundary (QR issuance
// and blind relay) from the Host boundary (encrypted DB access, passport code
// check, and crypto/SOD/CSCA/AA verification).
//
// Authenticator-to-host secrets MUST NOT be passed through or stored in a Courier.
type Courier interface {
	PutSessionRelay(sessionID string, payload map[string]any) error
	GetSessionRelay(sessionID string) (map[string]any, error)
	DeleteSessionRelay(sessionID string)
}

// LocalCourier is the in-process adapter for single-server deployments.
// Swap this implementation with an HTTP/remote client when splitting Central
// and Host onto separate servers.
type LocalCourier struct {
	mu       sync.Mutex
	sessions map[string]map[string]any
}

func NewLocalCourier() *LocalCourier {
	return &LocalCourier{
		sessions: make(map[string]map[string]any),
	}
}

func (c *LocalCourier) PutSessionRelay(sessionID string, payload map[string]any) error {
	if sessionID == "" {
		return errors.New("session_id is required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	copied := make(map[string]any, len(payload))
	for k, v := range payload {
		copied[k] = v
	}
	c.sessions[sessionID] = copied
	return nil
}

func (c *LocalCourier) GetSessionRelay(sessionID string) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	payload, ok := c.sessions[sessionID]
	if !ok {
		return nil, errors.New("relay session not found")
	}
	copied := make(map[string]any, len(payload))
	for k, v := range payload {
		copied[k] = v
	}
	return copied, nil
}

func (c *LocalCourier) DeleteSessionRelay(sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.sessions, sessionID)
}
