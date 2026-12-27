package pamipc

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const ChallengePrefix = "[EPASSH-CHALLENGE:v1:"

type PAMChallenge struct {
	ChallengeID      string
	Username         string
	RHost            string
	Service          string
	CreatedAt        time.Time
	ExpiresAt        time.Time
	BoundSessionID   string
	HandoffTokenHash string
	HandoffExpiresAt time.Time
	Used             bool
}

type Manager struct {
	mu         sync.Mutex
	challenges map[string]*PAMChallenge
	publicURL  string
	ttl        time.Duration
	handoffTTL time.Duration
	nowFn      func() time.Time
}

func NewManager(publicURL string, challengeTTL, handoffTTL time.Duration) *Manager {
	if challengeTTL <= 0 {
		challengeTTL = 180 * time.Second
	}
	if handoffTTL <= 0 {
		handoffTTL = 30 * time.Second
	}
	return &Manager{
		challenges: make(map[string]*PAMChallenge),
		publicURL:  strings.TrimRight(strings.TrimSpace(publicURL), "/"),
		ttl:        challengeTTL,
		handoffTTL: handoffTTL,
		nowFn:      time.Now,
	}
}

func (m *Manager) Begin(username, rhost, service string) (*PAMChallenge, error) {
	u := strings.TrimSpace(username)
	if u == "" {
		return nil, errors.New("username is required")
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(b)
	now := m.nowFn()
	ch := &PAMChallenge{
		ChallengeID: id,
		Username:    u,
		RHost:       strings.TrimSpace(rhost),
		Service:     strings.TrimSpace(service),
		CreatedAt:   now,
		ExpiresAt:   now.Add(m.ttl),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	m.challenges[id] = ch
	return ch, nil
}

// BindSession associates a QR login session_id with an active PAM challenge for targetUser.
func (m *Manager) BindSession(challengeID, targetUser, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	m.pruneLocked(now)

	ch, ok := m.challenges[strings.TrimSpace(challengeID)]
	if !ok {
		return errors.New("pam challenge not found or expired")
	}
	if ch.Used || now.After(ch.ExpiresAt) {
		delete(m.challenges, ch.ChallengeID)
		return errors.New("pam challenge expired or already used")
	}
	if ch.Username != strings.TrimSpace(targetUser) {
		return errors.New("pam challenge user mismatch")
	}
	if ch.BoundSessionID != "" && ch.BoundSessionID != sessionID {
		return errors.New("pam challenge already bound to another session")
	}
	ch.BoundSessionID = sessionID
	return nil
}

// IssueHandoff generates a single-use handoff token after passport verification succeeds.
func (m *Manager) IssueHandoff(challengeID, sessionID, verifiedUser string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	m.pruneLocked(now)

	ch, ok := m.challenges[strings.TrimSpace(challengeID)]
	if !ok {
		return "", errors.New("pam challenge not found or expired")
	}
	if ch.Used || now.After(ch.ExpiresAt) {
		delete(m.challenges, ch.ChallengeID)
		return "", errors.New("pam challenge expired or already used")
	}
	if ch.BoundSessionID != sessionID {
		return "", errors.New("pam challenge session binding mismatch")
	}
	if ch.Username != strings.TrimSpace(verifiedUser) {
		return "", errors.New("verified passport is not mapped to target ssh user")
	}

	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	ch.HandoffTokenHash = hex.EncodeToString(sum[:])
	ch.HandoffExpiresAt = now.Add(m.handoffTTL)
	return token, nil
}

// VerifyAndConsume validates the one-time handoff token submitted through OpenSSH PAM.
func (m *Manager) VerifyAndConsume(challengeID, username, handoffToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	m.pruneLocked(now)

	id := strings.TrimSpace(challengeID)
	ch, ok := m.challenges[id]
	if !ok {
		return errors.New("challenge not found or expired")
	}
	// Always consume or invalidate once verified to enforce single-use.
	if ch.Used || now.After(ch.ExpiresAt) {
		delete(m.challenges, id)
		return errors.New("challenge expired or already used")
	}
	if ch.Username != strings.TrimSpace(username) {
		return errors.New("username mismatch")
	}
	if ch.HandoffTokenHash == "" || now.After(ch.HandoffExpiresAt) {
		return errors.New("handoff token missing or expired")
	}

	sum := sha256.Sum256([]byte(strings.TrimSpace(handoffToken)))
	providedHash := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(ch.HandoffTokenHash), []byte(providedHash)) != 1 {
		return errors.New("invalid handoff token")
	}

	ch.Used = true
	delete(m.challenges, id)
	return nil
}

func (m *Manager) pruneLocked(now time.Time) {
	for id, ch := range m.challenges {
		if ch.Used || now.After(ch.ExpiresAt) {
			delete(m.challenges, id)
		}
	}
}

type IPCRequest struct {
	Op           string `json:"op"`
	Username     string `json:"user"`
	RHost        string `json:"rhost,omitempty"`
	Service      string `json:"service,omitempty"`
	ChallengeID  string `json:"challenge_id,omitempty"`
	HandoffToken string `json:"handoff_token,omitempty"`
}

type IPCResponse struct {
	OK          bool   `json:"ok"`
	ChallengeID string `json:"challenge_id,omitempty"`
	PublicURL   string `json:"public_url,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ServeSocket starts the line-delimited JSON IPC server over a Unix domain socket (or TCP/pipe in tests).
func ServeSocket(socketPath string, mgr *Manager, gatewayURL string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
		return nil, fmt.Errorf("create pam socket dir: %w", err)
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	// Restrict socket to root (sshd privilege-separation monitor runs PAM as root).
	_ = os.Chmod(socketPath, 0o600)

	go ServeListener(ln, mgr, gatewayURL)
	return ln, nil
}

// ServeListener handles incoming PAM IPC requests on an existing net.Listener.
func ServeListener(ln net.Listener, mgr *Manager, gatewayURL string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleIPCConn(conn, mgr, gatewayURL)
	}
}

func handleIPCConn(conn net.Conn, mgr *Manager, gatewayURL string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return
	}
	var req IPCRequest
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		writeIPC(conn, IPCResponse{OK: false, Error: "malformed request"})
		return
	}

	switch strings.ToLower(strings.TrimSpace(req.Op)) {
	case "begin":
		ch, err := mgr.Begin(req.Username, req.RHost, req.Service)
		if err != nil {
			writeIPC(conn, IPCResponse{OK: false, Error: err.Error()})
			return
		}
		writeIPC(conn, IPCResponse{
			OK:          true,
			ChallengeID: ch.ChallengeID,
			PublicURL:   gatewayURL,
		})
	case "verify":
		if err := mgr.VerifyAndConsume(req.ChallengeID, req.Username, req.HandoffToken); err != nil {
			writeIPC(conn, IPCResponse{OK: false, Error: err.Error()})
			return
		}
		writeIPC(conn, IPCResponse{OK: true})
	default:
		writeIPC(conn, IPCResponse{OK: false, Error: "unknown operation"})
	}
}

func writeIPC(conn net.Conn, resp IPCResponse) {
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
}
