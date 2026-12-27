package pamipc

import (
	"bufio"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestManagerAndIPCLifecycle(t *testing.T) {
	mgr := NewManager("https://vps.example.com/epassh/gateway", 30*time.Second, 15*time.Second)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go ServeListener(ln, mgr, "https://vps.example.com/epassh/gateway")

	sendIPC := func(req IPCRequest) IPCResponse {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		b, _ := json.Marshal(req)
		_, _ = conn.Write(append(b, '\n'))
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var resp IPCResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	begin := sendIPC(IPCRequest{Op: "begin", Username: "ubuntu", RHost: "10.0.0.5", Service: "sshd"})
	if !begin.OK || begin.ChallengeID == "" {
		t.Fatalf("begin failed: %#v", begin)
	}

	if err := mgr.BindSession(begin.ChallengeID, "ubuntu", "sess-1"); err != nil {
		t.Fatalf("BindSession: %v", err)
	}
	tok, err := mgr.IssueHandoff(begin.ChallengeID, "sess-1", "ubuntu")
	if err != nil || tok == "" {
		t.Fatalf("IssueHandoff: %v", err)
	}

	// Wrong user must fail without consuming valid user? Wait: check verify fails for wrong user.
	badUser := sendIPC(IPCRequest{Op: "verify", ChallengeID: begin.ChallengeID, Username: "root", HandoffToken: tok})
	if badUser.OK {
		t.Fatal("expected verify to reject mismatched username")
	}

	okResp := sendIPC(IPCRequest{Op: "verify", ChallengeID: begin.ChallengeID, Username: "ubuntu", HandoffToken: tok})
	if !okResp.OK {
		t.Fatalf("expected verify OK, got %#v", okResp)
	}

	// Single-use: second verify must fail.
	replay := sendIPC(IPCRequest{Op: "verify", ChallengeID: begin.ChallengeID, Username: "ubuntu", HandoffToken: tok})
	if replay.OK {
		t.Fatal("expected single-use replay rejection")
	}
}
