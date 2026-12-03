package mailboxserve_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/mailboxserve"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/syncrypto"
)

func TestOpsFillingAGroupNeverBlockARemovalOrATakeover(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{GroupBytes: 12000})
	c := newChain(t)
	p := h.created(c)
	b, d := newDevice(t), newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	h.publish(p, c.group(), c.joined(d)...)
	full := false
	for i := range 40 {
		if _, err := p.Put(ctx, c.group(), c.op(c.primary, i+1, bytes.Repeat([]byte("f"), 1500)...)); errors.Is(err, mailbox.ErrFull) {
			full = true
			break
		}
	}
	if !full {
		t.Fatal("the group never filled")
	}
	if _, err := p.Put(ctx, c.group(), changeBlob(c.remove(b))); err != nil {
		t.Fatalf("a removal in a full group = %v", err)
	}
	takeover, _, err := c.head().NewTakeover(rand.Reader, d.member(), 1, nil, nil, c.gk)
	if err != nil {
		t.Fatal(err)
	}
	takeover.Sign(membership.RecoveryID, c.rk.Signer())
	if _, err := h.client(mailbox.Credentials{Recovery: c.rk.Signer()}, "").Put(ctx, c.group(), changeBlob(takeover)); err != nil {
		t.Fatalf("a recovery takeover in a full group = %v", err)
	}
}

func TestABlobIsNeverOnDiskWithoutItsSigner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{ReaderBlobs: 1})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	h.publish(p, c.group(), changeBlob(c.remove(b)))
	removed := h.client(as(b), "")
	first := c.unrecordedEnroll()
	mailboxserve.SetFailpoint(h.srv, func(step string) error {
		if step == "index" {
			return errors.New("cancelled")
		}
		return nil
	})
	_, _ = removed.Put(ctx, c.group(), changeBlob(first))
	mailboxserve.SetFailpoint(h.srv, nil)
	h.http.Close()
	h.start(mailboxserve.Limits{ReaderBlobs: 1})
	h.clock.advance(mailboxserve.ReplayMargin + time.Second)
	removed = h.client(as(b), "")
	if _, err := removed.Put(ctx, c.group(), changeBlob(first)); err != nil {
		t.Fatalf("retrying the same change = %v", err)
	}
	if _, err := removed.Put(ctx, c.group(), changeBlob(c.unrecordedEnroll())); err == nil {
		t.Fatal("a reader stored past its quota: a blob that went in without its index was counted as no one's")
	}
}

// unrecordedEnroll is a valid enroll on the chain's head that the chain does not take in.
func (c *chain) unrecordedEnroll() membership.Change {
	ch := c.head().NewEnroll(newDevice(c.t).member(), "")
	ch.Sign(c.primary.id, c.primary.sign)
	return ch
}

func selfSigned(t *testing.T) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mailbox.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	dir := t.TempDir()
	cert, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	_ = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return cert, keyFile
}

// serving runs Serve until the test ends and returns its address.
func serving(t *testing.T, o mailboxserve.ListenOptions, log io.Writer) string {
	t.Helper()
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: t.TempDir(), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = mailboxserve.Serve(ctx, srv, o, func(l mailboxserve.Listening) { ready <- l.URL })
	}()
	t.Cleanup(func() { cancel(); <-done; _ = srv.Close() })
	select {
	case u := <-ready:
		return u[strings.Index(u, "://")+3:]
	case <-time.After(5 * time.Second):
		t.Fatal("Serve never listened")
	}
	return ""
}

func TestConnectionsPastTheCapAreClosedBeforeAnyParsing(t *testing.T) {
	t.Parallel()
	addr := serving(t, mailboxserve.ListenOptions{Host: "127.0.0.1", MaxConnsPerIP: 2}, io.Discard)
	var conns []net.Conn
	for range 3 {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
		defer conn.Close()
	}
	_ = conns[2].SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := conns[2].Read(make([]byte, 1))
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("a third connection from one address was kept open")
	}
}

func TestServerErrorsAreLoggedWithoutWhatTheClientSent(t *testing.T) {
	t.Parallel()
	cert, key := selfSigned(t)
	var log bytes.Buffer
	lw := &lockedWriter{w: &log}
	addr := serving(t, mailboxserve.ListenOptions{Host: "127.0.0.1", TLSCert: cert, TLSKey: key}, lw)
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"attacker-alpn-xyz"}})
	if err == nil {
		_ = conn.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		lw.mu.Lock()
		text := log.String()
		lw.mu.Unlock()
		if strings.Contains(text, "connection") {
			if strings.Contains(text, "attacker-alpn") {
				t.Fatalf("the log holds what the client sent:\n%s", text)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the failed handshake was not logged where the server logs: %q", text)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAJoinRequestIsCheckedFieldByField(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	joinWith := func(invite string, mac []byte, replaces string) []byte {
		d := newDevice(t)
		req := syncengine.JoinRequest{Group: c.group(), Invite: invite, Device: d.id, Keys: d.member().PublicKeys, Replaces: replaces}
		reqJSON, _ := json.Marshal(req)
		sig := syncrypto.Sign(d.sign, "addition-sync-join/v1", append(reqJSON, mac...))
		out, _ := json.Marshal(map[string]any{"t": "join", "request": req, "mac": mac, "sig": sig})
		return out
	}
	good := bytes.Repeat([]byte{7}, 32)
	for name, blob := range map[string][]byte{
		"an invite id of no shape": joinWith("x", good, ""),
		"a short mac":              joinWith(inviteOne, good[:5], ""),
		"a former id of no shape":  joinWith(inviteOne, good, "not-a-device"),
		"an unknown field":         append(bytes.TrimSuffix(joinWith(inviteOne, good, ""), []byte("}")), []byte(`,"extra":1}`)...),
	} {
		if _, err := p.Put(ctx, c.group(), blob); err == nil {
			t.Errorf("%s was stored", name)
		}
	}
	if _, err := p.Put(ctx, c.group(), joinWith(inviteOne, good, "")); err != nil {
		t.Fatalf("a well-formed join = %v", err)
	}
}
