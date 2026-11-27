package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
	"github.com/metacubex/tls"
)

// connectUDPServer is a minimal RFC 9298 proxy: it answers each datagram with
// the payload followed by "|" and the target the request named, so tests can
// tell tunnels apart without real UDP sockets. The payload "bye" makes it close
// the tunnel without answering, and "capsule" makes it answer with a DATAGRAM
// capsule on the request stream instead of a QUIC datagram. Target port 9
// never gets a response to its request, and the first tunnel to port 7
// swallows every datagram.
type connectUDPServer struct {
	addr     string
	mu       sync.Mutex
	requests []string
	// extraContextID, when set, is sent before every echo to check that
	// datagrams with an unknown context ID are dropped.
	extraContextID bool
}

func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{http3.NextProtoH3},
	}
}

func startConnectUDPServer(t *testing.T, s *connectUDPServer) {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", selfSignedTLS(t), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	server := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Proto != connectUDPProtocol {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			parts := strings.Split(strings.Trim(r.URL.EscapedPath(), "/"), "/")
			if len(parts) != 4 || parts[0] != "masque" || parts[1] != "udp" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			host := strings.ReplaceAll(parts[2], "%3A", ":")
			target := net.JoinHostPort(host, parts[3])
			s.mu.Lock()
			s.requests = append(s.requests, target)
			attempt := 0
			for _, seen := range s.requests {
				if seen == target {
					attempt++
				}
			}
			s.mu.Unlock()
			if parts[3] == "9" {
				<-r.Context().Done()
				return
			}
			silent := parts[3] == "7" && attempt == 1
			w.Header().Set(http3.CapsuleProtocolHeader, capsuleProtocolHeaderOn)
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			str := w.(http3.HTTPStreamer).HTTPStream()
			for {
				datagram, err := str.ReceiveDatagram(r.Context())
				if err != nil {
					return
				}
				contextID, n, err := quicvarint.Parse(datagram)
				if err != nil || contextID != connectUDPContextID {
					continue
				}
				payload := string(datagram[n:])
				if silent {
					continue
				}
				if payload == "bye" {
					// FIN only, like a proxy expiring an idle tunnel: no
					// STOP_SENDING, so the client's writes keep succeeding.
					_ = str.Close()
					return
				}
				if s.extraContextID {
					_ = str.SendDatagram(append(quicvarint.Append(nil, 7), []byte("ignore me")...))
				}
				reply := quicvarint.Append(nil, connectUDPContextID)
				reply = append(reply, payload+"|"+target...)
				if payload == "capsule" {
					// An unknown capsule type first, which must be skipped.
					_ = http3.WriteCapsule(quicvarint.NewWriter(str), 0x2a, []byte("skip"))
					_ = http3.WriteCapsule(quicvarint.NewWriter(str), datagramCapsuleType, reply)
					continue
				}
				_ = str.SendDatagram(reply)
			}
		}),
	}
	go func() { _ = server.ServeListener(ln) }()
	t.Cleanup(func() { _ = server.Close(); _ = ln.Close() })
}

func (s *connectUDPServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func newTestUDPConn(t *testing.T, s *connectUDPServer) *UDPConn {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client := NewL4Client(ctx, func(ctx context.Context) (net.PacketConn, *quic.Conn, error) {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, nil, err
		}
		addr, err := net.ResolveUDPAddr("udp", s.addr)
		if err != nil {
			return nil, nil, err
		}
		conn, err := quic.Dial(ctx, pc, addr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{http3.NextProtoH3},
		}, &quic.Config{EnableDatagrams: true})
		if err != nil {
			_ = pc.Close()
			return nil, nil, err
		}
		return pc, conn, nil
	}, true)
	t.Cleanup(func() { _ = client.Close() })
	template, err := ParseUDPTemplate("https://" + s.addr + "/masque/udp/{target_host}/{target_port}/")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := client.ListenPacket(ctx, template)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func readWithin(t *testing.T, conn *UDPConn, d time.Duration) ([]byte, net.Addr) {
	t.Helper()
	type result struct {
		data []byte
		addr net.Addr
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, 2048)
		n, addr, err := conn.ReadFrom(buf)
		ch <- result{buf[:n], addr, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.data, r.addr
	case <-time.After(d):
		t.Fatal("timed out waiting for a CONNECT-UDP reply")
		return nil, nil
	}
}

func TestConnectUDPRoundTripPerTarget(t *testing.T) {
	server := &connectUDPServer{}
	startConnectUDPServer(t, server)
	conn := newTestUDPConn(t, server)

	targets := []*net.UDPAddr{
		net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:53")),
		net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::1]:443")),
	}
	for _, target := range targets {
		if _, err := conn.WriteTo([]byte("hello"), target); err != nil {
			t.Fatal(err)
		}
		data, addr := readWithin(t, conn, 5*time.Second)
		if want := "hello|" + target.String(); string(data) != want {
			t.Fatalf("reply %q, want %q", data, want)
		}
		if addr.String() != target.String() {
			t.Fatalf("reply from %v, want %v", addr, target)
		}
	}
	// A second packet to the first target reuses its tunnel.
	if _, err := conn.WriteTo([]byte("again"), targets[0]); err != nil {
		t.Fatal(err)
	}
	if data, _ := readWithin(t, conn, 5*time.Second); !bytes.HasPrefix(data, []byte("again|")) {
		t.Fatalf("unexpected reply %q", data)
	}
	if got := server.seen(); len(got) != 2 || got[0] != "192.0.2.1:53" || got[1] != "[2001:db8::1]:443" {
		t.Fatalf("server saw requests %v, want one per target", got)
	}
}

func TestConnectUDPDropsUnknownContextIDs(t *testing.T) {
	server := &connectUDPServer{extraContextID: true}
	startConnectUDPServer(t, server)
	conn := newTestUDPConn(t, server)
	target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.7:4433"))
	if _, err := conn.WriteTo([]byte("ping"), target); err != nil {
		t.Fatal(err)
	}
	if data, _ := readWithin(t, conn, 5*time.Second); string(data) != "ping|198.51.100.7:4433" {
		t.Fatalf("reply %q, want only the context-0 payload", data)
	}
}

// A tunnel the proxy closes (as it does for idle tunnels) must be replaced by
// the next packets to that target, not keep swallowing them.
func TestConnectUDPReopensTunnelClosedByProxy(t *testing.T) {
	server := &connectUDPServer{}
	startConnectUDPServer(t, server)
	conn := newTestUDPConn(t, server)
	target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.9:123"))
	if _, err := conn.WriteTo([]byte("hello"), target); err != nil {
		t.Fatal(err)
	}
	readWithin(t, conn, 5*time.Second)
	if _, err := conn.WriteTo([]byte("bye"), target); err != nil {
		t.Fatal(err)
	}

	replies := make(chan string, 1)
	go func() {
		buf := make([]byte, 2048)
		n, _, err := conn.ReadFrom(buf)
		if err == nil {
			replies <- string(buf[:n])
		}
	}()
	deadline := time.After(5 * time.Second)
	retry := time.NewTicker(100 * time.Millisecond)
	defer retry.Stop()
	for {
		select {
		case reply := <-replies:
			if want := "again|" + target.String(); reply != want {
				t.Fatalf("reply %q, want %q", reply, want)
			}
			if got := server.seen(); len(got) != 2 {
				t.Fatalf("server saw requests %v, want the closed tunnel and its replacement", got)
			}
			return
		case <-retry.C:
			// Packets sent before the client sees the close are lost, as UDP
			// may lose them; the application retries.
			_, _ = conn.WriteTo([]byte("again"), target)
		case <-deadline:
			t.Fatalf("no reply after the proxy closed the tunnel; server saw %v", server.seen())
		}
	}
}

// shorten sets a recovery limit for one test.
func shorten(t *testing.T, limit *time.Duration, d time.Duration) {
	t.Helper()
	saved := *limit
	*limit = d
	t.Cleanup(func() { *limit = saved })
}

// writeUntilReply resends payload until a reply arrives, as an application
// retries over UDP.
func writeUntilReply(t *testing.T, conn *UDPConn, payload string, target net.Addr, within time.Duration) string {
	t.Helper()
	replies := make(chan string, 1)
	go func() {
		buf := make([]byte, 2048)
		n, _, err := conn.ReadFrom(buf)
		if err == nil {
			replies <- string(buf[:n])
		}
	}()
	deadline := time.After(within)
	retry := time.NewTicker(100 * time.Millisecond)
	defer retry.Stop()
	_, _ = conn.WriteTo([]byte(payload), target)
	for {
		select {
		case reply := <-replies:
			return reply
		case <-retry.C:
			_, _ = conn.WriteTo([]byte(payload), target)
		case <-deadline:
			t.Fatalf("no reply from %v within %s", target, within)
			return ""
		}
	}
}

// A tunnel that keeps swallowing datagrams is replaced while the application
// keeps sending; Mihomo would otherwise keep the dead mapping alive forever.
func TestConnectUDPReplacesSilentTunnel(t *testing.T) {
	shorten(t, &udpTunnelSilenceLimit, 300*time.Millisecond)
	server := &connectUDPServer{}
	startConnectUDPServer(t, server)
	conn := newTestUDPConn(t, server)
	target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:7"))
	if reply := writeUntilReply(t, conn, "ping", target, 5*time.Second); reply != "ping|192.0.2.1:7" {
		t.Fatalf("reply %q", reply)
	}
	if got := server.seen(); len(got) != 2 {
		t.Fatalf("server saw requests %v, want the silent tunnel and its replacement", got)
	}
}

// A request the proxy never answers fails the write within the setup timeout
// instead of blocking it, and the next tunnel goes over a fresh connection.
func TestConnectUDPSetupTimeout(t *testing.T) {
	shorten(t, &udpTunnelSetupTimeout, 300*time.Millisecond)
	server := &connectUDPServer{}
	startConnectUDPServer(t, server)
	conn := newTestUDPConn(t, server)
	conn.client.runLock.Acquire(context.Background(), 1)
	before := conn.client.clientConn
	conn.client.runLock.Release(1)
	started := time.Now()
	if _, err := conn.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:9"))); err == nil {
		t.Fatal("WriteTo succeeded without a tunnel")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("WriteTo blocked for %s", elapsed)
	}
	target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:53"))
	if reply := writeUntilReply(t, conn, "next", target, 5*time.Second); reply != "next|192.0.2.1:53" {
		t.Fatalf("reply %q", reply)
	}
	conn.client.runLock.Acquire(context.Background(), 1)
	after := conn.client.clientConn
	conn.client.runLock.Release(1)
	if after == before {
		t.Fatal("the unresponsive HTTP/3 connection was kept")
	}
}

func TestConnectUDPDatagramCapsule(t *testing.T) {
	server := &connectUDPServer{}
	startConnectUDPServer(t, server)
	conn := newTestUDPConn(t, server)
	target := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.5:53"))
	if _, err := conn.WriteTo([]byte("capsule"), target); err != nil {
		t.Fatal(err)
	}
	if data, addr := readWithin(t, conn, 5*time.Second); string(data) != "capsule|"+target.String() || addr.String() != target.String() {
		t.Fatalf("reply %q from %v", data, addr)
	}
}

func TestConnectUDPCloseUnblocksReaders(t *testing.T) {
	server := &connectUDPServer{}
	startConnectUDPServer(t, server)
	conn := newTestUDPConn(t, server)
	done := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 16))
		done <- err
	}()
	_ = conn.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ReadFrom returned no error after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrom still blocked after Close")
	}
	if _, err := conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}); err == nil {
		t.Fatal("WriteTo succeeded after Close")
	}
}

func TestParseUDPTemplate(t *testing.T) {
	for _, raw := range []string{
		"https://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/",
		"https://proxy.example:8443/masque?h={target_host}&p={target_port}",
	} {
		if _, err := ParseUDPTemplate(raw); err != nil {
			t.Errorf("%q: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"https://proxy.example/.well-known/masque/udp/{target_host}/",
		"http://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/",
		"/.well-known/masque/udp/{target_host}/{target_port}/",
		"https://proxy.example/{target_host",
	} {
		if _, err := ParseUDPTemplate(raw); err == nil {
			t.Errorf("%q: accepted an invalid template", raw)
		}
	}
}
