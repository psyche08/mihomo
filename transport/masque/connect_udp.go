package masque

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
)

// RFC 9298 proxies UDP over HTTP: one extended CONNECT request with the
// "connect-udp" protocol per target, carrying payloads as HTTP datagrams whose
// context ID is zero.
const (
	connectUDPProtocol      = "connect-udp"
	connectUDPContextID     = 0
	capsuleProtocolHeaderOn = "?1"
	udpPacketQueueLength    = 256
	// datagramCapsuleType is the RFC 9297 DATAGRAM capsule, which carries an
	// HTTP datagram on the request stream instead of a QUIC DATAGRAM frame.
	datagramCapsuleType http3.CapsuleType = 0x00
	maxDatagramCapsule                    = 65535 + 8
)

var errUDPConnClosed = errors.New("masque: UDP connection closed")

// ParseUDPTemplate validates an RFC 9298 URI template. Both target variables
// are required, so every destination gets its own request.
func ParseUDPTemplate(raw string) (*uritemplate.Template, error) {
	template, err := uritemplate.New(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid connect-udp template: %w", err)
	}
	vars := map[string]bool{}
	for _, name := range template.Varnames() {
		vars[name] = true
	}
	if !vars["target_host"] || !vars["target_port"] {
		return nil, errors.New("connect-udp template must contain {target_host} and {target_port}")
	}
	u, err := url.Parse(template.Raw())
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("connect-udp template must be an absolute https URI")
	}
	return template, nil
}

type udpPacket struct {
	data []byte
	addr net.Addr
}

// UDPConn multiplexes CONNECT-UDP tunnels to many targets behind one
// net.PacketConn. A tunnel is opened on the first packet to a target and lives
// until the connection is closed.
type UDPConn struct {
	client   *L4Client
	template *uritemplate.Template
	ctx      context.Context
	cancel   context.CancelCauseFunc

	mu       sync.Mutex
	sessions map[netip.AddrPort]*udpSession
	pending  map[netip.AddrPort]*udpSessionDial
	packets  chan udpPacket
}

type udpSession struct {
	stream *http3.RequestStream
	conn   *http3.ClientConn
	addr   *net.UDPAddr
}

type udpSessionDial struct {
	done    chan struct{}
	session *udpSession
	err     error
}

// ListenPacket returns a packet connection whose datagrams travel through
// CONNECT-UDP tunnels on this client's HTTP/3 connection.
func (c *L4Client) ListenPacket(ctx context.Context, template *uritemplate.Template) (*UDPConn, error) {
	if !c.enableDatagrams {
		return nil, errors.New("masque: HTTP datagrams are disabled for this client")
	}
	if template == nil {
		return nil, errors.New("masque: connect-udp template is not configured")
	}
	// Dial eagerly so that a dead endpoint fails the listen instead of the
	// first write, as the other outbound types do.
	if _, err := c.dialConn(ctx); err != nil {
		return nil, err
	}
	connCtx, cancel := context.WithCancelCause(c.runCtx)
	return &UDPConn{
		client:   c,
		template: template,
		ctx:      connCtx,
		cancel:   cancel,
		sessions: map[netip.AddrPort]*udpSession{},
		pending:  map[netip.AddrPort]*udpSessionDial{},
		packets:  make(chan udpPacket, udpPacketQueueLength),
	}, nil
}

func udpTarget(addr net.Addr) (netip.AddrPort, error) {
	switch a := addr.(type) {
	case *net.UDPAddr:
		ap := a.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	default:
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("masque: connect-udp needs an IP destination, got %q", addr.String())
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
}

// WriteTo sends one UDP payload to addr, opening its tunnel on first use.
func (u *UDPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	target, err := udpTarget(addr)
	if err != nil {
		return 0, err
	}
	session, err := u.session(target)
	if err != nil {
		return 0, err
	}
	datagram := make([]byte, 0, quicvarint.Len(connectUDPContextID)+len(b))
	datagram = quicvarint.Append(datagram, connectUDPContextID)
	datagram = append(datagram, b...)
	if err := session.stream.SendDatagram(datagram); err != nil {
		var tooLarge *quic.DatagramTooLargeError
		if !errors.As(err, &tooLarge) {
			// The tunnel or its connection is gone: reopen on the next write.
			u.dropSession(target, session)
		}
		return 0, err
	}
	return len(b), nil
}

func (u *UDPConn) session(target netip.AddrPort) (*udpSession, error) {
	u.mu.Lock()
	if err := context.Cause(u.ctx); err != nil {
		u.mu.Unlock()
		return nil, errUDPConnClosed
	}
	if s, ok := u.sessions[target]; ok {
		u.mu.Unlock()
		return s, nil
	}
	if d, ok := u.pending[target]; ok {
		u.mu.Unlock()
		<-d.done
		return d.session, d.err
	}
	d := &udpSessionDial{done: make(chan struct{})}
	u.pending[target] = d
	u.mu.Unlock()

	d.session, d.err = u.openSession(target)

	u.mu.Lock()
	delete(u.pending, target)
	if d.err == nil {
		if u.ctx.Err() != nil {
			d.err = errUDPConnClosed
			d.session.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
			_ = d.session.stream.Close()
			d.session = nil
		} else {
			u.sessions[target] = d.session
		}
	}
	u.mu.Unlock()
	close(d.done)
	if d.err == nil {
		go u.receive(target, d.session)
		go u.readCapsules(target, d.session)
	}
	return d.session, d.err
}

func (u *UDPConn) openSession(target netip.AddrPort) (*udpSession, error) {
	conn, err := u.client.dialConn(u.ctx)
	if err != nil {
		return nil, err
	}
	select {
	case <-u.ctx.Done():
		return nil, errUDPConnClosed
	case <-conn.Context().Done():
		_ = u.client.closeConn(conn)
		return nil, context.Cause(conn.Context())
	case <-conn.ReceivedSettings():
	}
	if settings := conn.Settings(); !settings.EnableDatagrams || !settings.EnableExtendedConnect {
		return nil, errors.New("masque: server does not support HTTP datagrams with extended CONNECT")
	}

	raw, err := u.template.Expand(uritemplate.Values{
		"target_host": uritemplate.String(target.Addr().String()),
		"target_port": uritemplate.String(strconv.Itoa(int(target.Port()))),
	})
	if err != nil {
		return nil, fmt.Errorf("masque: expanding connect-udp template: %w", err)
	}
	u2, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("masque: invalid connect-udp URI: %w", err)
	}

	stream, err := conn.OpenRequestStream(u.ctx)
	if err != nil {
		// A stream that cannot be opened means the connection is unusable.
		_ = u.client.closeConn(conn)
		return nil, err
	}
	if err := stream.SendRequestHeader(&http.Request{
		Method: http.MethodConnect,
		Proto:  connectUDPProtocol,
		Host:   u2.Host,
		Header: http.Header{http3.CapsuleProtocolHeader: []string{capsuleProtocolHeaderOn}},
		URL:    u2,
	}); err != nil {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, fmt.Errorf("masque: sending connect-udp request: %w", err)
	}
	rsp, err := stream.ReadResponse()
	if err != nil {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		return nil, fmt.Errorf("masque: reading connect-udp response: %w", err)
	}
	if rsp.StatusCode < 200 || rsp.StatusCode > 299 {
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		_ = stream.Close()
		return nil, fmt.Errorf("masque: connect-udp rejected with status %d", rsp.StatusCode)
	}
	return &udpSession{stream: stream, conn: conn, addr: net.UDPAddrFromAddrPort(target)}, nil
}

func (u *UDPConn) receive(target netip.AddrPort, s *udpSession) {
	defer u.dropSession(target, s)
	for {
		datagram, err := s.stream.ReceiveDatagram(u.ctx)
		if err != nil {
			if s.conn.Context().Err() != nil {
				// Let the next write dial a fresh HTTP/3 connection.
				_ = u.client.closeConn(s.conn)
			}
			return
		}
		u.deliver(s, datagram)
	}
}

// readCapsules reads the request stream for the tunnel's lifetime. The peer
// closes a tunnel (for example when it has been idle) on this stream, and
// ReceiveDatagram never observes that on its own: without this reader the
// session would stay mapped and every later packet would vanish into the dead
// tunnel. Ending the stream drops the session, so the next packet to the
// target opens a fresh one.
func (u *UDPConn) readCapsules(target netip.AddrPort, s *udpSession) {
	defer u.dropSession(target, s)
	parser := http3.NewCapsuleParser(s.stream)
	for {
		capsuleType, r, err := parser.Next()
		if err != nil {
			return
		}
		if capsuleType != datagramCapsuleType || r.Remaining() > maxDatagramCapsule {
			// Unknown capsule types are skipped (RFC 9297 §3.2).
			if r.Discard() != nil {
				return
			}
			continue
		}
		datagram, err := io.ReadAll(r)
		if err != nil {
			return
		}
		u.deliver(s, datagram)
	}
}

// deliver queues the payload of one HTTP datagram, received as a QUIC
// DATAGRAM frame or a DATAGRAM capsule.
func (u *UDPConn) deliver(s *udpSession, datagram []byte) {
	contextID, n, err := quicvarint.Parse(datagram)
	if err != nil || contextID != connectUDPContextID {
		// Unknown context IDs must be dropped silently (RFC 9298 §4).
		return
	}
	select {
	case u.packets <- udpPacket{data: datagram[n:], addr: s.addr}:
	case <-u.ctx.Done():
	default:
		// Like a socket buffer: drop when the reader falls behind.
	}
}

func (u *UDPConn) dropSession(target netip.AddrPort, s *udpSession) {
	u.mu.Lock()
	if current, ok := u.sessions[target]; ok && current == s {
		delete(u.sessions, target)
	}
	u.mu.Unlock()
	s.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	_ = s.stream.Close()
}

// ReadFrom blocks until a payload arrives from any tunnel. Deadlines are added
// by the caller's deadline wrapper.
func (u *UDPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-u.packets:
		return copy(b, p.data), p.addr, nil
	case <-u.ctx.Done():
		return 0, nil, errUDPConnClosed
	}
}

func (u *UDPConn) Close() error {
	u.cancel(errUDPConnClosed)
	u.mu.Lock()
	sessions := u.sessions
	u.sessions = map[netip.AddrPort]*udpSession{}
	u.mu.Unlock()
	for _, s := range sessions {
		s.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		_ = s.stream.Close()
	}
	return nil
}

func (u *UDPConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }

// Read deadlines are provided by wrapping this connection with
// common/net.NewDeadlineNetPacketConn; datagram writes never block.
func (u *UDPConn) SetDeadline(time.Time) error      { return nil }
func (u *UDPConn) SetReadDeadline(time.Time) error  { return nil }
func (u *UDPConn) SetWriteDeadline(time.Time) error { return nil }
