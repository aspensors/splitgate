package proxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/aspensors/splitgate/internal/router"
)

const (
	// DefaultMaxConns caps concurrent handled proxy connections when Options.MaxConns <= 0.
	DefaultMaxConns     = 1024
	maxConnsLogInterval = 5 * time.Second
)

// Auth holds optional proxy credentials compared in constant time.
type Auth struct {
	Username string
	Password string
}

func (a Auth) Enabled() bool {
	return a.Username != "" || a.Password != ""
}

func (a Auth) Verify(user, pass string) bool {
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(a.Username)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(a.Password)) == 1
	return uOK && pOK
}

// Options configures the local SOCKS5 and HTTP proxy server.
type Options struct {
	SOCKS5Addr string
	HTTPAddr   string
	Auth       Auth
	Router     *router.Router
	PeerName   string
	MaxConns   int
	LogError   func(msg string)
}

// Server manages SOCKS5 and HTTP proxy listeners with graceful shutdown.
type Server struct {
	opts     Options
	socksLn  net.Listener
	httpLn   net.Listener
	wg       sync.WaitGroup
	peerName string

	maxConns      int
	connSem       chan struct{}
	rejectMu      sync.Mutex
	rejectCount   uint64
	lastRejectLog time.Time
}

func New(opts Options) (*Server, error) {
	if opts.Router == nil {
		return nil, errors.New("proxy server requires a router")
	}
	if opts.SOCKS5Addr == "" && opts.HTTPAddr == "" {
		return nil, errors.New("at least one proxy listener address is required")
	}
	peer := opts.PeerName
	if peer == "" {
		peer = "local"
	}
	maxConns := opts.MaxConns
	if maxConns <= 0 {
		maxConns = DefaultMaxConns
	}
	return &Server{
		opts:     opts,
		peerName: peer,
		maxConns: maxConns,
		connSem:  make(chan struct{}, maxConns),
	}, nil
}

// Start binds configured listeners so actual addresses can be queried immediately.
func (s *Server) Start() error {
	if s.opts.SOCKS5Addr != "" {
		ln, err := net.Listen("tcp", s.opts.SOCKS5Addr)
		if err != nil {
			return fmt.Errorf("listen socks5 %s: %w", s.opts.SOCKS5Addr, err)
		}
		s.socksLn = ln
	}
	if s.opts.HTTPAddr != "" {
		ln, err := net.Listen("tcp", s.opts.HTTPAddr)
		if err != nil {
			if s.socksLn != nil {
				_ = s.socksLn.Close()
			}
			return fmt.Errorf("listen http %s: %w", s.opts.HTTPAddr, err)
		}
		s.httpLn = ln
	}
	return nil
}

func (s *Server) SOCKS5Addr() string {
	if s.socksLn == nil {
		return ""
	}
	return s.socksLn.Addr().String()
}

func (s *Server) HTTPAddr() string {
	if s.httpLn == nil {
		return ""
	}
	return s.httpLn.Addr().String()
}

// Serve accepts connections until ctx is canceled.
func (s *Server) Serve(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() {
		if s.socksLn != nil {
			_ = s.socksLn.Close()
		}
		if s.httpLn != nil {
			_ = s.httpLn.Close()
		}
	})
	defer stop()

	if s.socksLn != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.acceptLoop(ctx, "socks5", s.socksLn, s.handleSOCKS5)
		}()
	}
	if s.httpLn != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.acceptLoop(ctx, "http", s.httpLn, s.handleHTTP)
		}()
	}
	s.wg.Wait()
}

func (s *Server) acceptLoop(ctx context.Context, proto string, ln net.Listener, handler func(context.Context, net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			s.logErr(fmt.Sprintf("accept error on %s: %v", ln.Addr(), err))
			return
		}
		select {
		case s.connSem <- struct{}{}:
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer func() { <-s.connSem }()
				handler(ctx, c)
			}(conn)
		default:
			s.recordRejected(proto)
			_ = conn.Close()
		}
	}
}

func (s *Server) recordRejected(proto string) {
	now := time.Now()
	s.rejectMu.Lock()
	s.rejectCount++
	if s.lastRejectLog.IsZero() || now.Sub(s.lastRejectLog) >= maxConnsLogInterval {
		dropped := s.rejectCount
		s.rejectCount = 0
		s.lastRejectLog = now
		s.rejectMu.Unlock()
		s.logErr(fmt.Sprintf("max_conns=%d reached; rejected %d connection(s) (latest: %s)", s.maxConns, dropped, proto))
		return
	}
	s.rejectMu.Unlock()
}

func (s *Server) logErr(msg string) {
	if s.opts.LogError != nil {
		s.opts.LogError(msg)
	}
}
