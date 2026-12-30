package wg

import (
	"net/netip"
	"os"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const wgNICID tcpip.NICID = 1

// netstackTUN adapts a gVisor netstack channel.Endpoint to wireguard-go's tun.Device.
// Unlike wireguard/tun/netstack, Close is safe against concurrent WriteNotify calls and
// promiscuous+spoofing mode allows forwarding arbitrary destination IPs.
type netstackTUN struct {
	ep           *channel.Endpoint
	stack        *stack.Stack
	events       chan tun.Event
	notifyHandle *channel.NotificationHandle
	outgoing     chan *buffer.View
	done         chan struct{}
	closeOnce    sync.Once
	mtu          int
}

func newNetstackTUN(serverIP netip.Addr, mtu int) (*netstackTUN, error) {
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		// Must stay false with SetPromiscuousMode(true): in gVisor ipv4.go:860-868,
		// HandleLocal=true triggers AcquireAssignedAddress(srcIP, true) and drops
		// 100% of incoming peer packets as InvalidSourceAddressesReceived.
		HandleLocal: false,
	}
	s := stack.New(opts)
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		s.Close()
		return nil, &netstackError{msg: "enable TCP SACK", err: err}
	}

	ep := channel.New(1024, uint32(mtu), "")
	dev := &netstackTUN{
		ep:       ep,
		stack:    s,
		events:   make(chan tun.Event, 4),
		outgoing: make(chan *buffer.View, 1024),
		done:     make(chan struct{}),
		mtu:      mtu,
	}
	dev.notifyHandle = ep.AddNotify(dev)

	if err := s.CreateNIC(wgNICID, ep); err != nil {
		dev.Close()
		return nil, &netstackError{msg: "CreateNIC", err: err}
	}
	// Accept packets for any destination IP and allow replying from any source IP.
	if err := s.SetPromiscuousMode(wgNICID, true); err != nil {
		dev.Close()
		return nil, &netstackError{msg: "SetPromiscuousMode", err: err}
	}
	if err := s.SetSpoofing(wgNICID, true); err != nil {
		dev.Close()
		return nil, &netstackError{msg: "SetSpoofing", err: err}
	}
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(serverIP.AsSlice()).WithPrefix(),
	}
	if err := s.AddProtocolAddress(wgNICID, protoAddr, stack.AddressProperties{}); err != nil {
		dev.Close()
		return nil, &netstackError{msg: "AddProtocolAddress", err: err}
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: wgNICID})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: wgNICID})

	dev.events <- tun.EventUp
	return dev, nil
}

type netstackError struct {
	msg string
	err tcpip.Error
}

func (e *netstackError) Error() string {
	return "netstack " + e.msg + ": " + e.err.String()
}

func (t *netstackTUN) Name() (string, error) { return "splitgate-wg", nil }
func (t *netstackTUN) File() *os.File        { return nil }
func (t *netstackTUN) Events() <-chan tun.Event {
	return t.events
}
func (t *netstackTUN) MTU() (int, error) { return t.mtu, nil }
func (t *netstackTUN) BatchSize() int    { return 1 }

func (t *netstackTUN) Read(buf [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.done:
		return 0, os.ErrClosed
	case view := <-t.outgoing:
		defer view.Release()
		n, err := view.Read(buf[0][offset:])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	}
}

func (t *netstackTUN) Write(buf [][]byte, offset int) (int, error) {
	select {
	case <-t.done:
		return 0, os.ErrClosed
	default:
	}
	for _, b := range buf {
		packet := b[offset:]
		if len(packet) == 0 {
			continue
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
		switch packet[0] >> 4 {
		case 4:
			t.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		case 6:
			t.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
		default:
			pkb.DecRef()
			return 0, syscall.EAFNOSUPPORT
		}
		pkb.DecRef()
	}
	return len(buf), nil
}

func (t *netstackTUN) WriteNotify() {
	for {
		pkt := t.ep.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()

		select {
		case t.outgoing <- view:
		case <-t.done:
			view.Release()
			return
		default:
			// Drop packet under extreme backpressure instead of deadlocking netstack.
			view.Release()
		}
	}
}

func (t *netstackTUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.done)
		t.ep.RemoveNotify(t.notifyHandle)
		t.stack.RemoveNIC(wgNICID)
		t.stack.Close()
		t.ep.Close()
		close(t.events)
	})
	return nil
}
