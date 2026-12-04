//go:build windows || darwin

package main

import (
	"net"
	"net/netip"
	"sync"
)

// Keep the UDP endpoint seen by AmneziaWG stable while Xray instances change.
type udpRelay struct {
	public *net.UDPConn
	mu     sync.Mutex
	peer   netip.AddrPort
	target *net.UDPConn
}

func newUDPRelay(endpoint string) (*udpRelay, error) {
	public, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(endpoint)))
	if err != nil {
		return nil, err
	}
	relay := &udpRelay{public: public}
	go relay.send()
	return relay, nil
}

func (r *udpRelay) send() {
	packet := make([]byte, 65535)
	for {
		n, peer, err := r.public.ReadFromUDPAddrPort(packet)
		if err != nil {
			return
		}
		r.mu.Lock()
		r.peer = peer
		if r.target != nil {
			_, _ = r.target.Write(packet[:n])
		}
		r.mu.Unlock()
	}
}

func (r *udpRelay) use(target *net.UDPConn) {
	r.mu.Lock()
	r.target = target
	r.mu.Unlock()
	if target == nil {
		return
	}
	go func() {
		packet := make([]byte, 65535)
		for {
			n, err := target.Read(packet)
			if err != nil {
				return
			}
			r.mu.Lock()
			peer := r.peer
			r.mu.Unlock()
			if peer.IsValid() {
				_, _ = r.public.WriteToUDPAddrPort(packet[:n], peer)
			}
		}
	}()
}
