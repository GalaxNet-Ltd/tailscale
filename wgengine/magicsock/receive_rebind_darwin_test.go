// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/types/nettype"
)

// staleRouteSocket models a Darwin UDP descriptor that repeatedly fails reads
// even while the node and its control connection are still running.
type staleRouteSocket struct {
	nettype.PacketConn
	reads chan struct{}
}

func (s *staleRouteSocket) ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error) {
	select {
	case s.reads <- struct{}{}:
	default:
	}
	return 0, netip.AddrPort{}, readErr(syscall.ENOTCONN)
}

func TestReceiveSurvivesDarwinSocketReplacement(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			c := newTestConn(t)
			fns, _, err := c.bind.Open(0)
			if err != nil {
				t.Fatal(err)
			}
			c.havePrivateKey.Store(true)
			ruc, fn := &c.pconn4, fns[0]
			if network == "udp6" {
				ruc, fn = &c.pconn6, fns[c.udpSockets]
			}
			stale := &staleRouteSocket{PacketConn: ruc.currentConn(0), reads: make(chan struct{}, 2)}
			ruc.mu.Lock()
			ruc.setConnLocked([]nettype.PacketConn{stale}, c.udpSockets, network, c.controlKnobs)
			ruc.mu.Unlock()

			slab := make([]byte, 2048)
			packets := make([]conn.ReceivedPacket, 1)
			done := make(chan error, 1)
			go func() {
				_, err := fn(slab, packets)
				done <- err
			}()
			// Observe the actual read-error retry before triggering the event
			// that normally replaces the socket after a network transition.
			for range 2 {
				select {
				case <-stale.reads:
				case err := <-done:
					t.Fatalf("receive callback exited on ENOTCONN: %v", err)
				case <-time.After(3 * time.Second):
					t.Fatal("no retry on stale socket")
				}
			}
			c.Rebind()
			peer, err := net.DialUDP(network, nil, ruc.LocalAddr())
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			want := []byte("socket replacement payload")
			if _, err := peer.Write(want); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				rp := packets[0]
				if got := slab[rp.Offset : rp.Offset+rp.Size]; !bytes.Equal(got, want) {
					t.Fatalf("received %q, want %q", got, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("same callback did not deliver data after socket replacement")
			}
			go func() { done <- recv(fn) }()
			if err := c.bind.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, net.ErrClosed) {
					t.Fatalf("receive after close: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("close did not release receive callback")
			}
		})
	}
}
