package main

import (
	"context"
	"net"
	"net/netip"
)

func transportLookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}
