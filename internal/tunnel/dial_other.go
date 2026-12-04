//go:build !linux

// SPDX-License-Identifier: AGPL-3.0-or-later
package tunnel

import (
	"context"

	"github.com/n0madic/go-openvpn"
)

func dialOpenVPN(ctx context.Context, cfg *openvpn.Config) (*openvpn.Client, error) {
	return openvpn.Dial(ctx, cfg)
}
