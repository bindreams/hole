//go:build !go1.23
// +build !go1.23

package tls

import (
	"crypto/tls"
)

func ApplyECH(c *Config, config *tls.Config) error { //nolint: staticcheck
	return newError("using ECH require go 1.23 or higher")
}

func PrefetchECH(c *Config) error {
	if len(c.EchConfig) > 0 || c.Ech_DOHserver == "" {
		return nil
	}
	return newError("using ECH require go 1.23 or higher")
}
