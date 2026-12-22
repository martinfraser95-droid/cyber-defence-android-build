package main

import "testing"

func TestValidEndpointHost(t *testing.T) {
 valid := []string{"vpn.example.com", "vpn-1.example.test", "203.0.113.8", "2001:db8::8"}
 for _, host := range valid {
  if !validEndpointHost(host) { t.Errorf("expected host to be valid: %q", host) }
 }
 invalid := []string{"", "localhost", "https://vpn.example.com", "vpn.example.com/path", "bad host.example", "-bad.example", "bad-.example", "vpn.example:51820", "a..example"}
 for _, host := range invalid {
  if validEndpointHost(host) { t.Errorf("expected host to be rejected: %q", host) }
 }
}
