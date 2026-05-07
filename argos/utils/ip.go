/*
argos Utils - IP

Package utils provides utility functions for the argos SDK.
*/
package utils

import (
	"net"
	"net/http"
	"strings"
)

// NormalizeIP removes IPv6 prefix from IPv4-mapped addresses
func NormalizeIP(ip string) string {
	if len(ip) > 7 && ip[:7] == "::ffff:" {
		return ip[7:]
	}
	return ip
}

// IsIPInCidr checks if an IP is in a CIDR range
func IsIPInCidr(ipStr, cidr string) bool {
	ip := NormalizeIP(ipStr)

	if cidr == ip {
		return true
	}

	if !strings.Contains(cidr, "/") {
		return false
	}

	parts := strings.Split(cidr, "/")
	subnet := NormalizeIP(parts[0])

	ipAddr := net.ParseIP(ip)
	subnetAddr := net.ParseIP(subnet)

	if ipAddr == nil || subnetAddr == nil {
		return false
	}

	return ipAddr.Equal(subnetAddr)
}

// ExtractClientIP extracts the client IP from request
func ExtractClientIP(req *http.Request, trustedProxies []string) string {
	directIP := NormalizeIP(getRemoteIP(req))

	if len(trustedProxies) == 0 {
		return directIP
	}

	// Check if direct IP is from a trusted proxy
	isTrusted := false
	for _, cidr := range trustedProxies {
		if IsIPInCidr(directIP, cidr) {
			isTrusted = true
			break
		}
	}

	if !isTrusted {
		return directIP
	}

	// Try X-Forwarded-For
	if forwarded := req.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := strings.Split(forwarded, ",")
		for _, part := range parts {
			ip := NormalizeIP(strings.TrimSpace(part))
			if net.ParseIP(ip) != nil {
				isTrusted = false
				for _, cidr := range trustedProxies {
					if IsIPInCidr(ip, cidr) {
						isTrusted = true
						break
					}
				}
				if !isTrusted {
					return ip
				}
			}
		}
	}

	// Try X-Real-IP
	if realIP := req.Header.Get("X-Real-IP"); realIP != "" {
		ip := NormalizeIP(realIP)
		if net.ParseIP(ip) != nil {
			return ip
		}
	}

	return directIP
}

// getRemoteIP gets the remote IP from request
func getRemoteIP(req *http.Request) string {
	ip, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return ip
}