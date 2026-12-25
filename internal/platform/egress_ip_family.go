package platform

import "net/netip"

type EgressIPFamily string

const (
	EgressIPAll EgressIPFamily = "ALL"
	EgressIPv4  EgressIPFamily = "IPV4"
	EgressIPv6  EgressIPFamily = "IPV6"
)

func (f EgressIPFamily) IsValid() bool {
	return f == EgressIPAll || f == EgressIPv4 || f == EgressIPv6
}

// The zero value keeps platforms without a configured filter unrestricted.
func (f EgressIPFamily) OrDefault() EgressIPFamily {
	if f == "" {
		return EgressIPAll
	}
	return f
}

func (f EgressIPFamily) Matches(ip netip.Addr) bool {
	switch f.OrDefault() {
	case EgressIPAll:
		return true
	case EgressIPv4:
		return ip.Unmap().Is4()
	case EgressIPv6:
		return ip.Unmap().Is6()
	default:
		return false
	}
}
