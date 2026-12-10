package main

import (
	"fmt"
	"net"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type AdapterInfo struct {
	Found       bool     `json:"found"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	IfIndex     uint32   `json:"ifIndex"`
	Kind        string   `json:"kind"` // Ethernet | Wi-Fi | VPN/Tunnel | Other
	VPN         bool     `json:"vpn"`
	Up          bool     `json:"up"`
	LinkMbps    float64  `json:"linkMbps"`
	MTU         uint32   `json:"mtu"`
	MAC         string   `json:"mac"`
	IPv4        []string `json:"ipv4"`
	IPv6Global  []string `json:"ipv6Global"`
	Gateway     string   `json:"gateway"`
	GatewayV6   string   `json:"gatewayV6"`
	DNS         []string `json:"dns"`

	InOctets    uint64 `json:"-"`
	OutOctets   uint64 `json:"-"`
	InErrors    uint64 `json:"inErrors"`
	OutErrors   uint64 `json:"outErrors"`
	InDiscards  uint64 `json:"inDiscards"`
	OutDiscards uint64 `json:"outDiscards"`
}

func bestIfIndex() uint32 {
	var idx uint32
	sa := &windows.SockaddrInet4{Addr: [4]byte{1, 1, 1, 1}}
	if err := windows.GetBestInterfaceEx(sa, &idx); err != nil {
		return 0
	}
	return idx
}

func readAdapter() AdapterInfo {
	var size uint32 = 16 * 1024
	var buf []byte
	var first *windows.IpAdapterAddresses
	flags := uint32(windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST)
	for i := 0; i < 3; i++ {
		buf = make([]byte, size)
		first = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return AdapterInfo{}
		}
		first = nil
	}
	if first == nil {
		return AdapterInfo{}
	}
	best := bestIfIndex()
	var pick *windows.IpAdapterAddresses
	for a := first; a != nil; a = a.Next {
		if best != 0 && a.IfIndex == best {
			pick = a
			break
		}
	}
	if pick == nil {
		for a := first; a != nil; a = a.Next {
			if a.OperStatus == windows.IfOperStatusUp && a.IfType != windows.IF_TYPE_SOFTWARE_LOOPBACK && a.FirstGatewayAddress != nil {
				pick = a
				break
			}
		}
	}
	if pick == nil {
		// nothing routable: report the first physical ethernet adapter so we can say "cable unplugged"
		for a := first; a != nil; a = a.Next {
			if a.IfType == windows.IF_TYPE_ETHERNET_CSMACD {
				pick = a
				break
			}
		}
	}
	if pick == nil {
		return AdapterInfo{}
	}
	a := pick
	info := AdapterInfo{
		Found:       true,
		Name:        windows.UTF16PtrToString(a.FriendlyName),
		Description: windows.UTF16PtrToString(a.Description),
		IfIndex:     a.IfIndex,
		Up:          a.OperStatus == windows.IfOperStatusUp,
		MTU:         a.Mtu,
		LinkMbps:    float64(a.TransmitLinkSpeed) / 1e6,
	}
	if a.PhysicalAddressLength > 0 {
		parts := make([]string, a.PhysicalAddressLength)
		for i := 0; i < int(a.PhysicalAddressLength); i++ {
			parts[i] = fmt.Sprintf("%02X", a.PhysicalAddress[i])
		}
		info.MAC = strings.Join(parts, "-")
	}
	desc := strings.ToLower(info.Description + " " + info.Name)
	switch a.IfType {
	case windows.IF_TYPE_ETHERNET_CSMACD:
		info.Kind = "Ethernet"
	case windows.IF_TYPE_IEEE80211:
		info.Kind = "Wi-Fi"
	case windows.IF_TYPE_TUNNEL, windows.IF_TYPE_PPP, 53:
		info.Kind = "VPN/Tunnel"
		info.VPN = true
	default:
		info.Kind = "Other"
	}
	for _, k := range []string{"vpn", "wireguard", "wintun", "tap-", "openvpn", "tailscale", "zerotier", "fortinet", "cisco anyconnect", "globalprotect", "warp"} {
		if strings.Contains(desc, k) {
			info.VPN = true
		}
	}
	for u := a.FirstUnicastAddress; u != nil; u = u.Next {
		ip := u.Address.IP()
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			info.IPv4 = append(info.IPv4, ip4.String())
		} else if ip.IsGlobalUnicast() && !isULA(ip) {
			info.IPv6Global = append(info.IPv6Global, ip.String())
		}
	}
	for g := a.FirstGatewayAddress; g != nil; g = g.Next {
		ip := g.Address.IP()
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			if info.Gateway == "" {
				info.Gateway = ip.String()
			}
		} else if info.GatewayV6 == "" {
			info.GatewayV6 = ip.String()
		}
	}
	for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
		ip := d.Address.IP()
		if ip != nil && ip.To4() != nil {
			info.DNS = append(info.DNS, ip.String())
		}
	}
	var row windows.MibIfRow2
	row.InterfaceIndex = a.IfIndex
	if windows.GetIfEntry2Ex(0, &row) == nil {
		info.InOctets, info.OutOctets = row.InOctets, row.OutOctets
		info.InErrors, info.OutErrors = row.InErrors, row.OutErrors
		info.InDiscards, info.OutDiscards = row.InDiscards, row.OutDiscards
	}
	return info
}

func isULA(ip net.IP) bool { return len(ip) == 16 && ip[0]&0xfe == 0xfc }

var cgnatNet = &net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)}

func isPrivateOrCGNAT(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnatNet.Contains(ip)
}
