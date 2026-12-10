package main

// ICMP via the Windows IP Helper API (IcmpSendEcho). Works without admin rights,
// supports TTL (traceroute) and the Don't-Fragment flag (MTU discovery).

import (
	"net"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

var (
	modIphlp            = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreateFile  = modIphlp.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modIphlp.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modIphlp.NewProc("IcmpSendEcho")
)

const (
	ipSuccess             = 0
	ipDestNetUnreachable  = 11002
	ipDestHostUnreachable = 11003
	ipPacketTooBig        = 11009
	ipReqTimedOut         = 11010
	ipTTLExpiredTransit   = 11013
	ipGeneralFailure      = 11050
	ipFlagDF              = 0x2
)

type ipOptionInformation struct {
	Ttl         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

type EchoResult struct {
	OK     bool // echo reply from the destination itself
	RTT    time.Duration
	From   net.IP
	Status uint32
}

// icmpEcho sends one echo request. ttl<=0 means default (128).
func icmpEcho(dst net.IP, ttl, size int, df bool, timeout time.Duration) EchoResult {
	ip4 := dst.To4()
	if ip4 == nil {
		return EchoResult{Status: ipGeneralFailure}
	}
	h, _, _ := procIcmpCreateFile.Call()
	if h == 0 || h == ^uintptr(0) {
		return EchoResult{Status: ipGeneralFailure}
	}
	defer procIcmpCloseHandle.Call(h)

	if ttl <= 0 {
		ttl = 128
	}
	if size < 0 {
		size = 0
	}
	payload := make([]byte, size+1)
	for i := range payload {
		payload[i] = byte('a' + i%23)
	}
	opts := ipOptionInformation{Ttl: uint8(ttl)}
	if df {
		opts.Flags = ipFlagDF
	}
	replySize := int(unsafe.Sizeof(icmpEchoReply{})) + size + 8 + 128
	reply := make([]byte, replySize)
	var addr uint32
	copy((*[4]byte)(unsafe.Pointer(&addr))[:], ip4)

	ms := timeout.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	start := time.Now()
	r, _, e := procIcmpSendEcho.Call(h, uintptr(addr),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(size),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&reply[0])), uintptr(replySize), uintptr(ms))
	el := time.Since(start)
	runtime.KeepAlive(payload)
	runtime.KeepAlive(reply)
	if r == 0 {
		st := uint32(ipGeneralFailure)
		if en, ok := e.(syscall.Errno); ok && en != 0 {
			st = uint32(en)
		}
		return EchoResult{Status: st}
	}
	rep := (*icmpEchoReply)(unsafe.Pointer(&reply[0]))
	from := make(net.IP, 4)
	copy(from, (*[4]byte)(unsafe.Pointer(&rep.Address))[:])
	res := EchoResult{Status: rep.Status, From: from, RTT: el}
	res.OK = rep.Status == ipSuccess
	return res
}
