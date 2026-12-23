// Package safenettest provides DNS fakes for tests that dial through safenet.
package safenettest

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
)

const (
	dnsHeaderLen = 12
	dnsTypeA     = 1
	dnsTypeAAAA  = 28
)

// Resolver answers every lookup with addrs from memory, without opening a socket.
func Resolver(addrs ...netip.Addr) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go serveDNS(server, addrs)
			return client, nil
		},
	}
}

// serveDNS speaks DNS over TCP framing, which net.Resolver uses for any conn that is not a net.PacketConn.
func serveDNS(conn net.Conn, addrs []netip.Addr) {
	defer conn.Close()

	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return
	}
	query := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}

	nameEnd := dnsHeaderLen
	for query[nameEnd] != 0 {
		nameEnd += int(query[nameEnd]) + 1
	}
	question := query[dnsHeaderLen : nameEnd+5]
	qtype := binary.BigEndian.Uint16(query[nameEnd+1:])

	var answers []byte
	var count uint16
	for _, addr := range addrs {
		if (qtype == dnsTypeA && !addr.Is4()) || (qtype == dnsTypeAAAA && !addr.Is6()) {
			continue
		}
		data := addr.AsSlice()
		answers = append(answers, 0xc0, dnsHeaderLen) // pointer to the question name
		answers = binary.BigEndian.AppendUint16(answers, qtype)
		answers = binary.BigEndian.AppendUint16(answers, 1)  // class IN
		answers = binary.BigEndian.AppendUint32(answers, 60) // TTL
		answers = binary.BigEndian.AppendUint16(answers, uint16(len(data)))
		answers = append(answers, data...)
		count++
	}

	msg := append([]byte{}, query[:2]...)            // ID
	msg = binary.BigEndian.AppendUint16(msg, 0x8180) // response, recursion available, no error
	msg = binary.BigEndian.AppendUint16(msg, 1)      // questions
	msg = binary.BigEndian.AppendUint16(msg, count)  // answers
	msg = binary.BigEndian.AppendUint32(msg, 0)      // authority and additional
	msg = append(append(msg, question...), answers...)
	_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
}
