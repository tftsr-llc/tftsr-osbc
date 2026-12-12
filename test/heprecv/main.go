// SPDX-License-Identifier: AGPL-3.0-only

// Command heprecv is a small HEP receiver for the tests of the capture feed: it listens on UDP, TCP and TLS, decodes every HEP packet and writes one JSON line
// for each to a file. It checks nothing a real receiver would not.
//
//	heprecv -out FILE [-udp ADDR] [-tcp ADDR] [-tls ADDR -cert FILE -key FILE]
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
)

type sink struct {
	mu sync.Mutex
	f  *os.File
}

func (s *sink) write(p Packet) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(p) //nolint:gosec // a test receiver: the password it shows is the test's own
	_, _ = s.f.Write(append(b, '\n'))
}

func (s *sink) stream(c net.Conn, transport string) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReaderSize(c, 1<<20)
	var buf []byte
	tmp := make([]byte, 65536)
	for {
		n, err := r.Read(tmp)
		buf = append(buf, tmp[:n]...)
		for len(buf) > 0 {
			p, used, derr := decode(buf)
			if derr != nil {
				break
			}
			p.Transport = transport
			s.write(p)
			buf = buf[used:]
		}
		if err != nil {
			return
		}
	}
}

func accept(l net.Listener, s *sink, transport string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go s.stream(c, transport)
	}
}

func main() {
	out := flag.String("out", "", "the file the packets are written to, one JSON line each")
	udp := flag.String("udp", "", "UDP address")
	tcp := flag.String("tcp", "", "TCP address")
	tlsAddr := flag.String("tls", "", "TLS address")
	cert := flag.String("cert", "", "certificate for TLS")
	key := flag.String("key", "", "private key for TLS")
	flag.Parse()
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) //nolint:gosec // a test file
	if err != nil {
		log.Fatal(err)
	}
	s := &sink{f: f}
	if *udp != "" {
		pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", *udp)
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			b := make([]byte, 65536)
			for {
				n, _, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				p, _, derr := decode(b[:n])
				if derr != nil { // kept, so that a test sees what it could not read
					p = Packet{ProtoType: -1, Payload: derr.Error() + ": " + fmt.Sprintf("%q", b[:min(n, 64)])}
				}
				p.Transport = "udp"
				s.write(p)
			}
		}()
	}
	if *tcp != "" {
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", *tcp)
		if err != nil {
			log.Fatal(err)
		}
		go accept(l, s, "tcp")
	}
	if *tlsAddr != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		l, err := tls.Listen("tcp", *tlsAddr, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
		if err != nil {
			log.Fatal(err)
		}
		go accept(l, s, "tls")
	}
	_, _ = io.Copy(io.Discard, os.Stdin) // runs until it is killed
	select {}
}
