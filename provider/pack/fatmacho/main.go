// fatmacho joins thin macOS programs (one per processor) into one universal program, as Apple's lipo
// does, so one INNERNET.app runs on Apple silicon and on Intel Macs.
//
//	go run ./pack/fatmacho OUT IN...
package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

const align = 14 // 2^14: page alignment for each slice

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: fatmacho OUT IN IN...")
		os.Exit(2)
	}
	type slice struct {
		cpu, sub uint32
		data     []byte
	}
	var ss []slice
	for _, p := range os.Args[2:] {
		b, err := os.ReadFile(p)
		if err != nil {
			fail(err)
		}
		if len(b) < 12 || binary.LittleEndian.Uint32(b) != 0xfeedfacf {
			fail(fmt.Errorf("%s is not a 64-bit Mach-O program", p))
		}
		ss = append(ss, slice{binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint32(b[8:]), b})
	}
	head := 8 + 20*len(ss)
	off := uint32(1 << align)
	for uint32(head) > off {
		off += 1 << align
	}
	out := make([]byte, head)
	binary.BigEndian.PutUint32(out, 0xcafebabe)
	binary.BigEndian.PutUint32(out[4:], uint32(len(ss)))
	var body []byte
	for i, s := range ss {
		e := out[8+20*i:]
		binary.BigEndian.PutUint32(e, s.cpu)
		binary.BigEndian.PutUint32(e[4:], s.sub)
		binary.BigEndian.PutUint32(e[8:], off)
		binary.BigEndian.PutUint32(e[12:], uint32(len(s.data)))
		binary.BigEndian.PutUint32(e[16:], align)
		pad := int(off) - head - len(body)
		body = append(body, make([]byte, pad)...)
		body = append(body, s.data...)
		off += uint32(len(s.data))
		off = (off + (1 << align) - 1) &^ ((1 << align) - 1)
	}
	if err := os.WriteFile(os.Args[1], append(out, body...), 0o755); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "fatmacho:", err)
	os.Exit(1)
}
