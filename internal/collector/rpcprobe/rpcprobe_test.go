// internal/collector/rpcprobe/rpcprobe_test.go
package rpcprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestUUIDBytes(t *testing.T) {
	b, err := uuidBytes("8a885d04-1ceb-11c9-9fe8-08002b104860")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
	if !bytes.Equal(b[:], want) {
		t.Fatalf("% x", b)
	}
	if _, err := uuidBytes("zz"); err == nil {
		t.Fatal("UUID invalide accepté")
	}
}

func TestBuildBind(t *testing.T) {
	b, err := BuildBind(7, "4fc742e0-4a10-11cf-8273-00aa004ae673", 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 72 || b[2] != ptypeBind || b[3] != pfcFirstLast || binary.LittleEndian.Uint16(b[8:]) != 72 ||
		binary.LittleEndian.Uint32(b[12:]) != 7 || b[16+8] != 1 {
		t.Fatalf("% x", b)
	}
	if !bytes.Equal(b[16+12+4:16+12+8], []byte{0xe0, 0x42, 0xc7, 0x4f}) || binary.LittleEndian.Uint16(b[16+12+20:]) != 3 {
		t.Fatalf("contexte % x", b[28:])
	}
}

// ack construit un bind_ack avec une adresse secondaire et un résultat.
func ack(callID uint32, sec string, result, reason uint16) []byte {
	var p bytes.Buffer
	p.Write(make([]byte, 8))
	sl := 0
	if sec != "" {
		sl = len(sec) + 1
	}
	binary.Write(&p, binary.LittleEndian, uint16(sl))
	if sl > 0 {
		p.WriteString(sec)
		p.WriteByte(0)
	}
	for (headerLen+p.Len())%4 != 0 {
		p.WriteByte(0)
	}
	p.Write([]byte{1, 0, 0, 0})
	binary.Write(&p, binary.LittleEndian, result)
	binary.Write(&p, binary.LittleEndian, reason)
	p.Write(make([]byte, 20))
	h := make([]byte, headerLen)
	h[0], h[2], h[3], h[4] = 5, ptypeBindAck, pfcFirstLast, 0x10
	binary.LittleEndian.PutUint16(h[8:], uint16(headerLen+p.Len()))
	binary.LittleEndian.PutUint32(h[12:], callID)
	return append(h, p.Bytes()...)
}

func nak(callID uint32, reason uint16) []byte {
	h := make([]byte, headerLen+2)
	h[0], h[2], h[3], h[4] = 5, ptypeBindNak, pfcFirstLast, 0x10
	binary.LittleEndian.PutUint16(h[8:], uint16(len(h)))
	binary.LittleEndian.PutUint32(h[12:], callID)
	binary.LittleEndian.PutUint16(h[headerLen:], reason)
	return h
}

func TestParseBindResponse(t *testing.T) {
	r, err := ParseBindResponse(ack(3, `\PIPE\lsass`, 0, 0), 3)
	if err != nil || !r.Accepted {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = ParseBindResponse(ack(3, "", 2, 1), 3)
	if err != nil || r.Accepted || !strings.Contains(r.Detail, "fournisseur") {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = ParseBindResponse(nak(3, 9), 3)
	if err != nil || r.Accepted || !strings.Contains(r.Detail, "bind_nak") {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := ParseBindResponse(ack(4, "", 0, 0), 3); err == nil {
		t.Fatal("identifiant d'appel non vérifié")
	}
	if _, err := ParseBindResponse(ack(3, `\PIPE\lsass`, 0, 0)[:30], 3); err == nil {
		t.Fatal("réponse tronquée acceptée")
	}
	if _, err := ParseBindResponse([]byte{5}, 3); err == nil {
		t.Fatal("réponse courte acceptée")
	}
}

type fakeTransport map[string]func(req []byte) ([]byte, error)

func (f fakeTransport) Exchange(host, pipe string, req []byte) ([]byte, error) {
	fn := f[host+"/"+pipe]
	if fn == nil {
		return nil, ErrPipeAbsent
	}
	return fn(req)
}

func callID(req []byte) uint32 { return binary.LittleEndian.Uint32(req[12:]) }

func TestCollect(t *testing.T) {
	dc := func(name, host string) model.Computer {
		return model.Computer{Principal: model.Principal{SAMAccountName: name}, Account: model.Account{Enabled: true, UserAccountControl: model.UACServerTrustAccount}, DNSHostName: host}
	}
	tr := fakeTransport{
		"dc1.lab/lsarpc": func(req []byte) ([]byte, error) { return ack(callID(req), `\PIPE\lsass`, 0, 0), nil },
		"dc1.lab/netdfs": func(req []byte) ([]byte, error) { return ack(callID(req), "", 2, 0), nil },
		"dc2.lab/efsrpc": func([]byte) ([]byte, error) { return nil, ErrAccessDenied },
		"dc2.lab/lsarpc": func([]byte) ([]byte, error) { return nil, errors.New("réseau") },
		"dc2.lab/netdfs": func([]byte) ([]byte, error) { return []byte{1}, nil },
	}
	out, ok, warns, err := Collect(context.Background(), tr, []model.Computer{dc("DC1$", "dc1.lab"), dc("DC2$", "dc2.lab"), dc("DC3$", "")})
	if err != nil || !ok || len(out) != 2 {
		t.Fatalf("%v %v %+v", err, ok, out)
	}
	st := func(i, j int) string { return out[i].Interfaces[j].Status }
	if st(0, 0) != model.RPCProbeAbsent || st(0, 1) != model.RPCProbeExposed || st(0, 2) != model.RPCProbeRejected {
		t.Fatalf("%+v", out[0])
	}
	if st(1, 0) != model.RPCProbeDenied || st(1, 1) != model.RPCProbeError || st(1, 2) != model.RPCProbeError {
		t.Fatalf("%+v", out[1])
	}
	if len(warns) != 3 { // DC3 sans DNS, deux erreurs sur DC2
		t.Fatalf("%q", warns)
	}
	if _, _, _, err := Collect(context.Background(), nil, nil); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}
