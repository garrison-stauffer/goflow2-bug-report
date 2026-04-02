package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/netsampler/goflow2/v3/decoders/netflow"
)

// scrubbedNFv9Packet is a scrubbed real-world NFv9 packet (190 bytes).
// count=4 means 4 flow records (1 template + 3 data), packed into 2 FlowSets.
// goflow2 treats count as the number of FlowSets, over-iterates, and hits EOF.
var scrubbedNFv9Packet = []byte{
	// === NFv9 Header (20 bytes) ===
	0x00, 0x09, // version = 9
	0x00, 0x04, // count = 4 (records, NOT flowsets)
	0x00, 0x00, 0x00, 0x00, // system uptime = 0
	0x00, 0x00, 0x00, 0x00, // unix seconds = 0
	0x00, 0x00, 0x00, 0x00, // sequence number = 0
	0x00, 0x00, 0x00, 0x01, // source id = 1

	// === FlowSet 0: Template (48 bytes) ===
	0x00, 0x00, // FlowSet Id = 0 (template)
	0x00, 0x30, // FlowSet Length = 48
	// Template Record:
	0x01, 0x00, // Template Id = 256
	0x00, 0x0a, // Field Count = 10
	// Field definitions (type, length) × 10:
	0x00, 0x08, 0x00, 0x04, // IPV4_SRC_ADDR, 4 bytes
	0x00, 0x0c, 0x00, 0x04, // IPV4_DST_ADDR, 4 bytes
	0x00, 0x07, 0x00, 0x02, // L4_SRC_PORT, 2 bytes
	0x00, 0x0b, 0x00, 0x02, // L4_DST_PORT, 2 bytes
	0x00, 0x3d, 0x00, 0x01, // DIRECTION, 1 byte
	0x00, 0x04, 0x00, 0x01, // PROTOCOL, 1 byte
	0x00, 0x06, 0x00, 0x01, // TCP_FLAGS, 1 byte
	0x00, 0x01, 0x00, 0x08, // IN_BYTES, 8 bytes
	0x00, 0x98, 0x00, 0x08, // flowStartMilliseconds, 8 bytes
	0x01, 0x60, 0x00, 0x08, // flowEndMilliseconds, 8 bytes

	// === FlowSet 1: Data (121 bytes) ===
	0x01, 0x00, // FlowSet Id = 256 (data, references template 256)
	0x00, 0x79, // FlowSet Length = 121

	// --- Data Record 1 (39 bytes) ---
	0xc0, 0x00, 0x02, 0x01, // src IP = 192.0.2.1
	0xc6, 0x33, 0x64, 0x01, // dst IP = 198.51.100.1
	0x1f, 0x90, // src port = 8080
	0x30, 0x39, // dst port = 12345
	0x00,                   // direction = 0 (ingress)
	0x06,                   // protocol = 6 (TCP)
	0x10,                   // tcp_flags = 0x10 (ACK)
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // in_bytes = 0
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // flowStart = 0
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // flowEnd = 0

	// --- Data Record 2 (39 bytes) ---
	0xc0, 0x00, 0x02, 0x02, // src IP = 192.0.2.2
	0xc6, 0x33, 0x64, 0x02, // dst IP = 198.51.100.2
	0x1f, 0x90, // src port = 8080
	0x30, 0x3a, // dst port = 12346
	0x00,                   // direction
	0x06,                   // protocol = TCP
	0x10,                   // tcp_flags = ACK
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // in_bytes
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // flowStart
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // flowEnd

	// --- Data Record 3 (39 bytes) ---
	0xc0, 0x00, 0x02, 0x03, // src IP = 192.0.2.3
	0xc6, 0x33, 0x64, 0x03, // dst IP = 198.51.100.3
	0x1f, 0x90, // src port = 8080
	0x30, 0x3b, // dst port = 12347
	0x00,                   // direction
	0x06,                   // protocol = TCP
	0x10,                   // tcp_flags = ACK
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // in_bytes
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // flowStart
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // flowEnd

	// === Trailing padding (1 byte) ===
	0x00,
}

// TestNFv9CountFieldBug reproduces the bug: count=4 records in 2 FlowSets
// causes goflow2 to over-iterate and hit unexpected EOF on trailing padding.
func TestNFv9CountFieldBug(t *testing.T) {
	if len(scrubbedNFv9Packet) != 190 {
		t.Fatalf("packet should be 190 bytes, got %d", len(scrubbedNFv9Packet))
	}

	templates := netflow.CreateTemplateSystem()
	buf := bytes.NewBuffer(scrubbedNFv9Packet)
	var nfv9 netflow.NFv9Packet
	var ipfix netflow.IPFIXPacket

	err := netflow.DecodeMessageVersion(buf, templates, &nfv9, &ipfix)
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	if !strings.Contains(err.Error(), "unexpected EOF") {
		t.Fatalf("expected 'unexpected EOF' error, got: %v", err)
	}
	t.Logf("Reproduced: %v", err)
}

// TestNFv9CountFieldBug_Manual walks the packet to show where parsing fails.
func TestNFv9CountFieldBug_Manual(t *testing.T) {
	buf := bytes.NewBuffer(scrubbedNFv9Packet)

	var version, count uint16
	var sysUptime, unixSec, seqNum, srcId uint32
	readUint16(buf, &version)
	readUint16(buf, &count)
	readUint32(buf, &sysUptime)
	readUint32(buf, &unixSec)
	readUint32(buf, &seqNum)
	readUint32(buf, &srcId)

	t.Logf("NFv9 Header: version=%d count=%d srcId=%d", version, count, srcId)
	t.Logf("Remaining after header: %d bytes", buf.Len())

	for i := 0; i < int(count) && buf.Len() > 0; i++ {
		if buf.Len() < 4 {
			t.Logf("FlowSet[%d]: only %d byte(s) remaining, need 4 for header — THIS TRIGGERS THE BUG", i, buf.Len())
			break
		}
		var fsId, fsLen uint16
		readUint16(buf, &fsId)
		readUint16(buf, &fsLen)

		payloadLen := int(fsLen) - 4
		t.Logf("FlowSet[%d]: Id=%d Length=%d (payload=%d), remaining=%d",
			i, fsId, fsLen, payloadLen, buf.Len())

		if payloadLen < 0 {
			t.Fatalf("  negative payload length")
		}
		buf.Next(payloadLen)
		t.Logf("  after consume: %d bytes remaining", buf.Len())
	}
}

// TestReproduceFlowSetHeaderEOF triggers the same EOF error with minimal synthetic packets.
func TestReproduceFlowSetHeaderEOF(t *testing.T) {
	templates := netflow.CreateTemplateSystem()

	tests := []struct {
		name       string
		packet     []byte
		wantSubstr string
	}{
		{
			name: "NFv9_NoTrailingBytes_NoError",
			packet: []byte{
				0x00, 0x09, // version = 9
				0x00, 0x01, // count = 1
				0x00, 0x00, 0x00, 0x00, // system uptime
				0x00, 0x00, 0x00, 0x00, // unix seconds
				0x00, 0x00, 0x00, 0x00, // sequence number
				0x00, 0x00, 0x00, 0x00, // source id
			},
			wantSubstr: "",
		},
		{
			name: "NFv9_1TrailingByte",
			packet: []byte{
				0x00, 0x09, 0x00, 0x01,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, // 1 trailing byte
			},
			wantSubstr: "unexpected EOF",
		},
		{
			name: "NFv9_3TrailingBytes",
			packet: []byte{
				0x00, 0x09, 0x00, 0x01,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, // 3 trailing bytes
			},
			wantSubstr: "unexpected EOF",
		},
		{
			name: "IPFIX_2TrailingBytes",
			packet: []byte{
				0x00, 0x0A, // version = 10
				0x00, 0x12, // length = 18 (16 header + 2 trailing)
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, // 2 trailing bytes
			},
			wantSubstr: "unexpected EOF",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := bytes.NewBuffer(tt.packet)
			var nfv9 netflow.NFv9Packet
			var ipfix netflow.IPFIXPacket
			err := netflow.DecodeMessageVersion(buf, templates, &nfv9, &ipfix)

			if tt.wantSubstr == "" {
				if err != nil {
					t.Errorf("unexpected error: %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.wantSubstr)
				} else if !strings.Contains(err.Error(), tt.wantSubstr) {
					t.Errorf("expected error containing %q, got: %v", tt.wantSubstr, err)
				} else {
					t.Logf("Got expected error: %v", err)
				}
			}
		})
	}
}

func readUint32(buf *bytes.Buffer, v *uint32) {
	b := buf.Next(4)
	*v = uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func readUint16(buf *bytes.Buffer, v *uint16) {
	b := buf.Next(2)
	*v = uint16(b[0])<<8 | uint16(b[1])
}
