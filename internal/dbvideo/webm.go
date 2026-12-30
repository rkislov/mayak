package dbvideo

import (
	"bytes"
	"encoding/binary"
	"math"
	"time"
)

const (
	width  = 1280
	height = 800
	fps    = 8
	step   = time.Second / fps
	millis = int(step / time.Millisecond)
)

// FFmpeg supplies VP8 packets in IVF. The small WebM subset here has one
// video track, no lacing and one SimpleBlock per Cluster. Every encrypted
// chunk therefore corresponds to a complete cluster. Keyframes supply cues.
func uintBytes(v int) []byte {
	b := bytes.TrimLeft(binary.BigEndian.AppendUint64(nil, uint64(v)), "\x00")
	if len(b) == 0 {
		return []byte{0}
	}
	return b
}

// EBML sizes include a leading width bit. The all-ones value is reserved
// for unknown length. All exported elements have a definite size.
func sizeBytes(n int) []byte {
	for width := 1; ; width++ {
		marker := uint64(1) << (7 * width)
		if uint64(n) < marker-1 {
			return binary.BigEndian.AppendUint64(nil, marker|uint64(n))[8-width:]
		}
	}
}

func element(id int, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n+12)
	b = append(b, uintBytes(id)...)
	b = append(b, sizeBytes(n)...)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func number(id, n int) []byte { return element(id, uintBytes(n)) }

func cluster(index int, data []byte, key bool) []byte {
	flags := byte(0)
	if key {
		flags = 0x80
	}
	return element(0x1f43b675, number(0xe7, index*millis),
		element(0xa3, []byte{0x81, 0, 0, flags}, data))
}

type chunk struct {
	start, size int
	key         bool
}

func seekHead(info, tracks, cues int) []byte {
	// Fixed-width positions keep SeekHead's size independent of offsets.
	seek := func(id, pos int) []byte {
		return element(0x4dbb, element(0x53ab, uintBytes(id)),
			element(0x53ac, binary.BigEndian.AppendUint64(nil, uint64(pos))))
	}
	return element(0x114d9b74, seek(0x1549a966, info), seek(0x1654ae6b, tracks), seek(0x1c53bb6b, cues))
}

// Rebuild the public WebM prefix and keyframe index from authenticated
// metadata on each export. Positions are relative to the Segment payload.
func webm(chunks []chunk, dataSize int) (header, cues []byte) {
	ebml := element(0x1a45dfa3, number(0x4286, 1), number(0x42f7, 1), number(0x42f2, 4),
		number(0x42f3, 8), element(0x4282, []byte("webm")), number(0x4287, 2), number(0x4285, 2))
	duration := math.Float64bits(float64(len(chunks) * millis))
	info := element(0x1549a966, number(0x2ad7b1, 1_000_000),
		element(0x4489, binary.BigEndian.AppendUint64(nil, duration)),
		element(0x4d80, []byte("Mayak")), element(0x5741, []byte("Mayak")))
	video := element(0xe0, number(0xb0, width), number(0xba, height))
	track := element(0xae, number(0xd7, 1), number(0x73c5, 1), number(0x83, 1),
		element(0x86, []byte("V_VP8")), number(0x23e383, int(step)), video)
	tracks := element(0x1654ae6b, track)
	infoAt := len(seekHead(0, 0, 0))
	tracksAt := infoAt + len(info)
	clustersAt := tracksAt + len(tracks)
	cuesAt := clustersAt + dataSize
	var points []byte
	for i, c := range chunks {
		if !c.key {
			continue
		}
		position := element(0xb7, number(0xf7, 1), number(0xf1, clustersAt+c.start))
		points = append(points, element(0xbb, number(0xb3, i*millis), position)...)
	}
	cues = element(0x1c53bb6b, points)
	header = append(ebml, uintBytes(0x18538067)...)
	header = append(header, sizeBytes(cuesAt+len(cues))...)
	header = append(header, seekHead(infoAt, tracksAt, cuesAt)...)
	header = append(header, info...)
	header = append(header, tracks...)
	return header, cues
}
