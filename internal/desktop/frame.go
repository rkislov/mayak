// Package desktop converts native 32-bit BGRX primary surfaces to bounded JPEG frames.
package desktop

import (
	"bytes"
	"errors"
	"image"
	"image/jpeg"
)

const MaxPixels = 4096 * 2160

func Encode(data []byte, w, h, stride int) ([]byte, error) {
	if w <= 0 || h <= 0 || w > 8192 || h > 8192 || w*h > MaxPixels || stride < w*4 || stride > 65536 || h > len(data)/stride {
		return nil, errors.New("invalid desktop surface")
	}
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		src := data[y*stride:][:w*4]
		row := dst.Pix[y*dst.Stride:][:w*4]
		for x := 0; x < len(src); x += 4 {
			row[x], row[x+1], row[x+2], row[x+3] = src[x+2], src[x+1], src[x], 255
		}
	}
	var buf bytes.Buffer
	err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: 86})
	return buf.Bytes(), err
}
