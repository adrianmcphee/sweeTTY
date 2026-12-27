// Package loot owns the fixed photos and text shared by the backup pages
// and the dashboard. Only the embedded catalog can select an image.
package loot

import (
	"bytes"
	"embed"
	"image/jpeg"
)

//go:embed jt*.jpg
var portraits embed.FS

// Prepare each web copy once. Keep the originals for shell file transfers.
// The self-contained HTML and the corresponding cast frame stay under 80 KiB.
func webPhoto(name string) []byte {
	data, err := portraits.ReadFile(name)
	if err != nil {
		panic(err)
	}
	const limit = 54 << 10
	if len(data) <= limit {
		return data
	}
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	for _, q := range []int{56, 38, 26, 18, 12} {
		out.Reset()
		if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: q}); err != nil {
			panic(err)
		}
		if out.Len() <= limit {
			return bytes.Clone(out.Bytes())
		}
	}
	panic("embedded backup portrait exceeds web budget: " + name)
}
