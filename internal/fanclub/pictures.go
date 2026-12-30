package fanclub

import (
	"bytes"
	"encoding/base64"
	"html/template"
	"image"
	"image/color"
	"image/jpeg"
	"sync"

	"sweetty/internal/shell/loot"
)

// One document per screen, even for browsers with no cached pictures.
// Only the fixed embedded JPEGs can become data URLs. Build each size
// once, outside the board lock. The full photo links remain gated.
var portraits = sync.OnceValue(func() map[string]template.URL {
	out := make(map[string]template.URL, len(photos))
	for name, file := range photos {
		w := 136
		if name == "exclusive" {
			w = 352
		}
		out[name] = portrait(loot.Photo(file), w)
	}
	return out
})

// Average the source pixels in each output cell to keep small prints sharp.
func portrait(data []byte, width int) template.URL {
	src, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		panic(err)
	}
	size := src.Bounds().Size()
	height := size.Y * width / size.X
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			var r, g, b, n uint32
			for sy := y * size.Y / height; sy < (y+1)*size.Y/height; sy++ {
				for sx := x * size.X / width; sx < (x+1)*size.X/width; sx++ {
					red, green, blue, _ := src.At(sx, sy).RGBA()
					r += red
					g += green
					b += blue
					n++
				}
			}
			dst.SetRGBA(x, y, color.RGBA{R: uint8(r / n >> 8), G: uint8(g / n >> 8), B: uint8(b / n >> 8), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: 76}); err != nil {
		panic(err)
	}
	return template.URL("data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()))
}
