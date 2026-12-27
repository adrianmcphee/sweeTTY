// Package loot shares an embedded portrait between the shell and HTTP baits.
package loot

import (
	_ "embed"
	"encoding/base64"
)

//go:embed jt3.jpg
var portrait []byte

// PortraitURI lets a browser show the photo without a second request.
func PortraitURI() string {
	return "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(portrait)
}
