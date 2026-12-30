package fanclub

import (
	"bytes"
	"encoding/base64"
	"html"
	"image/jpeg"
	"regexp"
	"strings"
	"testing"
)

func TestInnPictures(t *testing.T) {
	var b Board
	q := Request{Method: "GET", Cookie: inviteReader(t, &b), IP: "192.0.2.1"}
	const prefix = "data:image/jpeg;base64,"
	rx := regexp.MustCompile(`<img [^>]*src=['"]([^'"]+)['"]`)
	for _, tc := range []struct {
		path    string
		preview bool
		n       int
	}{
		{"/forum/", false, 6}, {"/forum/?exclusive", false, 6}, {"/forum/?topic=first", false, 6}, {"/forum/?members", true, 3}, {"/forum/?pass", true, 4}, {"/forum/?exclusive", true, 4},
	} {
		q.Target, q.Preview = tc.path, tc.preview
		got := b.Handle(q)
		pics := rx.FindAllStringSubmatch(got.Body, -1)
		t.Log(tc.path, tc.preview, len(got.Body))
		if got.Code != 200 || len(pics) != tc.n || strings.Contains(got.Body, "?photo=") || len(got.Body) > 80<<10 {
			t.Errorf("%s returned %d pictures and %d bytes", tc.path, len(pics), len(got.Body))
		}
		for _, pic := range pics {
			src := html.UnescapeString(pic[1])
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(src, prefix))
			if !strings.HasPrefix(src, prefix) || err != nil {
				t.Fatal("invalid inline JPEG")
			}
			img, err := jpeg.Decode(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if img.Bounds().Dx() > 136 && (!tc.preview || !strings.HasSuffix(q.Target, "?exclusive")) {
				t.Fatal("exclusive leaked")
			}
		}
	}
}
