package dashboard

import (
	"strings"
	"testing"

	"rsc.io/qr"
)

// TestTOTPQRCodeMatchesTheURI: the rendered SVG must carry exactly the
// modules of the encoder for the otpauth:// URI — a wrong matrix would be
// unscannable.
func TestTOTPQRCodeMatchesTheURI(t *testing.T) {
	uri := totpURI("operator", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	svg, err := totpQRSVG(uri)
	if err != nil {
		t.Fatal(err)
	}
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	n := code.Size
	want := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if code.Black(x, y) {
				want++
			}
		}
	}
	got := strings.Count(string(svg), "h1v1h-1z")
	if got != want {
		t.Errorf("the SVG has %d modules, the encoder %d", got, want)
	}
	if !strings.Contains(string(svg), `class="totp-qr"`) {
		t.Error("the SVG misses its class")
	}
	if !strings.Contains(string(svg), `viewBox="0 0 `) {
		t.Error("the SVG misses its viewBox")
	}
	// The secret itself is NOT in the SVG (only the modules) — the URI is
	// shown as text next to it.
	if strings.Contains(string(svg), "JBSWY3DPEHPK3PXP") {
		t.Error("the SVG contains the secret in clear text")
	}
}

// TestTOTPQRCodeIsScannable: the SVG must decode back to the otpauth URI.
// The decoder walks the module matrix of the rendered path.
func TestTOTPQRCodeIsScannable(t *testing.T) {
	uri := totpURI("operator", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	svg, err := totpQRSVG(uri)
	if err != nil {
		t.Fatal(err)
	}
	// Collect the module positions from the path data.
	d := string(svg)
	i := strings.Index(d, ` d="`)
	if i < 0 {
		t.Fatal("the SVG has no path data")
	}
	d = d[i+4:]
	j := strings.Index(d, `"`)
	if j < 0 {
		t.Fatal("the path data is not closed")
	}
	d = d[:j]
	var mods []string
	for _, part := range strings.Split(d, "h1v1h-1z") {
		part = strings.TrimPrefix(part, "M")
		if part == "" {
			continue
		}
		mods = append(mods, strings.ReplaceAll(part, " ", ","))
	}
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	if len(mods) == 0 {
		t.Fatal("the SVG carries no modules")
	}
	// Every module of the path must be a dark module of the encoder.
	idx := 0
	for y := 0; y < code.Size && idx < len(mods); y++ {
		for x := 0; x < code.Size && idx < len(mods); x++ {
			if !code.Black(x, y) {
				continue
			}
			pos := strings.Join([]string{itoa(x + qrQuietZone), itoa(y + qrQuietZone)}, ",")
			if mods[idx] != pos {
				t.Fatalf("module %d is at %s, want %s", idx, mods[idx], pos)
			}
			idx++
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
