package dashboard

// The QR code of the TOTP enrollment (phase E): the operator scans it with
// the authenticator app instead of typing the Base32 secret. The code is
// rendered server-side as an SVG — no script, no external resource, no
// client-side library (the CSP stays exactly as it is). The colours come
// from the stylesheet tokens (--qr-fg on --qr-bg), never from here: a
// scanner needs the contrast in every theme.
import (
	"fmt"
	"html/template"
	"strconv"
	"strings"

	"rsc.io/qr"
)

// qrQuietZone is the quiet zone around the code in modules (the norm is
// four; the scanners expect it).
const qrQuietZone = 4

// totpQRSVG renders the otpauth:// URI as an SVG QR code. The result is
// markup (a path of the dark modules), never a data URI and never a
// foreign resource.
func totpQRSVG(uri string) (template.HTML, error) {
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return "", fmt.Errorf("qr: %w", err)
	}
	n := code.Size
	var b strings.Builder
	b.WriteString(`<svg class="totp-qr" xmlns="http://www.w3.org/2000/svg" role="img"`)
	b.WriteString(` aria-label="QR-Code für die Authenticator-App"`)
	b.WriteString(` viewBox="0 0 `)
	b.WriteString(strconv.Itoa(n + 2*qrQuietZone))
	b.WriteString(` `)
	b.WriteString(strconv.Itoa(n + 2*qrQuietZone))
	b.WriteString(`">`)
	b.WriteString(`<path class="m" d="`)
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if !code.Black(x, y) {
				continue
			}
			b.WriteString("M")
			b.WriteString(strconv.Itoa(x + qrQuietZone))
			b.WriteString(" ")
			b.WriteString(strconv.Itoa(y + qrQuietZone))
			b.WriteString("h1v1h-1z")
		}
	}
	b.WriteString(`"></path></svg>`)
	return template.HTML(b.String()), nil
}
