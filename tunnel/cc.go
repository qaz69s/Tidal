package tunnel

import (
	"errors"
	"strconv"
	"strings"

	"github.com/olicesx/quic-go"

	"github.com/qaz69s/Tidal/internal/congestion"
)

// checkCC validates a congestion control setting: "" or bbr, cubic, brutal:MBPS.
func checkCC(cc string) error {
	switch {
	case cc == "", cc == "bbr", cc == "cubic":
		return nil
	case strings.HasPrefix(cc, "brutal:"):
		if n, err := strconv.ParseFloat(strings.TrimPrefix(cc, "brutal:"), 64); err == nil && n > 0 {
			return nil
		}
	}
	return errors.New("tidal: cc must be bbr, cubic or brutal:MBPS")
}

// applyCC sets the sending congestion control of a QUIC connection.
// The default is BBR: it paces at the measured bottleneck rate and does not
// treat random loss as congestion, unlike quic-go's built-in Cubic.
func applyCC(c quic.Connection, cc string) {
	switch {
	case cc == "cubic":
	case strings.HasPrefix(cc, "brutal:"):
		mbps, _ := strconv.ParseFloat(strings.TrimPrefix(cc, "brutal:"), 64)
		congestion.UseBrutal(c, uint64(mbps*125000))
	default:
		congestion.UseBBR(c)
	}
}
