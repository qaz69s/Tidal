package congestion

import (
	"github.com/olicesx/quic-go"
	"github.com/qaz69s/Tidal/internal/congestion/bbr"
	"github.com/qaz69s/Tidal/internal/congestion/brutal"
)

func UseBBR(conn quic.Connection) {
	conn.SetCongestionControl(bbr.NewBbrSender(
		bbr.DefaultClock{},
		bbr.GetInitialPacketSize(conn.RemoteAddr()),
	))
}

func UseBrutal(conn quic.Connection, tx uint64) {
	conn.SetCongestionControl(brutal.NewBrutalSender(tx))
}
