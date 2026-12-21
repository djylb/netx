package netutil

import (
	"errors"
	"net"
)

var errNoConn = errors.New("netx: dialer returned no connection")

// DialResult transfers a successful dial's connection to its caller. Failed
// dials retain no connection: a connection returned with an error is closed,
// and a nil connection (including a typed nil pointer) cannot be a success.
func DialResult(c net.Conn, err error) (net.Conn, error) {
	if IsNilPointer(c) {
		c = nil
	}
	if err != nil {
		if c != nil {
			_ = c.Close()
		}
		return nil, err
	}
	if c == nil {
		return nil, errNoConn
	}
	return c, nil
}

// DialFailed reports whether a dial result is unusable: an error, or no
// connection (including a typed nil). Callers return DialError(c, err)
// when it does.
func DialFailed(c net.Conn, err error) bool {
	return err != nil || c == nil || IsNilPointer(c)
}

// DialError closes a partial connection of a failed dial and returns the
// error to report: err, or errNoConn when the dialer returned none.
func DialError(c net.Conn, err error) error {
	_, err = DialResult(c, err)
	return err
}
