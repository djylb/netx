package addrclass

import (
	"bufio"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestCanonicalVectors checks CanonicalPrefix and CanonicalAddr against
// testdata/canonical.txt. The vectors are plain text, described in the file,
// so that another implementation of the same rule can check itself against
// them and the two cannot drift apart.
func TestCanonicalVectors(t *testing.T) {
	f, err := os.Open("testdata/canonical.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch {
		case fields[0] == "prefix" && len(fields) == 3:
			want := netip.MustParsePrefix(fields[2])
			if got := CanonicalPrefix(netip.MustParsePrefix(fields[1])); got != want {
				t.Errorf("line %d: CanonicalPrefix(%s) = %v, want %v", line, fields[1], got, want)
			}
		case fields[0] == "addr" && len(fields) == 3:
			want := netip.MustParseAddr(fields[2])
			if got := CanonicalAddr(netip.MustParseAddr(fields[1])); got != want {
				t.Errorf("line %d: CanonicalAddr(%s) = %v, want %v", line, fields[1], got, want)
			}
		case fields[0] == "contains" && len(fields) == 4:
			want, err := strconv.ParseBool(fields[3])
			if err != nil {
				t.Fatalf("line %d: %v", line, err)
			}
			p, a := netip.MustParsePrefix(fields[1]), netip.MustParseAddr(fields[2])
			if got := Contains([]netip.Prefix{p}, a); got != want {
				t.Errorf("line %d: Contains([%s], %s) = %v, want %v", line, p, a, got, want)
			}
		default:
			t.Fatalf("line %d: malformed vector %q", line, sc.Text())
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalZero(t *testing.T) {
	if got := CanonicalPrefix(netip.Prefix{}); got.IsValid() {
		t.Errorf("CanonicalPrefix(zero) = %v", got)
	}
	if got := CanonicalAddr(netip.Addr{}); got.IsValid() {
		t.Errorf("CanonicalAddr(zero) = %v", got)
	}
}
