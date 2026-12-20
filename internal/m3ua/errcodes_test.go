package m3ua

import "testing"

func TestErrorCodesRFC4666(t *testing.T) {
	cases := []struct {
		name      string
		got, want uint32
	}{
		{"InvalidStreamID", ErrInvalidStreamID, 0x09},
		{"InvalidRoutingCtx", ErrInvalidRoutingCtx, 0x19},
		{"NoConfiguredAS", ErrNoConfiguredAS, 0x1a},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", c.name, c.got, c.want)
		}
	}
}
