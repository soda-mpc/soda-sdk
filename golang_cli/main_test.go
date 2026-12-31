package main

import (
	"encoding/hex"
	"testing"
)

func TestStringToBlock(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantHex string
		wantErr bool
	}{
		{name: "zero", input: "0", wantHex: "00000000000000000000000000000000"},
		{name: "one", input: "1", wantHex: "00000000000000000000000000000001"},
		{name: "maximum", input: "340282366920938463463374607431768211455", wantHex: "ffffffffffffffffffffffffffffffff"},
		{name: "negative one", input: "-1", wantErr: true},
		{name: "negative maximum", input: "-340282366920938463463374607431768211455", wantErr: true},
		{name: "overflow", input: "340282366920938463463374607431768211456", wantErr: true},
		{name: "invalid number", input: "hello", wantErr: true},
		{name: "empty", input: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := stringToBlock(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("stringToBlock(%q) = %x; want an error", tt.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("stringToBlock(%q): %v", tt.input, err)
			}
			if gotHex := hex.EncodeToString(got); gotHex != tt.wantHex {
				t.Errorf("stringToBlock(%q) = %s; want %s", tt.input, gotHex, tt.wantHex)
			}
		})
	}
}
