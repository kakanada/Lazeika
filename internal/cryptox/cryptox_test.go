package cryptox

import "testing"

func TestSealOpen(t *testing.T) {
	k := Random(32)
	ct, err := Seal(k, []byte("ad"), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := Open(k, []byte("ad"), ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "hello" {
		t.Fatalf("got %q", pt)
	}
}

func TestKeyRoundtrip(t *testing.T) {
	k := Random(32)
	s := EncodeKey(k)
	got, err := DecodeKey(s)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(k) {
		t.Fatal("mismatch")
	}
}
