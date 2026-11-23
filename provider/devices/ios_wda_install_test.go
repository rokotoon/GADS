package devices

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeWDAFallbackScope(t *testing.T) {
	sealError := errors.New("ApplicationVerificationFailed: 0xe8008017")
	for _, tc := range []struct {
		name, host, path string
		err              error
		want             bool
	}{
		{"observed failure", "darwin", "/provider/WebDriverAgent.ipa", sealError, true},
		{"other platform", "linux", "/provider/WebDriverAgent.ipa", sealError, false},
		{"uploaded app", "darwin", "/provider/MyApp.ipa", sealError, false},
		{"other signing failure", "darwin", "/provider/WebDriverAgent.ipa", errors.New("0xe8008015"), false},
		{"success", "darwin", "/provider/WebDriverAgent.ipa", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := nativeWDAFallbackEligible(tc.host, tc.path, tc.err); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNativeWDARejectsUnsafeArchive(t *testing.T) {
	for _, name := range []string{"../outside", "/tmp/outside", "Payload/escape"} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "WebDriverAgent.ipa")
			f, err := os.Create(p)
			if err != nil {
				t.Fatal(err)
			}
			z := zip.NewWriter(f)
			h := &zip.FileHeader{Name: name}
			if name == "Payload/escape" {
				h.SetMode(os.ModeSymlink | 0777)
			}
			w, err := z.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.Write([]byte("/tmp/outside")); err != nil {
				t.Fatal(err)
			}
			if err = z.Close(); err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			if err = installWDANatively(p, "unused"); err == nil {
				t.Fatal("unsafe archive was accepted")
			}
		})
	}
}
