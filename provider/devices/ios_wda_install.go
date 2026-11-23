package devices

import (
	"archive/zip"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Keep the workaround limited to the observed WDA resource-seal failure on macOS.
func nativeWDAFallbackEligible(hostOS, appPath string, err error) bool {
	return hostOS == "darwin" && filepath.Base(appPath) == "WebDriverAgent.ipa" &&
		err != nil && strings.Contains(err.Error(), "0xe8008017")
}

func installWDANatively(ipaPath, udid string) error {
	// Reject paths and links that could escape the private extraction directory.
	archive, err := zip.OpenReader(ipaPath)
	if err != nil {
		return err
	}
	for _, entry := range archive.File {
		if !filepath.IsLocal(entry.Name) || entry.Mode()&os.ModeSymlink != 0 {
			archive.Close()
			return fmt.Errorf("unsafe WDA archive entry %q", entry.Name)
		}
	}
	archive.Close()

	dir, err := os.MkdirTemp("", "gads-wda-native-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if output, err := exec.CommandContext(ctx, "/usr/bin/ditto", "-x", "-k", ipaPath, dir).CombinedOutput(); err != nil {
		return fmt.Errorf("extract WDA: %w: %s", err, output)
	}
	apps, err := filepath.Glob(filepath.Join(dir, "Payload", "*.app"))
	if err != nil || len(apps) != 1 {
		return fmt.Errorf("WDA archive must contain exactly one Payload app")
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", apps[0]).CombinedOutput(); err != nil {
		return fmt.Errorf("verify WDA signature: %w: %s", err, output)
	}
	if output, err := exec.CommandContext(ctx, "/usr/bin/xcrun", "devicectl", "device", "install", "app", "--device", udid, apps[0]).CombinedOutput(); err != nil {
		return fmt.Errorf("devicectl: %w: %s", err, output)
	}
	return nil
}
