package hook

import "testing"

func TestADriveSpellingMapsToItsDrive(t *testing.T) {
	for in, want := range map[string]string{
		"/c":               "C:/",
		"/c/":              "C:/",
		"/c/Users/x/k.txt": "C:/Users/x/k.txt",
		"/D/a/_temp":       "D:/a/_temp",
		"/c/a/../x":        "C:/a/../x",
	} {
		if got, ok := driveSpelling(in); !ok || got != want {
			t.Errorf("driveSpelling(%q) = %q, %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"/", "/tmp", "/tmp/k.txt", "/dev/stderr", "/cd/k.txt", "//server/share", "/1/k.txt", "/c/../x", "/c/a/../../x"} {
		if got, ok := driveSpelling(in); ok {
			t.Errorf("driveSpelling(%q) = %q, want it refused", in, got)
		}
	}
}
