package preflight

import "testing"

func TestInfoPlistDirectoryNames(t *testing.T) {
	for _, tc := range []struct {
		dir  string
		want int
	}{
		{"App", 1},
		{"Contest", 1},
		{"Contests", 1},
		{"Latest/Widget", 1},
		{"ExampleBank", 1},
		{"Tests/App", 0},
		{"MyAppTests", 0},
		{"MyAppUITests", 0},
		{"Example", 0},
		{"Examples/Demo", 0},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			root := t.TempDir()
			mustWrite(t, root, tc.dir+"/Info.plist", "<plist/>")
			if got := len(findInfoPlists(root)); got != tc.want {
				t.Errorf("found %d plists, want %d", got, tc.want)
			}
		})
	}
}
