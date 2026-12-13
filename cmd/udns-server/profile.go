package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/patrickbrandao/udns-server/internal/config"
)

// The image of a version has the same binary as a host installation (D-0027), so the binary
// learns where it runs from a file that only the image has (D-0053). It is not an environment
// variable, which would win over the configuration file, and nothing of the environment or of the
// command line changes its path.
//
// The file is in the root folder: only root writes there, on a host and in the image, and a volume
// mounted on /etc, /data or another folder does not hide it. The Dockerfile writes it, with this
// text.
const (
	imageMarkerPath = "/.udns-server-image"
	imageMarkerText = "container\n"
)

// readProfile returns the profile whose defaults apply: the one of the image when the file marker
// is there, and the one of a host when it does not exist. Anything else is an error: the other
// profile would change the ports and the data folder without a word.
func readProfile(marker string) (config.Profile, error) {
	fail := func(reason any) (config.Profile, error) {
		return 0, fmt.Errorf("cannot tell whether this is the Docker image: %v; only the image has the file %s, "+
			"as it was built: remove it from a host, and do not change it in a container", reason, marker)
	}
	info, err := os.Lstat(marker)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return config.ProfileHost, nil
	case err != nil:
		return fail(err)
	case !info.Mode().IsRegular():
		// Not opened: the open of a named pipe would wait for a writer.
		return fail(marker + " is not a regular file")
	}
	f, err := os.Open(marker) //nolint:gosec // G304: imageMarkerPath; only the tests have another path
	if err != nil {
		return fail(err)
	}
	defer func() { _ = f.Close() }()
	text, err := io.ReadAll(io.LimitReader(f, int64(len(imageMarkerText))+1))
	if err != nil {
		return fail(err)
	}
	if string(text) != imageMarkerText {
		return fail(marker + " has an unexpected content")
	}
	return config.ProfileContainer, nil
}
