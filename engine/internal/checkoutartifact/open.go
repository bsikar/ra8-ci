package checkoutartifact

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

var ErrUnsafe = errors.New("unsafe checkout artifact")

// Open reads a regular artifact under root. The descriptor remains confined
// even if an ancestor is replaced between the component checks and Open.
func Open(root *os.Root, name string) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("%w: nil checkout root", ErrUnsafe)
	}
	if !protocol.ValidArtifactPath(name) {
		return nil, fmt.Errorf("%w: invalid artifact path %q", ErrUnsafe, name)
	}
	dir := path.Dir(name)
	if dir != "." {
		parent := ""
		for _, component := range strings.Split(dir, "/") {
			parent = path.Join(parent, component)
			info, err := root.Lstat(filepath.FromSlash(parent))
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				return nil, fmt.Errorf("%w: parent of %q is not a plain directory", ErrUnsafe, name)
			}
		}
	}
	native := filepath.FromSlash(name)
	info, err := root.Lstat(native)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a plain file", ErrUnsafe, name)
	}
	return root.Open(native)
}
