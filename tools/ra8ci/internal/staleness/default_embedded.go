//go:build !externalcatalog

// SPDX-License-Identifier: MIT

package staleness

import _ "embed"

//go:embed pins.json
var defaultPinsJSON []byte
