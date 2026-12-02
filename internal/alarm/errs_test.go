// SPDX-License-Identifier: AGPL-3.0-only

package alarm

import "errors"

func errorsAs(err error, target any) bool { return errors.As(err, target) }
