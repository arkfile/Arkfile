//go:build arkfile_cgo_sanitizers

package auth

/*
#cgo CFLAGS: -Wall -Wextra -Werror=implicit-function-declaration -Werror=format-security
*/
import "C"
