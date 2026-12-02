//go:build !arkfile_cgo_sanitizers

package auth

/*
#cgo CFLAGS: -Wall -Wextra -Werror=implicit-function-declaration -Werror=format-security -fstack-protector-strong -I${SRCDIR}/../vendor_c/stef/libopaque/src -I${SRCDIR}/../vendor_c/stef/liboprf/src -I${SRCDIR}/../vendor_c/jedisct1/libsodium/src/libsodium/include
#cgo LDFLAGS: -L${SRCDIR}/../vendor_c/stef/libopaque/src -L${SRCDIR}/../vendor_c/stef/liboprf/src -lopaque -loprf ${SRCDIR}/../vendor_c/jedisct1/libsodium/src/libsodium/.libs/libsodium.a
*/
import "C"
