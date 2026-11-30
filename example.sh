#!/bin/bash

wsm="./reals2tinylut2zeek.wasm"

sep=','
lut='0.333,0.599,0.634,3.776,42.195'

run_wasi() {
	cat /dev/stdin |
		wasmtime \
			run \
			--env ENV_LUT_SEP="${sep}" \
			--env ENV_LUT_REALS="${lut}" \
			"${wsm}"
}

input1() {
	(
		echo 00
		echo 01
		echo 02
		echo 03
		echo 04
		echo 01
		echo 03
	) |
		xxd -r -ps
}

echo printing indices...
input1 | run_wasi | zstdcat | od -t d1 -An
echo

echo printing raw...
input1 | run_wasi | xxd
echo

echo size of reals
input1 | run_wasi | tail --bytes=+5 | head --bytes=4 | od -t d4 -An
echo

echo reals
input1 | run_wasi | tail --bytes=+9 | head --bytes=20 | od -t f4 -An
echo
