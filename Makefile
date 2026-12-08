OUT_DIR ?= out

.PHONY: all build test test-asm mollusk clean

all: build

build:
	python3 build.py -o $(OUT_DIR) --versions 0,1,2,3

clean:
	rm -rf $(OUT_DIR)
