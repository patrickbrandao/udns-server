package log

// The queues charge each record the memory the Go allocator hands out for it, not the
// sum of its lengths: the allocator rounds every block up to a size class, or to whole
// pages above 32 KiB, and a block that holds pointers and is larger than 512 bytes also
// has a header. The sizes below are those of Go 1.27 (internal/runtime/gc/sizeclasses.go
// and runtime.roundupsize); a test checks them against the allocator in use.
const (
	// maxSmallAlloc is the largest block served by a size class.
	maxSmallAlloc = 32 << 10
	// allocPage is the unit of larger blocks.
	allocPage = 8 << 10
	// mallocHeader is the header of a block that holds pointers and is larger than
	// minSizeForMallocHeader.
	mallocHeader           = 8
	minSizeForMallocHeader = 512
	// tinyAlloc is the size below which a block without pointers, such as the bytes of a
	// short string, shares a block of tinyAlloc bytes with the next small allocations.
	tinyAlloc = 16
)

// sizeClasses are the size classes of the allocator, in bytes.
var sizeClasses = [...]uint16{
	8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 288, 320,
	352, 384, 416, 448, 480, 512, 576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536,
	1792, 2048, 2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144, 6528, 6784, 6912, 8192,
	9472, 9728, 10240, 10880, 12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576,
	27264, 28672, 32768,
}

// classBySize maps a size, in units of classStep bytes rounded up, to its size class, so
// that allocSize costs one lookup.
const classStep = 8

var classBySize = func() (t [maxSmallAlloc/classStep + 1]uint16) {
	c := 0
	for i := range t {
		for int(sizeClasses[c]) < i*classStep {
			c++
		}
		t[i] = sizeClasses[c]
	}
	return t
}()

// allocSize returns the bytes the allocator takes for a block of n bytes: its size
// class, header included, or whole pages above 32 KiB. pointers tells whether the block
// holds pointers. Every size class is a multiple of classStep, so the lookup by units of
// classStep is exact.
func allocSize(n int, pointers bool) int64 {
	if n <= 0 {
		return 0
	}
	if n <= maxSmallAlloc-mallocHeader {
		if pointers && n > minSizeForMallocHeader {
			n += mallocHeader
		}
		return int64(classBySize[(n+classStep-1)/classStep])
	}
	return int64((n + allocPage - 1) &^ (allocPage - 1))
}

// stringSize is the memory charged for the bytes of a message or a string value of n
// bytes: the block the allocator hands out for it. A string shorter than tinyAlloc bytes
// shares a block of tinyAlloc bytes with other small allocations, and may keep the whole
// block: it is charged the block. A string that is part of a larger block, such as a
// slice of a message, keeps that whole block; the logger cannot see it, so a caller
// copies such a string before logging it when the block is large.
//
// Keys are charged their length only (keySize): they are names written in the code,
// held by the program, not by the record.
func stringSize(n int) int64 {
	switch {
	case n <= 0:
		return 0
	case n < tinyAlloc:
		return tinyAlloc
	}
	return allocSize(n, false)
}

// keySize is the memory charged for a key of n bytes: see stringSize.
func keySize(n int) int64 { return int64(n) }
