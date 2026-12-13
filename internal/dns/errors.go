package dns

import "errors"

// Errors of CheckHeader and Message.Unpack. ErrHeader means that the message has no readable header and can
// only be dropped. Every other error matches ErrFormat (errors.Is): the header was read, and
// the message deserves a FORMERR.
var (
	ErrHeader = errors.New("dns: message shorter than its header")
	ErrFormat = errors.New("dns: malformed message")
)

// ErrResponse is the error of CheckHeader for a message that is a response. A server drops it:
// an answer to an answer could go on forever between two servers.
var ErrResponse = errors.New("dns: the message is a response")

// formatError is a reason for a message to be malformed. It is a string constant, so that
// refusing a hostile message allocates nothing.
type formatError string

func (e formatError) Error() string { return "dns: malformed message: " + string(e) }

// Is makes every formatError match ErrFormat.
func (e formatError) Is(target error) bool { return target == ErrFormat }

const (
	errShort       = formatError("it ends before what it declares")
	errTrailing    = formatError("extra bytes after the last record")
	errTooLong     = formatError("longer than 65535 bytes")
	errLabelType   = formatError("unknown label type")
	errPointer     = formatError("compression pointer that does not point back to a name")
	errPointers    = formatError("too many compression pointers in a name")
	errSteps       = formatError("compressed names that take too long to read")
	errNameLen     = formatError("name longer than 255 bytes")
	errQueryCounts = formatError("query with records that only other messages have")
	errQuestions   = formatError("more than one question")
	errRDataFormat = formatError("record data that does not fit its type")
	errOPTPlace    = formatError("OPT record outside the additional section")
	errOPTTwice    = formatError("more than one OPT record")
	errOPTName     = formatError("OPT record whose name is not the root")
	errOPTOptions  = formatError("EDNS options that do not fit the OPT record")
	errTSIGPlace   = formatError("TSIG record that is not the last one")
)

// Errors of ParseName. They say what is wrong without repeating the input, and reach the
// user of the API.
var (
	ErrNameEmpty    = errors.New("the name is empty; the root is written as a single dot")
	ErrNameTooLong  = errors.New("the name is longer than 255 bytes")
	ErrLabelTooLong = errors.New("a part of the name is longer than 63 bytes")
	ErrLabelEmpty   = errors.New("the name has an empty part (two dots in a row, or a dot at the start)")
	ErrNameChar     = errors.New(`the name has a character that must be written as an escape, \DDD in decimal`)
	ErrNameEscape   = errors.New(`the name has an invalid escape; use \DDD, from \000 to \255, or \ and a printable character`)
)

// Errors of ParseType, ParseClass and ParseUnknownData.
var (
	ErrType        = errors.New("unknown record type; a type without a name is written as TYPE and its number")
	ErrClass       = errors.New("unknown class; a class without a name is written as CLASS and its number")
	ErrUnknownData = errors.New(`invalid generic data; use \#, the length in bytes and the bytes in hexadecimal`)
)

// Errors of Builder and AppendRecord.
var (
	// ErrNoSpace means that the item does not fit in what is left of the buffer. Nothing
	// of it was written.
	ErrNoSpace = errors.New("dns: no space left in the message")
	// ErrData means that the data of a record does not fit its type, is compressed or is
	// longer than 65535 bytes.
	ErrData = errors.New("dns: invalid record data")
	// ErrOrder means that the items were not added in the order of the message, or that a
	// second question was added.
	ErrOrder = errors.New("dns: item added out of order")
	// ErrPseudoRecord means that an OPT or TSIG record was added as a common record.
	ErrPseudoRecord = errors.New("dns: OPT and TSIG are not added as common records")
	// ErrOptions means that the EDNS options are malformed or too long.
	ErrOptions = errors.New("dns: invalid EDNS options")
	// ErrRCode means that the response code does not fit the message: above 15 it needs
	// EDNS, and 4095 is the largest one.
	ErrRCode = errors.New("dns: response code does not fit the message")
)
