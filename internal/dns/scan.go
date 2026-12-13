package dns

// scanner splits the text of the data of one record into words (RFC 1035, section 5.1).
// Spaces and tabs separate them, and parentheses let the text go over several lines.
//
// A comment is refused instead of ignored: in the text of a single record, a semicolon is
// nearly always part of a value that should be in quotes, as in "v=DMARC1; p=none".
type scanner struct {
	s      string
	pos    int
	parens int  // open ones
	ended  bool // a line ended outside parentheses
}

// word is one word of the text, as it was written: with its escapes, without its quotes.
type word struct {
	text   string
	quoted bool
}

// skip goes to the next word. It returns false when there is none.
func (sc *scanner) skip() (bool, error) {
	for ; sc.pos < len(sc.s); sc.pos++ {
		switch c := sc.s[sc.pos]; c {
		case ' ', '\t':
			continue
		case '\r', '\n':
			sc.ended = sc.ended || sc.parens == 0
			continue
		case ';':
			return false, errComment
		case ')':
			if sc.parens == 0 {
				return false, errParens
			}
			sc.parens--
			continue
		}
		if sc.ended {
			return false, errLines
		}
		if sc.s[sc.pos] != '(' {
			return true, nil
		}
		sc.parens++
	}
	if sc.parens > 0 {
		return false, errParens
	}
	return false, nil
}

// next returns the next word, or false when there is none.
func (sc *scanner) next() (w word, ok bool, err error) {
	if ok, err = sc.skip(); !ok {
		return word{}, false, err
	}
	if sc.s[sc.pos] == '"' {
		w.quoted = true
		w.text, err = sc.quoted()
	} else {
		w.text, err = sc.plain(false)
	}
	return w, err == nil, err
}

// param returns the next word split as the parameters of SVCB are written: key, key=value or
// key="value" (RFC 9460, section 2.1).
func (sc *scanner) param() (key string, value word, ok bool, err error) {
	if ok, err = sc.skip(); !ok {
		return "", word{}, false, err
	}
	if key, err = sc.plain(true); err != nil {
		return "", word{}, false, err
	}
	if sc.pos < len(sc.s) && sc.s[sc.pos] == '=' {
		sc.pos++
		if sc.pos < len(sc.s) && sc.s[sc.pos] == '"' {
			value.quoted = true
			value.text, err = sc.quoted()
		} else {
			value.text, err = sc.plain(false)
		}
	}
	return key, value, err == nil, err
}

// plain reads a word without quotes, up to a delimiter: also the equals sign, in a key.
func (sc *scanner) plain(key bool) (string, error) {
	start := sc.pos
	for ; sc.pos < len(sc.s); sc.pos++ {
		switch c := sc.s[sc.pos]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '(' || c == ')' || c == ';',
			key && c == '=':
			return sc.s[start:sc.pos], nil
		case c == '"':
			return "", errQuotePlace
		case c < ' ' || c == 0x7f:
			return "", errControl
		case c == '\\' && sc.pos+1 < len(sc.s):
			sc.pos++ // what is escaped is checked when the word is decoded
		}
	}
	return sc.s[start:], nil
}

// quoted reads a word in quotes, from the first one.
func (sc *scanner) quoted() (string, error) {
	sc.pos++
	start := sc.pos
	for ; sc.pos < len(sc.s); sc.pos++ {
		switch c := sc.s[sc.pos]; {
		case c == '"':
			text := sc.s[start:sc.pos]
			sc.pos++
			if sc.pos < len(sc.s) {
				switch sc.s[sc.pos] {
				case ' ', '\t', '\r', '\n', '(', ')', ';':
				default:
					return "", errQuotePlace
				}
			}
			return text, nil
		case c < ' ' && c != '\t' || c == 0x7f:
			return "", errControl
		case c == '\\' && sc.pos+1 < len(sc.s):
			sc.pos++
		}
	}
	return "", errQuoteOpen
}

// appendDecoded appends to dst the bytes that the text of a word stands for.
func appendDecoded(dst []byte, text string) ([]byte, error) {
	for i := 0; i < len(text); {
		c := text[i]
		i++
		if c == '\\' {
			var size int
			if c, size = unescape(text[i:]); size == 0 {
				return dst, errEscape
			}
			i += size
		}
		dst = append(dst, c)
	}
	return dst, nil
}

// appendQuoted appends data to dst as a word in quotes.
func appendQuoted[T string | []byte](dst []byte, data T) []byte {
	dst = append(dst, '"')
	for i := range len(data) {
		switch c := data[i]; {
		case c < ' ' || c > '~':
			dst = append(dst, '\\', '0'+c/100, '0'+c/10%10, '0'+c%10)
		case c == '"' || c == '\\':
			dst = append(dst, '\\', c)
		default:
			dst = append(dst, c)
		}
	}
	return append(dst, '"')
}
