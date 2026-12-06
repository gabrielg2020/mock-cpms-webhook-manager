package auth

import (
	_ "embed"
	"strings"
	"unicode/utf8"
)

// The rules for a password somebody chooses follow NIST SP 800-63B, the NCSC's password
// guidance and OWASP ASVS: length is what counts, any character may be used and none is
// required, and a password that is easy to guess is refused however long it is.
const (
	MinPasswordLength = 12
	// A password is hashed whole, so without a limit a very long one would be a way to
	// make the server work. 128 is more than a passphrase needs.
	MaxPasswordLength = 128

	// A shorter name is found inside too many ordinary words to refuse a password for it.
	minContextWordLength = 4
)

// PasswordProblem is what is wrong with a password somebody wants to set.
type PasswordProblem int

const (
	PasswordAcceptable PasswordProblem = iota
	PasswordTooShort
	PasswordTooLong
	// PasswordTooCommon is a password on the list of common ones, or one character repeated.
	PasswordTooCommon
	// PasswordNamesAccount is a password that contains a name from the account's email
	// address or the name of this service, which are the first things a guesser tries.
	PasswordNamesAccount
)

// One password to a line, in lower case. The list was written by hand and is short. It
// stands in for a published list of leaked passwords, which would replace this file.
//
//go:embed common-passwords.txt
var commonPasswordList string

var commonPasswords = readCommonPasswords(commonPasswordList)

// The words of this service's name that are long enough to count.
var serviceWords = []string{"cpms", "webhook"}

func readCommonPasswords(list string) map[string]bool {
	passwords := make(map[string]bool)
	for line := range strings.Lines(list) {
		if password := strings.TrimRight(line, "\r\n"); password != "" {
			passwords[password] = true
		}
	}
	return passwords
}

// CheckPassword says what is wrong with a new password for the account with this email
// address, or PasswordAcceptable. It is the one place the rules are written down: adding
// a user, resetting a password and changing your own all ask it.
func CheckPassword(password, email string) PasswordProblem {
	// Length is counted in characters, so a letter with an accent counts once.
	length := utf8.RuneCountInString(password)
	if length < MinPasswordLength {
		return PasswordTooShort
	}
	if length > MaxPasswordLength {
		return PasswordTooLong
	}

	// Capitals do not make a common password or a name harder to guess.
	lowered := strings.ToLower(password)
	if commonPasswords[lowered] || isOneCharacterRepeated(lowered) {
		return PasswordTooCommon
	}
	for _, word := range append(emailNames(email), serviceWords...) {
		if strings.Contains(lowered, word) {
			return PasswordNamesAccount
		}
	}
	return PasswordAcceptable
}

func isOneCharacterRepeated(password string) bool {
	first, _ := utf8.DecodeRuneInString(password)
	for _, character := range password {
		if character != first {
			return false
		}
	}
	return true
}

// emailNames returns what a password may not contain because of the account's email
// address, in lower case: the address itself, and the names in the part of it before the
// @. For Jane.Smith@example.com those are jane and smith.
func emailNames(email string) []string {
	email = strings.ToLower(email)
	local, _, _ := strings.Cut(email, "@")
	parts := strings.FieldsFunc(local, func(character rune) bool {
		isLetter := character >= 'a' && character <= 'z'
		isNumber := character >= '0' && character <= '9'
		return !isLetter && !isNumber
	})

	var names []string
	// The whole address counts however short the names in it are.
	if email != "" {
		names = append(names, email)
	}
	for _, part := range parts {
		if len(part) >= minContextWordLength {
			names = append(names, part)
		}
	}
	return names
}
