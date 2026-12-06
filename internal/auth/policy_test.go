package auth

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCheckPassword(t *testing.T) {
	const email = "jane.smith@example.com"

	testCases := []struct {
		name string
		// chosen is the password somebody wants to set.
		chosen string
		email  string
		want   PasswordProblem
	}{
		{name: "three random words", chosen: "coffee train fish", want: PasswordAcceptable},
		{name: "exactly 12 characters", chosen: "walltinshirt", want: PasswordAcceptable},
		{name: "exactly 128 characters", chosen: strings.Repeat("walltinshirt-9x8", 8), want: PasswordAcceptable},
		{name: "only small letters", chosen: "walltinshirtcoffeetrain", want: PasswordAcceptable},
		{name: "only numbers that are not a pattern", chosen: "582039471665", want: PasswordAcceptable},
		{name: "letters with accents", chosen: "café crème brûlée", want: PasswordAcceptable},
		{name: "another alphabet", chosen: "кофе поезд рыба", want: PasswordAcceptable},
		{name: "12 accented letters, which are 24 bytes", chosen: "éèêëàâäôöùûü", want: PasswordAcceptable},

		{name: "nothing", chosen: "", want: PasswordTooShort},
		{name: "11 characters", chosen: "walltinshir", want: PasswordTooShort},
		{name: "11 accented letters, which are 22 bytes", chosen: "éèêëàâäôöùû", want: PasswordTooShort},
		{name: "129 characters", chosen: strings.Repeat("walltinshirt-9x8", 8) + "!", want: PasswordTooLong},
		{name: "a short common password is too short first", chosen: "password", want: PasswordTooShort},

		{name: "a common password", chosen: "password1234", want: PasswordTooCommon},
		{name: "a common password in capitals", chosen: "PassWord1234", want: PasswordTooCommon},
		{name: "a common password with spaces in it", chosen: "Correct Horse Battery Staple", want: PasswordTooCommon},
		{name: "a keyboard pattern", chosen: "qwertyuiop12", want: PasswordTooCommon},
		{name: "a run of numbers", chosen: "123456789012", want: PasswordTooCommon},
		{name: "one character repeated", chosen: strings.Repeat("z", 12), want: PasswordTooCommon},
		{name: "one character repeated in both cases", chosen: strings.Repeat("zZ", 10), want: PasswordTooCommon},
		{name: "one accented character repeated", chosen: strings.Repeat("é", 20), want: PasswordTooCommon},
		{name: "a common password with one more character", chosen: "password1234x", want: PasswordAcceptable},

		{name: "the first name in the email address", chosen: "jane-loves-trains", want: PasswordNamesAccount},
		{name: "the second name in the email address", chosen: "the smith family", want: PasswordNamesAccount},
		{name: "a name from the email address in capitals", chosen: "SMITH and sons 44", want: PasswordNamesAccount},
		{name: "an email address typed in capitals", chosen: "jane-loves-trains", email: "JANE@example.com", want: PasswordNamesAccount},
		{name: "the whole email address", chosen: "jane.smith@example.com", want: PasswordNamesAccount},
		{name: "names split by other marks", chosen: "trains for alex", email: "alex_jones+work-1@example.com", want: PasswordNamesAccount},
		{name: "the name of the service", chosen: "my cpms login 77", want: PasswordNamesAccount},
		{name: "the name of the service in capitals", chosen: "WebHook manager!", want: PasswordNamesAccount},
		{name: "a name of three letters is not looked for", chosen: "bobsleigh racing", email: "bob@example.com", want: PasswordAcceptable},
		// The names in these addresses are too short to be looked for one by one.
		{name: "an address of short names, as the password", chosen: "bob@example.com", email: "bob@example.com", want: PasswordNamesAccount},
		{name: "that address in other capitals", chosen: "BOB@Example.com", email: "bob@example.com", want: PasswordNamesAccount},
		{name: "that address inside a longer password", chosen: "it is ian.lee@example.com!", email: "Ian.Lee@example.com", want: PasswordNamesAccount},
		{name: "somebody else's address", chosen: "amy@example.com", email: "bob@example.com", want: PasswordAcceptable},
		{name: "the host name is not looked for", chosen: "an example of fish", want: PasswordAcceptable},
		{name: "no email address", chosen: "coffee train fish", email: "none", want: PasswordAcceptable},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			address := testCase.email
			switch address {
			case "":
				address = email
			case "none":
				address = ""
			}

			if got := CheckPassword(testCase.chosen, address); got != testCase.want {
				t.Errorf("CheckPassword(%q) = %d, want %d", testCase.chosen, got, testCase.want)
			}
		})
	}
}

// A rule about which characters a password has would refuse some of these. Length is the
// only thing asked of a password that is not easy to guess.
func TestCheckPasswordHasNoRulesAboutWhichCharacters(t *testing.T) {
	for _, password := range []string{
		"alllowercaseletters",
		"ALLCAPITALLETTERSHERE",
		"nodigitsorsymbols here",
		"582039471665",
		"!?!?--..,,;;::",
		"            x",
	} {
		if got := CheckPassword(password, "someone@example.com"); got != PasswordAcceptable {
			t.Errorf("CheckPassword(%q) = %d, want it accepted", password, got)
		}
	}
}

// An entry that could never be chosen, or would never match, would make the list look
// longer than it is.
func TestCommonPasswordListHoldsOnlyPasswordsThatCouldBeChosen(t *testing.T) {
	if len(commonPasswords) < 90 {
		t.Fatalf("the list has %d passwords, want the 90 or more it was written with", len(commonPasswords))
	}
	if lines := strings.Count(commonPasswordList, "\n"); lines != len(commonPasswords) {
		t.Errorf("the file has %d lines and the list %d passwords, so a line is empty or repeated", lines, len(commonPasswords))
	}

	for password := range commonPasswords {
		if length := utf8.RuneCountInString(password); length < MinPasswordLength || length > MaxPasswordLength {
			t.Errorf("%q has %d characters, so it is refused for its length before the list is looked at", password, length)
		}
		if password != strings.ToLower(password) || password != strings.TrimSpace(password) {
			t.Errorf("%q is not in lower case with no space around it, so nothing typed can match it", password)
		}
		if got := CheckPassword(password, ""); got != PasswordTooCommon {
			t.Errorf("CheckPassword(%q) = %d, want it refused as common", password, got)
		}
	}
}

func TestReadCommonPasswordsSkipsEmptyLines(t *testing.T) {
	got := readCommonPasswords("first password\r\n\nsecond password\n\n")

	if len(got) != 2 || !got["first password"] || !got["second password"] {
		t.Errorf("read %v, want the two passwords and nothing else", got)
	}
}

func TestEmailNames(t *testing.T) {
	testCases := map[string][]string{
		"jane.smith@example.com":        {"jane.smith@example.com", "jane", "smith"},
		"Jane.SMITH@example.com":        {"jane.smith@example.com", "jane", "smith"},
		"alex_jones+work-1@example.com": {"alex_jones+work-1@example.com", "alex", "jones", "work"},
		"member@example.com":            {"member@example.com", "member"},
		"bob@example.com":               {"bob@example.com"},
		"j.d@example.com":               {"j.d@example.com"},
		"":                              nil,
		"no-at-sign":                    {"no-at-sign", "sign"},
	}

	for email, want := range testCases {
		got := emailNames(email)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("emailNames(%q) = %v, want %v", email, got, want)
		}
	}
}
