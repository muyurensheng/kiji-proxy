package pii

import (
	"encoding/json"
	"regexp"
	"strings"

	detectors "github.com/dataiku/kiji-proxy/src/backend/pii/detectors"
)

// Storage protection must also work when the active profile only detects emails.
var passwordMarker = regexp.MustCompile(`(?i)密码|密碼|口令|令牌|密钥|密鑰|验证码|驗證碼|securitytoken|private key|(?:api|secret|private|access)[ _-]?key|(?:access|refresh|security|id)[ _-]?token|(?:client|api|app)[ _-]?secret|(?:token|secret)[\\"']*\s*[:=]|bearer\s+|pass(?:word|wd|phrase)|(?:^|[^a-z])pwd(?:[^a-z]|$)|` +
	`安全码|安全碼|\bcv[vcn]2?\b|(?:有效期|到期日|(?:valid|good)[ _-]?thru|\bexp(?:iry|iration)?)[^0-9\r\n]{0,16}(?:0[1-9]|1[0-2])[ ]?[/|.-]|` +
	// Recognizable tokens need protection even without a field name.
	`\b(?:sk-[a-z0-9_-]{16}|sk_(?:live|test)_|gh[pousr]_[a-z0-9]{16}|github_pat_|xox[baprs]-|akia[a-z0-9]{16}|aiza[a-z0-9_-]{16}|eyj[a-z0-9_-]+\.[a-z0-9_-]+\.)`)

// ContainsPassword conservatively excludes the whole record, including metadata.
func ContainsPassword(text string, entities []detectors.Entity) bool {
	for _, entity := range entities {
		if passwordMarker.MatchString(entity.Label) || passwordMarker.MatchString(entity.Text) {
			return true
		}
	}
	if passwordMarker.MatchString(text) {
		return true
	}
	if strings.Contains(text, `\u`) {
		// JSON keys and prompt text can contain escaped Unicode characters.
		decoder := json.NewDecoder(strings.NewReader(text))
		for {
			token, err := decoder.Token()
			if err != nil {
				break
			}
			if str, ok := token.(string); ok && passwordMarker.MatchString(str) {
				return true
			}
		}
	}
	return false
}
