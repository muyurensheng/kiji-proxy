package pii

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// emailPattern and ssnPattern are reused across the regex detector tests.
var (
	emailPattern = RegexPattern{Name: "EMAIL", Pattern: `[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`}
	ssnPattern   = RegexPattern{Name: "SSN", Pattern: `\d{3}-\d{2}-\d{4}`}
)

func newTestRegexDetector(t *testing.T, patterns ...RegexPattern) *RegexDetector {
	t.Helper()
	d, err := NewRegexDetector(patterns)
	if err != nil {
		t.Fatalf("NewRegexDetector failed: %v", err)
	}
	return d
}

func TestRegexDetector_GetName(t *testing.T) {
	d := newTestRegexDetector(t)
	if name := d.GetName(); name != "regex_detector" {
		t.Errorf("GetName() = %q, want %q", name, "regex_detector")
	}
}

func TestNewRegexDetector_InvalidPattern(t *testing.T) {
	_, err := NewRegexDetector([]RegexPattern{{Name: "BAD", Pattern: "("}})
	if err == nil {
		t.Fatal("expected error for uncompilable pattern, got nil")
	}
}

func TestNewRegexDetector_EmptyNameOrPattern(t *testing.T) {
	if _, err := NewRegexDetector([]RegexPattern{{Name: "", Pattern: `\d+`}}); err == nil {
		t.Error("expected error for empty name, got nil")
	}
	if _, err := NewRegexDetector([]RegexPattern{{Name: "X", Pattern: ""}}); err == nil {
		t.Error("expected error for empty pattern, got nil")
	}
}

func TestRegexDetector_Detect(t *testing.T) {
	d := newTestRegexDetector(t, emailPattern, ssnPattern)

	text := "Email me at a@b.com or call 123-45-6789."
	out, err := d.Detect(context.Background(), DetectorInput{Text: text})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}

	if out.Text != text {
		t.Errorf("Detect returned Text %q, want %q", out.Text, text)
	}
	if len(out.Entities) != 2 {
		t.Fatalf("expected 2 entities, got %d: %+v", len(out.Entities), out.Entities)
	}

	byLabel := map[string]Entity{}
	for _, e := range out.Entities {
		byLabel[e.Label] = e

		// Offsets are byte indices into the original text; the slice they describe
		// must equal the reported entity text.
		if got := text[e.StartPos:e.EndPos]; got != e.Text {
			t.Errorf("entity %s: text[%d:%d] = %q, but Text = %q", e.Label, e.StartPos, e.EndPos, got, e.Text)
		}
		if e.Confidence != regexMatchConfidence {
			t.Errorf("entity %s: confidence = %v, want %v", e.Label, e.Confidence, regexMatchConfidence)
		}
	}

	if email, ok := byLabel["EMAIL"]; !ok || email.Text != "a@b.com" {
		t.Errorf("EMAIL entity = %+v, want Text %q", email, "a@b.com")
	}
	if ssn, ok := byLabel["SSN"]; !ok || ssn.Text != "123-45-6789" {
		t.Errorf("SSN entity = %+v, want Text %q", ssn, "123-45-6789")
	}
}

func TestRegexDetector_DetectMultipleMatchesSamePattern(t *testing.T) {
	d := newTestRegexDetector(t, ssnPattern)

	out, err := d.Detect(context.Background(), DetectorInput{Text: "111-22-3333 and 444-55-6666"})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	if len(out.Entities) != 2 {
		t.Fatalf("expected 2 SSN matches, got %d", len(out.Entities))
	}
	for _, e := range out.Entities {
		if e.Label != "SSN" {
			t.Errorf("unexpected label %q", e.Label)
		}
	}
}

func TestRegexDetector_DetectNoMatch(t *testing.T) {
	d := newTestRegexDetector(t, emailPattern)
	out, err := d.Detect(context.Background(), DetectorInput{Text: "nothing to see here"})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	if len(out.Entities) != 0 {
		t.Errorf("expected no entities, got %d", len(out.Entities))
	}
}

func TestRegexDetector_EntityTypes(t *testing.T) {
	// Duplicate name plus an out-of-order name to exercise dedup + sort.
	d := newTestRegexDetector(t,
		ssnPattern,
		emailPattern,
		RegexPattern{Name: "EMAIL", Pattern: `\S+@\S+`},
	)

	got := d.EntityTypes()
	want := []string{"EMAIL", "SSN"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("EntityTypes() = %v, want %v", got, want)
	}
}

func TestRegexDetector_Threshold(t *testing.T) {
	d := newTestRegexDetector(t, ssnPattern)
	input := DetectorInput{Text: "ssn 123-45-6789"}

	// A threshold above the fixed match confidence suppresses all matches.
	d.SetEntityConfidenceThreshold(1.5)
	out, err := d.Detect(context.Background(), input)
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	if len(out.Entities) != 0 {
		t.Errorf("expected no entities above threshold 1.5, got %d", len(out.Entities))
	}

	// A threshold at or below the match confidence keeps them.
	d.SetEntityConfidenceThreshold(regexMatchConfidence)
	out, err = d.Detect(context.Background(), input)
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	if len(out.Entities) != 1 {
		t.Errorf("expected 1 entity at threshold %v, got %d", regexMatchConfidence, len(out.Entities))
	}
}

func TestRegexDetector_PerCallThresholdOverridesDefault(t *testing.T) {
	d := newTestRegexDetector(t, ssnPattern)
	d.SetEntityConfidenceThreshold(regexMatchConfidence)

	// A per-call threshold wins over the stored default.
	out, err := d.Detect(context.Background(), DetectorInput{Text: "ssn 123-45-6789", EntityConfidenceThreshold: 1.5})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	if len(out.Entities) != 0 {
		t.Errorf("expected per-call threshold 1.5 to suppress matches, got %d", len(out.Entities))
	}

	// Zero means "use the default".
	out, err = d.Detect(context.Background(), DetectorInput{Text: "ssn 123-45-6789"})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	if len(out.Entities) != 1 {
		t.Errorf("expected 1 entity with the default threshold, got %d", len(out.Entities))
	}
}

func TestRegexDetector_ContextCancellation(t *testing.T) {
	d := newTestRegexDetector(t, ssnPattern)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := d.Detect(ctx, DetectorInput{Text: "123-45-6789"}); err == nil {
		t.Error("expected error from cancelled context, got nil")
	}
}

func TestRegexDetector_Close(t *testing.T) {
	d := newTestRegexDetector(t, emailPattern)
	if err := d.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
}

func TestRegexDetector_PatternsRoundTrip(t *testing.T) {
	d := newTestRegexDetector(t, emailPattern, ssnPattern)
	got := d.Patterns()
	want := []RegexPattern{emailPattern, ssnPattern}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Patterns() = %v, want %v", got, want)
	}
}

func TestRegexDetector_SetPatternsReplaces(t *testing.T) {
	d := newTestRegexDetector(t, ssnPattern)

	if err := d.SetPatterns([]RegexPattern{emailPattern}); err != nil {
		t.Fatalf("SetPatterns failed: %v", err)
	}

	// EntityTypes and Detect must reflect the new pattern set.
	if got := d.EntityTypes(); !reflect.DeepEqual(got, []string{"EMAIL"}) {
		t.Errorf("EntityTypes() = %v, want [EMAIL]", got)
	}
	out, err := d.Detect(context.Background(), DetectorInput{Text: "a@b.com 123-45-6789"})
	if err != nil {
		t.Fatalf("Detect failed: %v", err)
	}
	if len(out.Entities) != 1 || out.Entities[0].Label != "EMAIL" {
		t.Errorf("after SetPatterns expected only EMAIL match, got %+v", out.Entities)
	}
}

func TestRegexDetector_SetPatternsInvalidKeepsOld(t *testing.T) {
	d := newTestRegexDetector(t, ssnPattern)

	if err := d.SetPatterns([]RegexPattern{{Name: "BAD", Pattern: "("}}); err == nil {
		t.Fatal("expected error for uncompilable pattern, got nil")
	}
	// The original patterns must be untouched after a failed update.
	if got := d.Patterns(); !reflect.DeepEqual(got, []RegexPattern{ssnPattern}) {
		t.Errorf("patterns changed after failed SetPatterns: %v", got)
	}
}

func loadLocalPatterns(t *testing.T) *RegexDetector {
	t.Helper()
	raw, err := os.ReadFile("../../../../scripts/local-patterns.json")
	if err != nil {
		t.Fatal(err)
	}
	var rules []RegexPattern
	if err := json.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	return newTestRegexDetector(t, rules...)
}

func detectLocal(t *testing.T, d *RegexDetector, text string) []string {
	t.Helper()
	out, err := d.Detect(t.Context(), DetectorInput{Text: text})
	if err != nil {
		t.Fatal(err)
	}
	found := []string{}
	for _, e := range out.Entities {
		if text[e.StartPos:e.EndPos] != e.Text {
			t.Errorf("%q: offsets do not match %q", text, e.Text)
		}
		found = append(found, e.Label+"="+e.Text)
	}
	return found
}

// All identifiers and credentials below are synthetic.
func TestLocalPatterns(t *testing.T) {
	d := loadLocalPatterns(t)
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJl"
	pem := "-----BEGIN RSA PRIVATE KEY-----\nZmFrZQ==\n-----END RSA PRIVATE KEY-----"
	cases := []struct {
		text string
		want []string
	}{
		// Documents
		{"身份证号：11010519491231002X。", []string{"IDCARDNUM=11010519491231002X"}},
		{"证件11010519491231002x已登记", []string{"IDCARDNUM=11010519491231002x"}},
		{"身份证号码是110105491231002", []string{"IDCARDNUM=110105491231002"}},
		{"公民身份号码: 11010519491231002X", []string{"NATIONALID=11010519491231002X"}},
		{"护照E12345678，已过期", []string{"PASSPORTID=E12345678"}},
		{"EA1234567 P1234567 G12345678", []string{"PASSPORTID=EA1234567", "PASSPORTID=P1234567", "PASSPORTID=G12345678"}},
		{"港澳通行证号：C12345678", []string{"PASSPORTID=C12345678"}},
		{"往来港澳通行证：CA1234567", []string{"PASSPORTID=CA1234567"}},
		{"来往内地通行证：H1234567800", []string{"PASSPORTID=H1234567800"}},
		{"台胞证号：12345678", []string{"PASSPORTID=12345678"}},
		{"驾驶证档案编号：110012345678", []string{"DRIVERLICENSENUM=110012345678"}},
		{"档案编号 = 110012345678", []string{"DRIVERLICENSENUM=110012345678"}},
		{"驾驶证号: 11010519491231002X", []string{"DRIVERLICENSENUM=11010519491231002X"}},
		{"代码91110000100003962T", []string{"TAXNUM=91110000100003962T"}},
		{"统一社会信用代码：12100000400000624D", []string{"TAXNUM=12100000400000624D"}},
		{"社保卡号：A12345678", []string{"SSN=A12345678"}},
		{"医保编号是310012345678", []string{"SSN=310012345678"}},
		// Contact, vehicle and address data
		{"手机号13800138000，", []string{"PHONENUMBER=13800138000"}},
		{"+86 138-0013-8000", []string{"PHONENUMBER=+86 138-0013-8000"}},
		{"13800138000,13900139000", []string{"PHONENUMBER=13800138000", "PHONENUMBER=13900139000"}},
		{"总机010-62345678 或 075586123456", []string{"PHONENUMBER=010-62345678", "PHONENUMBER=075586123456"}},
		{"车牌京A12345和粤B·D12345、沪A12345F", []string{"LICENSEPLATENUM=京A12345", "LICENSEPLATENUM=粤B·D12345", "LICENSEPLATENUM=沪A12345F"}},
		{"京A1234警", []string{"LICENSEPLATENUM=京A1234警"}},
		{"邮编：100000；", []string{"ZIP=100000"}},
		{"邮政编码是010010", []string{"ZIP=010010"}},
		{"我住在广东省深圳市南山区科技路12号3栋2单元501室", []string{"STATE=广东省", "CITY=深圳市南山区科技路", "BUILDINGNUM=12号3栋2单元501室"}},
		{"寄到中山路100弄5号", []string{"STREET=中山路", "BUILDINGNUM=100弄5号"}},
		{"地址：上海市浦东新区世纪大道100号，谢谢", []string{"STREET=上海市浦东新区世纪大道100号"}},
		{"3栋2单元501室", []string{"BUILDINGNUM=3栋2单元501室"}},
		{"省份: 广东", []string{"STATE=广东"}},
		{"城市: 上海", []string{"CITY=上海"}},
		{"国籍：中国", []string{"COUNTRY=中国"}},
		{"hello@example.org", []string{"EMAIL=hello@example.org"}},
		{"见https://example.com/a，谢谢", []string{"URL=https://example.com/a"}},
		{"See https://example.com/a.", []string{"URL=https://example.com/a"}},
		// People
		{"姓氏: 张", []string{"SURNAME=张"}},
		{"姓名是张三，", []string{"FIRSTNAME=张三"}},
		{`{"full_name":"张三","city":"上海"}`, []string{"FIRSTNAME=张三", "CITY=上海"}},
		{"company: 示例科技", []string{"COMPANYNAME=示例科技"}},
		{"address: 世纪大道100号A座", []string{"STREET=世纪大道100号A座"}},
		{"生日: 1999-01-23", []string{"DATEOFBIRTH=1999-01-23"}},
		{"出生于1990年1月2日", []string{"DATEOFBIRTH=1990年1月2日"}},
		{"年龄: 32岁", []string{"AGE=32"}},
		{"今年8岁", []string{"AGE=8"}},
		{"就职于示例科技有限公司", []string{"COMPANYNAME=示例科技有限公司"}},
		{"公司：示例公司", []string{"COMPANYNAME=示例公司"}},
		// Financial data
		{"卡6222021234567890123", []string{"CREDITCARDNUMBER=6222021234567890123"}},
		{"6222 0212 3456 7890 123", []string{"CREDITCARDNUMBER=6222 0212 3456 7890 123"}},
		{"银行卡号：6222021234567890", []string{"CREDITCARDNUMBER=6222021234567890"}},
		{"4111 1111 1111 1111", []string{"CREDITCARDNUMBER=4111 1111 1111 1111"}},
		{"DE89370400440532013000", []string{"IBAN=DE89370400440532013000"}},
		{"对公账号：11050163360000000123", []string{"IBAN=11050163360000000123"}},
		{"银行账号是 955880123456", []string{"IBAN=955880123456"}},
		// Credentials
		{"我的账号是 demo123，密码是 Demo@example.org，请联系我", []string{"USERNAME=demo123", "PASSWORD=Demo@example.org"}},
		{"账号是demo123密码是Demo@123请联系我", []string{"USERNAME=demo123", "PASSWORD=Demo@123"}},
		{"用户名：张三；口令为：Demo#1！", []string{"USERNAME=张三", "PASSWORD=Demo#1"}},
		{"密码：Demo@1？密码=Demo@2、密码是Demo@3。", []string{"PASSWORD=Demo@1", "PASSWORD=Demo@2", "PASSWORD=Demo@3"}},
		{"密钥是abc123；验证码：482913。", []string{"SECURITYTOKEN=abc123", "SECURITYTOKEN=482913"}},
		{"password: Demo@1, then continue", []string{"PASSWORD=Demo@1"}},
		{"DB_PASSWORD=p.a!ss next", []string{"PASSWORD=p.a!ss"}},
		{`{"password":"two words \" 1","user_name":"demo"}`, []string{`PASSWORD=two words \" 1`, "USERNAME=demo"}},
		{`{\"password\":\"Demo@1\"}`, []string{"PASSWORD=Demo@1"}},
		{"password = 'it\"s'", []string{`PASSWORD=it"s`}},
		{"password:\n  next: value", []string{}},
		{"API_KEY=abcdef123", []string{"SECURITYTOKEN=abcdef123"}},
		{"ACCESS_TOKEN: 'abcdef123'", []string{"SECURITYTOKEN=abcdef123"}},
		{"export REFRESH_TOKEN=abcdef123", []string{"SECURITYTOKEN=abcdef123"}},
		{`"clientSecret": "abcdef123"`, []string{"SECURITYTOKEN=abcdef123"}},
		{"AWS_SECRET_ACCESS_KEY=abcdef123", []string{"SECURITYTOKEN=abcdef123"}},
		{"Authorization: Bearer secret-demo", []string{"SECURITYTOKEN=secret-demo"}},
		{"用sk-proj-abcdefghij0123456789调用", []string{"SECURITYTOKEN=sk-proj-abcdefghij0123456789"}},
		{"ghp_abcdefghij0123456789", []string{"SECURITYTOKEN=ghp_abcdefghij0123456789"}},
		{"gho_abcdefghij0123456789", []string{"SECURITYTOKEN=gho_abcdefghij0123456789"}},
		{jwt, []string{"SECURITYTOKEN=" + jwt}},
		{"key:\n" + pem + "\nend", []string{"SECURITYTOKEN=" + pem}},
		// Card verification codes and expiry dates
		{"CVV: 123，谢谢", []string{"SECURITYTOKEN=123"}},
		{"CVV2 是 123", []string{"SECURITYTOKEN=123"}},
		{"CVC 456", []string{"SECURITYTOKEN=456"}},
		{"CVN2码：789", []string{"SECURITYTOKEN=789"}},
		{"CVV/CVC（背面三位）：123", []string{"SECURITYTOKEN=123"}},
		{"安全码是1234", []string{"SECURITYTOKEN=1234"}},
		{`"cardCvv": "123"`, []string{"SECURITYTOKEN=123"}},
		{"card security code: 123", []string{"SECURITYTOKEN=123"}},
		{"Amex CID: 1234", []string{"SECURITYTOKEN=1234"}},
		{"Expiration Date: 12/28", []string{"SECURITYTOKEN=12/28"}},
		{"Exp Date (MM/YY): 12/28.", []string{"SECURITYTOKEN=12/28"}},
		{"VALID THRU 09/2028", []string{"SECURITYTOKEN=09/2028"}},
		{"valid thru: 0928", []string{"SECURITYTOKEN=0928"}},
		{"有效期12/28，", []string{"SECURITYTOKEN=12/28"}},
		{"有效期至：2028年9月", []string{"SECURITYTOKEN=2028年9月"}},
		{"4111111111111111 12/28 123", []string{"CREDITCARDNUMBER=4111111111111111", "SECURITYTOKEN=12/28", "SECURITYTOKEN=123"}},
		{"6222021234567890|12|2028|123", []string{"CREDITCARDNUMBER=6222021234567890", "SECURITYTOKEN=12|2028", "SECURITYTOKEN=123"}},
		{"6222021234567890 123 12/28", []string{"CREDITCARDNUMBER=6222021234567890", "SECURITYTOKEN=123", "SECURITYTOKEN=12/28"}},
		// Overlaps: credentials win and the whole span stays masked.
		{"账号是 ghp_abcdefghij0123456789", []string{"SECURITYTOKEN=ghp_abcdefghij0123456789"}},
		{"https://example.com/?token=abcdef123&x=1", []string{"SECURITYTOKEN=https://example.com/?token=abcdef123&x=1"}},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		if got := detectLocal(t, d, tc.text); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q:\n got %q\nwant %q", tc.text, got, tc.want)
		}
		for _, w := range tc.want {
			label, _, _ := strings.Cut(w, "=")
			covered[label] = true
		}
	}

	raw, err := os.ReadFile("../../../../model/quantized/label_mappings.json")
	if err != nil {
		t.Fatal(err)
	}
	var labels struct {
		PII struct {
			ID2Label map[string]string `json:"id2label"`
		} `json:"pii"`
	}
	if err := json.Unmarshal(raw, &labels); err != nil {
		t.Fatal(err)
	}
	model := &ONNXModelDetectorSimple{id2label: labels.PII.ID2Label}
	if got, want := d.EntityTypes(), model.EntityTypes(); len(want) != 26 || !reflect.DeepEqual(got, want) {
		t.Errorf("rule labels %v, model labels %v", got, want)
	}
	for _, label := range d.EntityTypes() {
		if !covered[label] {
			t.Errorf("no positive case for %s", label)
		}
	}
}

func TestLocalPatternsIgnoreOrdinaryText(t *testing.T) {
	d := loadLocalPatterns(t)
	for _, text := range []string{
		// Numbers
		"订单号123456789012345678", "订单号202612261234567890", "110105194913310021", "110105189912310021",
		"100000", "port 100080", "123456789", "123-45-6789", "0.13812345678", "1735200000000", "01234567890", "110012345678",
		"v1.24.2", "go1.26.5", "2026-12-26 20:30:00", "sha256:35d2c0c44a26fc4f0848ece3e40a674d4464bca99e4a7b8ce5281e2b1924298f",
		"550e8400-e29b-41d4-a716-446655440000", "12100000400000624D",
		// Source code
		"password = getPassword()", `password := os.Getenv("DB_PASSWORD")`, "func login(password: str, token: string): void",
		"if password == nil {", "token = req.body.token", "password=password", "DB_PASSWORD=${DB_PASSWORD}", "API_KEY=$API_KEY",
		"password: <your-password>", "max_tokens: 4096", `state = "running"`, "Cache-Control: max-age=300", "username: string",
		"sk-estimator-doc-link", "address := 0x1f", "const token = process.env.TOKEN", "新SERVER配置", "tokenizer.json",
		// English and Japanese free text
		"full_name: John Smith", "last_name: Smith", "city: Boston", "province: Ontario", "country: France", "company: Acme Inc.",
		"address: 123 Main St, New York, NY 10001", "building number: 12B", "city: 東京タワー", "姓名: 田中さくら", "公司: 株式会社サンプル",
		"地址: 渋谷区サンプル通り1号",
		// Numbers that only resemble card data
		"cid: 1234", "HTTP 404", "12/28", "ratio 12/28 and 123", "token有效期: 3600", "证件有效期：2028-12-31", "expires: 12/28/2028", "exp: 1735200000",
		"exp(12)", "CVE-2028-1234", "security code: 123",
		// Prose
		"密码是什么", "密码为空", "忘记密码怎么办", "Bearer authentication", "大城市和超市", "这条思路很好", "国家标准", "IP地址: 127.0.0.1",
	} {
		if got := detectLocal(t, d, text); len(got) != 0 {
			t.Errorf("%q: unexpected %q", text, got)
		}
	}
}

func TestMergeCredentialPriority(t *testing.T) {
	text := "0123456789"
	entity := func(label string, start, end int, confidence float64) Entity {
		return Entity{Text: text[start:end], Label: label, StartPos: start, EndPos: end, Confidence: confidence}
	}
	for _, credential := range []string{"PASSWORD", "SECURITYTOKEN"} {
		for _, groups := range [][][]Entity{
			{{entity("USERNAME", 0, 6, 1)}, {entity(credential, 4, 10, 0.3)}},
			{{entity(credential, 0, 4, 0.3)}, {entity("USERNAME", 0, 10, 1)}},
			{{entity("USERNAME", 0, 10, 1)}, {entity(credential, 0, 10, 0.3)}},
		} {
			got := mergeChunkEntities(groups, text)
			if len(got) != 1 || got[0].Label != credential || got[0].Text != text {
				t.Errorf("%v: %+v", groups, got)
			}
		}
	}
	// A confident short match must not expose the rest of a longer span.
	got := mergeChunkEntities([][]Entity{{entity("STREET", 0, 10, 0.6)}, {entity("CITY", 0, 4, 1)}}, text)
	if len(got) != 1 || got[0].Label != "CITY" || got[0].Text != text {
		t.Errorf("unmasked tail: %+v", got)
	}
}

func TestDisabledLabelsCannotAbsorbEnabledMatches(t *testing.T) {
	d := loadLocalPatterns(t)
	enabled := []string{"PASSWORD", "SECURITYTOKEN", "IDCARDNUM", "NATIONALID", "CREDITCARDNUMBER", "IBAN", "PASSPORTID", "DRIVERLICENSENUM", "SSN"}
	disabled := map[string]struct{}{}
	for _, label := range d.EntityTypes() {
		if !slices.Contains(enabled, label) {
			disabled[label] = struct{}{}
		}
	}
	for _, tc := range []struct {
		text string
		want []string
	}{
		{"公司：示例科技 身份证 11010519491231002X", []string{"IDCARDNUM=11010519491231002X"}},
		{"地址：中山路1号 卡6222021234567890", []string{"CREDITCARDNUMBER=6222021234567890"}},
		{"https://example.com/?token=abcdef123&x=1", []string{"SECURITYTOKEN=abcdef123"}},
		{"姓名：张三，手机13800138000，邮箱a@example.com，京A12345", []string{}},
	} {
		out, err := d.Detect(t.Context(), DetectorInput{Text: tc.text, Disabled: disabled})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, e := range out.Entities {
			got = append(got, e.Label+"="+e.Text)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.text, got, tc.want)
		}
	}
}
