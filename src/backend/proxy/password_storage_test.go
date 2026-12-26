package proxy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataiku/kiji-proxy/src/backend/pii"
	detectors "github.com/dataiku/kiji-proxy/src/backend/pii/detectors"
	"github.com/dataiku/kiji-proxy/src/backend/providers"
)

func TestPasswordStorage(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "privacy.db")
	db, err := pii.NewSQLitePIIMappingDB(ctx, pii.DatabaseConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h := newTestHandler(t, &mockDetector{}, nil)
	h.loggingDB = db
	detector, err := detectors.NewRegexDetector([]detectors.RegexPattern{
		{Name: "PASSWORD", Pattern: "SyntheticSecret941"},
		{Name: "EMAIL", Pattern: "[a-z]+@example[.]com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.maskingService = pii.NewMaskingService(&mockDetectorProvider{detector}, pii.NewGeneratorService(), pii.NewPIIMappingWithDB(db, true))
	var provider providers.Provider = h.providers.OpenAIProvider
	for _, text := range []string{"我的密码是 UnrecognizedSecret715，请联系我", "password=hidden@example.com", "SyntheticSecret941"} {
		if _, _, _, err := h.MaskPIIInTextWithLogging(ctx, text, "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	req, err := h.ProcessRequestBody(ctx, []byte(`{"input":"SyntheticSecret941","model":"demo"}`), &provider, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.MaskedToOriginal) != 1 || bytes.Contains(req.RedactedBody, []byte("SyntheticSecret941")) {
		t.Fatal("password was not masked")
	}
	for token, original := range req.MaskedToOriginal {
		h.LogStreamedResponse(ctx, req.TransactionID, token, original)
		response := []byte(`{"choices":[{"message":{"role":"assistant","content":"` + token + `"}}]}`)
		restored := h.ProcessResponseBody(ctx, response, "application/json", req.MaskedToOriginal, req.TransactionID, &provider)
		if !bytes.Contains(restored, []byte("SyntheticSecret941")) {
			t.Fatal("request-local restoration failed")
		}
	}
	ws := responseSession{service: h.maskingService}
	if _, err := ws.transform(ctx, []byte(`{"type":"response.create","input":"SyntheticSecret941"}`), true); err != nil {
		t.Fatal(err)
	}
	h.config.Logging.LogRequests = false
	h.config.Logging.LogResponses = false
	if _, _, _, err := h.MaskPIIInTextWithLogging(ctx, "DisabledLog931", "test", nil); err != nil {
		t.Fatal(err)
	}
	ordinary, err := h.ProcessRequestBody(ctx, []byte(`{"input":"DisabledLog931"}`), &provider, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.LogStreamedResponse(ctx, ordinary.TransactionID, "DisabledLog931", "DisabledLog931")
	h.ProcessResponseBody(ctx, []byte("DisabledLog931"), "text/plain", nil, ordinary.TransactionID, &provider)
	if logs, err := db.GetLogs(ctx, 100, 0); err != nil || len(logs) != 0 {
		t.Errorf("unexpected log rows: %d, err=%v", len(logs), err)
	}
	if n, err := db.GetMappingsCount(ctx); err != nil || n != 0 {
		t.Errorf("unexpected persistent mappings: %d, err=%v", n, err)
	}
	h.config.Logging.LogRequests = true
	if _, _, _, err := h.MaskPIIInTextWithLogging(ctx, "normal@example.com", "test", nil); err != nil {
		t.Fatal(err)
	}
	if n, err := db.GetMappingsCount(ctx); err != nil || n != 1 {
		t.Errorf("ordinary mapping count: %d, err=%v", n, err)
	}
	if count, err := db.GetLogsCount(ctx); err != nil || count != 2 {
		t.Fatalf("ordinary request logs: %d, err=%v", count, err)
	}
	for _, suffix := range []string{"", "-wal", "-journal"} {
		raw, err := os.ReadFile(path + suffix)
		if suffix != "" && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"UnrecognizedSecret715", "SyntheticSecret941", "hidden@example.com", "DisabledLog931"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("canary %s leaked to %s", secret, filepath.Base(path)+suffix)
			}
		}
	}
}
