package report

import (
	"encoding/json"
	"io"

	"github.com/amipatched/amipatched/internal/model"
)

// writeJSON writes the report as indented JSON (schema amipatched.report/v1).
// Paths always show $HOME as ~; Share mode also hashes project names.
// Upstream text is already sanitized and sits in untrusted_summary fields.
func writeJSON(w io.Writer, r *model.Report, opt Options) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(newRedactor(opt, r.Findings).report(r))
}
