// Package prioritize assigns each finding to a bucket using a small decision
// tree (exploitation × exposure × impact) instead of a CVSS sort, and explains
// the placement in one sentence.
package prioritize

import "github.com/aditya9277/amipatched/internal/model"

// Assign sets Bucket and BucketReason on every finding and sorts them most
// urgent first (bucket, then exploitation, impact, EPSS, then title).
func Assign(findings []model.Finding) {
	assign(findings)
}
