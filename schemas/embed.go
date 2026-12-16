// schemas/embed.go
//
// JSON Schema des règles (validées au chargement) et du rapport JSON.
package schemas

import _ "embed"

// RuleSchemaURL est l'identifiant ($id) du schéma des règles.
const RuleSchemaURL = "urn:rempart:schema:rule:v1"

// RuleSchema est le contenu de rule.schema.json.
//
//go:embed rule.schema.json
var RuleSchema []byte

// ReportSchemaURL est l'identifiant ($id) du schéma du rapport JSON.
const ReportSchemaURL = "urn:rempart:schema:report:v1"

// ReportSchema est le contenu de report.schema.json.
//
//go:embed report.schema.json
var ReportSchema []byte

// ForestReportSchemaURL est l'identifiant ($id) du schéma du rapport de forêt.
const ForestReportSchemaURL = "urn:rempart:schema:forest-report:v1"

// ForestReportSchema est le contenu de forest-report.schema.json ; ses
// domaines renvoient à ReportSchema.
//
//go:embed forest-report.schema.json
var ForestReportSchema []byte
