import { validateFhirBundle } from "./validator.js";

/**
 * Generate non-destructive, clinician-reviewable fix proposals for a FHIR Bundle.
 * Never mutates the original input bundle.
 */
export function proposeFhirFixes(input, options = {}) {
  const report = validateFhirBundle(input, options);
  const proposals = [];

  for (const f of report.findings) {
    const m = f.meta || {};
    if (f.ruleId === "CODE_ICD10_MISSING_DECIMAL" && m.expected) {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "replace",
        path: f.path,
        currentValue: m.current,
        proposedValue: m.expected,
        reason: "Add standard ICD-10-CM decimal separator.",
        confidence: "high",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "STATUS_DEFAULT_IN_PROGRESS") {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "replace",
        path: f.path,
        currentValue: m.current || "in-progress",
        proposedValue: m.expected || "finished",
        reason: "Replace Corti default 'in-progress' status on finalized clinical note.",
        confidence: "medium",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "STATUS_PRELIMINARY") {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "replace",
        path: f.path,
        currentValue: m.current,
        proposedValue: m.expected || "final",
        reason: "Confirm clinician sign-off before promoting preliminary status to final.",
        confidence: "medium",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "NAME_MISMATCH_CONTEXT" && m.expected) {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "replace",
        path: f.path,
        currentValue: m.current,
        proposedValue: { text: m.expected },
        reason: "Align Patient.name with EHR demographic context.",
        confidence: "high",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "NAME_CROSS_RESOURCE_MISMATCH" && m.expected) {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "replace",
        path: f.path,
        currentValue: m.current,
        proposedValue: m.expected,
        reason: "Align reference display name with primary Patient.name.",
        confidence: "high",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "ID_EHR_MISMATCH" && m.expected) {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "replace",
        path: f.path,
        currentValue: m.current,
        proposedValue: m.expected,
        reason: "Replace extracted/synthetic identifier with EHR business identifier.",
        confidence: "high",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "PATIENT_MISSING_BIRTHDATE" && m.expected) {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "add",
        path: f.path,
        currentValue: null,
        proposedValue: m.expected,
        reason: "Populate Patient.birthDate from EHR demographic context.",
        confidence: "high",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "DATE_MISSING_TIMEZONE" && typeof m.value === "string") {
      const hasSeconds = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(m.value);
      const suggested = hasSeconds ? `${m.value}Z` : `${m.value}:00Z`;
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "replace",
        path: f.path,
        currentValue: m.value,
        proposedValue: suggested,
        reason: "Add explicit timezone offset (replace Z with local clinic offset if not UTC).",
        confidence: "low",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "DATE_AMBIGUOUS" && typeof m.value === "string") {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "manual_review",
        path: f.path,
        currentValue: m.value,
        proposedValue: null,
        reason: "Disambiguate DD/MM vs MM/DD against source chart and convert to ISO 8601.",
        confidence: "low",
        requiresClinicianConfirmation: true,
      });
    } else if (f.ruleId === "ID_SYNTHETIC") {
      proposals.push({
        ruleId: f.ruleId,
        severity: f.severity,
        op: "manual_review",
        path: f.path,
        currentValue: m.value || null,
        proposedValue: null,
        reason: "Supply real EHR patient/encounter identifier in Corti request before EHR write.",
        confidence: "medium",
        requiresClinicianConfirmation: true,
      });
    }
  }

  return {
    ok: true,
    passed: report.passed,
    requiresClinicianConfirmation: true,
    mutatedInput: false,
    proposalCount: proposals.length,
    proposals,
    summary: report.summary,
  };
}
