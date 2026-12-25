import { sanitizeValue } from "./security.js";

const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };

const ISO_DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATE_PARTIAL = /^\d{4}(?:-\d{2})?$/;
const ISO_DATETIME_WITH_TZ = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const ISO_DATETIME_NO_TZ = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/;
const AMBIGUOUS_SLASH_OR_DMY = /^\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}$/;
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SYNTHETIC_ID_RE = /^(?:urn:uuid:|temp[-_]|patient[-_]?\d+|encounter[-_]?\d+|generated[-_]|synthetic[-_]|corti[-_]|placeholder[-_]|example[-_]|auto[-_])/i;
const ICD10_NO_DECIMAL_RE = /^[A-TV-Z][0-9]{2}[0-9A-Z]{1,4}$/;

// Corti docs: endpoint avoids pre-coordinated negated SNOMED concepts in favor of positive code + verificationStatus: refuted
const NEGATED_SNOMED_CODES = new Map([
  ["86699002", { label: "Afebrile", recommended: "Use Fever (386661006) with verificationStatus: refuted" }],
  ["409137002", { label: "No known drug allergy", recommended: "Use Allergy to drug (416098002) with verificationStatus: refuted" }],
  ["399211009", { label: "History of myocardial infarction", recommended: "Use Myocardial infarction (22298006) with clinicalStatus: resolved + onsetDateTime" }],
]);

const DATA_ABSENT_EXT = "http://hl7.org/fhir/StructureDefinition/data-absent-reason";

function normalizeName(name) {
  if (typeof name !== "string") return "";
  return name.toLowerCase().replace(/[^a-z0-9\s]/g, " ").replace(/\s+/g, " ").trim();
}

function extractHumanNames(patientResource) {
  const names = [];
  if (!patientResource || !Array.isArray(patientResource.name)) return names;
  for (const n of patientResource.name) {
    if (!n || typeof n !== "object") continue;
    if (typeof n.text === "string" && n.text.trim()) {
      names.push(n.text.trim());
    } else {
      const given = Array.isArray(n.given) ? n.given.filter(g => typeof g === "string").join(" ") : "";
      const family = typeof n.family === "string" ? n.family : "";
      const full = `${given} ${family}`.trim();
      if (full) names.push(full);
    }
  }
  return names;
}

function isValidCalendarDate(isoDate) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(isoDate);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

function unwrapBundle(rawInput) {
  if (!rawInput || typeof rawInput !== "object") return null;
  if (rawInput.resourceType === "Bundle") return rawInput;
  if (rawInput.bundle && typeof rawInput.bundle === "object" && rawInput.bundle.resourceType === "Bundle") {
    return rawInput.bundle;
  }
  return null;
}

function collectCodings(obj, pathPrefix, out = []) {
  if (!obj || typeof obj !== "object") return out;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i += 1) {
      collectCodings(obj[i], `${pathPrefix}[${i}]`, out);
    }
    return out;
  }
  if (Array.isArray(obj.coding)) {
    for (let i = 0; i < obj.coding.length; i += 1) {
      out.push({ coding: obj.coding[i], path: `${pathPrefix}.coding[${i}]` });
    }
  }
  for (const key of Object.keys(obj)) {
    if (key === "coding") continue;
    const val = obj[key];
    if (val && typeof val === "object") {
      collectCodings(val, `${pathPrefix}.${key}`, out);
    }
  }
  return out;
}

function collectReferences(obj, pathPrefix, out = []) {
  if (!obj || typeof obj !== "object") return out;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i += 1) {
      collectReferences(obj[i], `${pathPrefix}[${i}]`, out);
    }
    return out;
  }
  if (typeof obj.reference === "string") {
    out.push({ reference: obj.reference, display: obj.display, path: pathPrefix });
  }
  for (const key of Object.keys(obj)) {
    if (key === "reference") continue;
    const val = obj[key];
    if (val && typeof val === "object") {
      collectReferences(val, `${pathPrefix}.${key}`, out);
    }
  }
  return out;
}

function hasDataAbsentReason(val) {
  if (!val || typeof val !== "object") return false;
  const exts = Array.isArray(val.extension) ? val.extension : [];
  return exts.some(e => e && e.url === DATA_ABSENT_EXT);
}

/**
 * Validate a FHIR R4 Bundle (or Corti { bundle, usageInfo } response) against documented
 * Corti FHIR Extraction Beta failure modes.
 */
export function validateFhirBundle(input, options = {}) {
  const safeInput = sanitizeValue(input);
  const context = options && options.context ? sanitizeValue(options.context) : {};
  const bundle = unwrapBundle(safeInput);
  const findings = [];

  const addFinding = (severity, ruleId, resourcePath, message, remediation, meta = undefined) => {
    findings.push({
      severity,
      ruleId,
      path: resourcePath,
      message,
      remediation,
      ...(meta ? { meta } : {}),
    });
  };

  if (!bundle) {
    addFinding(
      "CRITICAL",
      "BUNDLE_INVALID_ROOT",
      "$",
      "Input is not a FHIR R4 Bundle (expected resourceType: 'Bundle' or Corti wrapper { bundle: { resourceType: 'Bundle' } }).",
      "Pass a valid FHIR R4 Bundle JSON or Corti POST /v2/tools/fhir/ response."
    );
    return buildReport(findings, {}, 0);
  }

  const entries = Array.isArray(bundle.entry) ? bundle.entry : [];
  if (entries.length === 0) {
    addFinding(
      "HIGH",
      "BUNDLE_EMPTY",
      "Bundle.entry",
      "FHIR Bundle contains no entries.",
      "Verify the extraction note was non-empty and check Corti API response."
    );
  }

  const isTransaction = bundle.type === "transaction";
  const resourceCounts = Object.create(null);
  const knownRefs = new Set();
  const patients = [];
  const encounters = [];
  const allResources = [];

  // Pass 1: index entries, fullUrls, and resource IDs
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    const ep = `Bundle.entry[${i}]`;
    if (!entry || typeof entry !== "object") {
      addFinding("HIGH", "BUNDLE_ENTRY_INVALID", ep, "Bundle entry is not an object.", "Remove or repair malformed entry.");
      continue;
    }

    if (typeof entry.fullUrl === "string" && entry.fullUrl.trim()) {
      knownRefs.add(entry.fullUrl.trim());
    } else if (isTransaction) {
      addFinding(
        "MEDIUM",
        "BUNDLE_TX_MISSING_FULLURL",
        `${ep}.fullUrl`,
        "Transaction bundle entry is missing fullUrl.",
        "Assign a stable fullUrl (e.g. urn:uuid:... or EHR URI) so internal references resolve cleanly."
      );
    }

    if (isTransaction) {
      if (!entry.request || typeof entry.request.method !== "string" || typeof entry.request.url !== "string") {
        addFinding(
          "HIGH",
          "BUNDLE_TX_MISSING_REQUEST",
          `${ep}.request`,
          "Transaction bundle entry is missing request.method or request.url.",
          "Include a valid FHIR transaction request object (e.g. { method: 'POST', url: '<ResourceType>' })."
        );
      }
    }

    const res = entry.resource;
    if (!res || typeof res !== "object" || typeof res.resourceType !== "string") {
      addFinding("HIGH", "RESOURCE_MISSING_TYPE", `${ep}.resource`, "Entry resource is missing resourceType.", "Ensure every Bundle entry carries a valid FHIR R4 resource.");
      continue;
    }

    resourceCounts[res.resourceType] = (resourceCounts[res.resourceType] || 0) + 1;
    if (typeof res.id === "string" && res.id.trim()) {
      knownRefs.add(`${res.resourceType}/${res.id.trim()}`);
    }
    if (res.resourceType === "Patient") patients.push({ index: i, path: `${ep}.resource`, resource: res, entry });
    if (res.resourceType === "Encounter") encounters.push({ index: i, path: `${ep}.resource`, resource: res, entry });
    allResources.push({ index: i, path: `${ep}.resource`, resource: res, entry });
  }

  const primaryPatient = patients[0] ? patients[0].resource : null;
  const primaryPatientNames = extractHumanNames(primaryPatient);
  const primaryPatientNormNames = primaryPatientNames.map(normalizeName).filter(Boolean);
  const ctxPatient = context.patient && typeof context.patient === "object" ? context.patient : null;
  const ctxEncounter = context.encounter && typeof context.encounter === "object" ? context.encounter : null;
  const ctxPractitioner = context.practitioner && typeof context.practitioner === "object" ? context.practitioner : null;
  const ehrIdMap = context.ehrIdMap && typeof context.ehrIdMap === "object" ? context.ehrIdMap : null;
  const noteFinalized = context.noteFinalized !== false;
  const knownRelatives = Array.isArray(context.knownRelatives)
    ? context.knownRelatives.filter(r => typeof r === "string").map(normalizeName).filter(Boolean)
    : [];

  // Helper to check date strings
  const checkDateField = (val, fieldPath, { requireTimeWithTz = false, allowPartial = false, label = "date" } = {}) => {
    if (typeof val !== "string" || !val.trim()) return;
    const s = val.trim();
    if (AMBIGUOUS_SLASH_OR_DMY.test(s)) {
      addFinding(
        "HIGH",
        "DATE_AMBIGUOUS",
        fieldPath,
        `Ambiguous non-ISO ${label} "${s}" (could be DD/MM or MM/DD).`,
        "Convert to unambiguous ISO 8601 (YYYY-MM-DD or YYYY-MM-DDTHH:mm:ss±HH:MM) and pass known dates in the Corti request.",
        { value: s }
      );
      return;
    }
    if (ISO_DATETIME_NO_TZ.test(s)) {
      addFinding(
        "HIGH",
        "DATE_MISSING_TIMEZONE",
        fieldPath,
        `FHIR R4 dateTime "${s}" includes a time of day without a timezone offset (FHIR R4 rejects or drops times without timezone).`,
        "Append seconds and an explicit timezone offset (e.g. Z or -05:00).",
        { value: s }
      );
      return;
    }
    if (ISO_DATETIME_WITH_TZ.test(s)) {
      if (!isValidCalendarDate(s)) {
        addFinding("HIGH", "DATE_INVALID_ISO", fieldPath, `Invalid calendar date in "${s}".`, "Correct the date value.", { value: s });
      }
      return;
    }
    if (ISO_DATE_ONLY.test(s)) {
      if (!isValidCalendarDate(s)) {
        addFinding("HIGH", "DATE_INVALID_ISO", fieldPath, `Invalid calendar date "${s}".`, "Correct the date value.", { value: s });
        return;
      }
      if (requireTimeWithTz) {
        addFinding(
          "MEDIUM",
          "DATE_DROPPED_TIME",
          fieldPath,
          `Clinical timestamp "${s}" has no time-of-day or timezone offset (Corti FHIR Extraction drops time when note omits timezone).`,
          "Confirm whether exact admission/event time is needed and supply ISO dateTime with timezone offset.",
          { value: s }
        );
      }
      return;
    }
    if (ISO_DATE_PARTIAL.test(s)) {
      if (!allowPartial) {
        addFinding(
          "MEDIUM",
          "DATE_PARTIAL",
          fieldPath,
          `Partial ${label} "${s}" lacks month and/or day precision.`,
          "Confirm against EHR record and supply full YYYY-MM-DD if known.",
          { value: s }
        );
      }
      return;
    }
    addFinding(
      "HIGH",
      "DATE_INVALID_ISO",
      fieldPath,
      `Non-ISO ${label} "${s}" does not conform to FHIR R4 date/dateTime format.`,
      "Replace free-text or locale date with ISO 8601 format.",
      { value: s }
    );
  };

  // Helper to check synthetic/mismatched IDs
  const checkIdentifier = (idVal, fieldPath, expectedId, resourceType) => {
    if (typeof idVal !== "string" || !idVal.trim()) return;
    const s = idVal.trim();
    if (expectedId && s !== expectedId) {
      addFinding(
        "HIGH",
        "ID_EHR_MISMATCH",
        fieldPath,
        `${resourceType} identifier "${s}" does not match expected EHR ID "${expectedId}".`,
        `Supply "${expectedId}" in the Corti request ${resourceType.toLowerCase()}.identifier field or remap before EHR import.`,
        { current: s, expected: expectedId }
      );
      return;
    }
    if (ehrIdMap && ehrIdMap[resourceType] && ehrIdMap[resourceType] !== s) {
      addFinding(
        "HIGH",
        "ID_EHR_MISMATCH",
        fieldPath,
        `${resourceType} identifier "${s}" does not match ehrIdMap value "${ehrIdMap[resourceType]}".`,
        `Remap ${resourceType} identifier to "${ehrIdMap[resourceType]}" before EHR write.`,
        { current: s, expected: ehrIdMap[resourceType] }
      );
      return;
    }
    if (SYNTHETIC_ID_RE.test(s) || (UUID_V4_RE.test(s) && !expectedId && !(ehrIdMap && ehrIdMap[resourceType]))) {
      addFinding(
        "HIGH",
        "ID_SYNTHETIC",
        fieldPath,
        `${resourceType} identifier "${s}" appears to be a synthetic/generated ID that will not match your EHR.`,
        `Pass your EHR's real ${resourceType.toLowerCase()}.identifier in the Corti request so conditional create (ifNoneExist) links cleanly.`,
        { value: s }
      );
    }
  };

  // Pass 2: validate each resource
  for (const item of allResources) {
    const { path: rp, resource: res, entry } = item;
    const rt = res.resourceType;

    // 1. Patient checks
    if (rt === "Patient") {
      const names = extractHumanNames(res);
      if (names.length === 0) {
        addFinding(
          "MEDIUM",
          "NAME_MISSING_PATIENT",
          `${rp}.name`,
          "Patient resource has no name.",
          "Pass known patient.name from your EHR demographics record in the Corti request."
        );
      } else {
        if (ctxPatient && typeof ctxPatient.name === "string" && ctxPatient.name.trim()) {
          const expectedNorm = normalizeName(ctxPatient.name);
          const matched = names.some(n => normalizeName(n) === expectedNorm);
          if (!matched) {
            addFinding(
              "HIGH",
              "NAME_MISMATCH_CONTEXT",
              `${rp}.name`,
              `Extracted Patient name "${names[0]}" does not match expected EHR patient name "${ctxPatient.name}".`,
              "Review for relative/clinician name confusion in the note and supply patient.name in the Corti request.",
              { current: names[0], expected: ctxPatient.name }
            );
          }
        }
        for (const n of names) {
          const norm = normalizeName(n);
          if (knownRelatives.includes(norm)) {
            addFinding(
              "HIGH",
              "NAME_WRONG_PERSON",
              `${rp}.name`,
              `Extracted Patient name "${n}" matches a known relative/companion rather than the patient.`,
              "Replace Patient.name with the actual patient's EHR demographic name.",
              { current: n }
            );
          }
          if (ctxPractitioner && typeof ctxPractitioner.name === "string" && normalizeName(ctxPractitioner.name) === norm) {
            addFinding(
              "HIGH",
              "NAME_WRONG_PERSON",
              `${rp}.name`,
              `Extracted Patient name "${n}" matches the practitioner name.`,
              "Replace Patient.name with the actual patient's EHR demographic name.",
              { current: n }
            );
          }
        }
      }

      if (typeof res.birthDate === "string") {
        checkDateField(res.birthDate, `${rp}.birthDate`, { allowPartial: false, label: "Patient.birthDate" });
      } else if (ctxPatient && typeof ctxPatient.birthDate === "string") {
        addFinding(
          "MEDIUM",
          "PATIENT_MISSING_BIRTHDATE",
          `${rp}.birthDate`,
          "Patient.birthDate is missing (Corti does not compute birthDate from an age like '58-year-old').",
          `Supply patient.birthDate ("${ctxPatient.birthDate}") in the Corti request.`,
          { expected: ctxPatient.birthDate }
        );
      }

      const ids = Array.isArray(res.identifier) ? res.identifier : [];
      if (ids.length === 0) {
        addFinding(
          "HIGH",
          "ID_MISSING_IDENTIFIER",
          `${rp}.identifier`,
          "Patient resource has no business identifier.",
          "Pass patient.identifier from your EHR so conditional creates link to the existing patient record."
        );
      } else {
        for (let k = 0; k < ids.length; k += 1) {
          checkIdentifier(ids[k] && ids[k].value, `${rp}.identifier[${k}].value`, ctxPatient && ctxPatient.identifier, "Patient");
        }
      }
      if (typeof res.id === "string") {
        checkIdentifier(res.id, `${rp}.id`, ctxPatient && ctxPatient.identifier, "Patient");
      }
    }

    // 2. Encounter checks
    if (rt === "Encounter") {
      if (res.status === "in-progress") {
        const expectedStatus = ctxEncounter && typeof ctxEncounter.status === "string" ? ctxEncounter.status : "finished";
        addFinding(
          noteFinalized ? "HIGH" : "MEDIUM",
          "STATUS_DEFAULT_IN_PROGRESS",
          `${rp}.status`,
          'Encounter.status is "in-progress" (Corti default when note does not explicitly state status; finalized notes/discharge summaries should not look ongoing).',
          `Verify visit status and set encounter.status (e.g. "${expectedStatus}") in the Corti request or review gate.`,
          { current: "in-progress", expected: expectedStatus }
        );
      } else if (res.status === "unknown") {
        addFinding(
          "MEDIUM",
          "STATUS_UNKNOWN",
          `${rp}.status`,
          'Encounter.status is "unknown".',
          "Supply known encounter.status from your scheduling/EHR system."
        );
      }

      if (hasDataAbsentReason(res.class) || !res.class || (!res.class.code && !hasDataAbsentReason(res.class))) {
        addFinding(
          "MEDIUM",
          "ENCOUNTER_CLASS_ABSENT",
          `${rp}.class`,
          "Encounter.class is missing or carries data-absent-reason (setting not explicitly stated in note).",
          "Supply encounter.class (e.g. ambulatory, inpatient, emergency, virtual) from your EHR."
        );
      }

      if (res.period && typeof res.period === "object") {
        if (res.period.start) checkDateField(res.period.start, `${rp}.period.start`, { requireTimeWithTz: true, label: "Encounter.period.start" });
        if (res.period.end) checkDateField(res.period.end, `${rp}.period.end`, { requireTimeWithTz: true, label: "Encounter.period.end" });
      }

      const ids = Array.isArray(res.identifier) ? res.identifier : [];
      if (ids.length === 0) {
        addFinding(
          "HIGH",
          "ID_MISSING_IDENTIFIER",
          `${rp}.identifier`,
          "Encounter resource has no business identifier.",
          "Pass encounter.identifier from your EHR so clinical resources link to the right visit."
        );
      } else {
        for (let k = 0; k < ids.length; k += 1) {
          checkIdentifier(ids[k] && ids[k].value, `${rp}.identifier[${k}].value`, ctxEncounter && ctxEncounter.identifier, "Encounter");
        }
      }
      if (typeof res.id === "string") {
        checkIdentifier(res.id, `${rp}.id`, ctxEncounter && ctxEncounter.identifier, "Encounter");
      }

      if (isTransaction && entry.request && !entry.request.ifNoneExist) {
        addFinding(
          "LOW",
          "BUNDLE_TX_NO_IFNONEEXIST",
          `${rp} (request.ifNoneExist)`,
          "Encounter transaction entry lacks request.ifNoneExist conditional create.",
          "Include request.ifNoneExist keyed on Encounter.identifier to avoid duplicate encounters."
        );
      }
    }

    // 3. Status checks on finalized clinical documents/reports/observations
    if (["DiagnosticReport", "Composition", "Observation"].includes(rt)) {
      if (["preliminary", "registered"].includes(res.status) && noteFinalized) {
        addFinding(
          "HIGH",
          "STATUS_PRELIMINARY",
          `${rp}.status`,
          `${rt}.status is "${res.status}" on a finalized note.`,
          'Confirm clinical sign-off and update status to "final" before EHR commit.',
          { current: res.status, expected: "final" }
        );
      }
    }

    // 4. Date checks across clinical resources
    if (typeof res.effectiveDateTime === "string") {
      checkDateField(res.effectiveDateTime, `${rp}.effectiveDateTime`, { requireTimeWithTz: true, label: `${rt}.effectiveDateTime` });
    }
    if (res.effectivePeriod && typeof res.effectivePeriod === "object") {
      if (res.effectivePeriod.start) checkDateField(res.effectivePeriod.start, `${rp}.effectivePeriod.start`, { requireTimeWithTz: true, label: `${rt}.effectivePeriod.start` });
      if (res.effectivePeriod.end) checkDateField(res.effectivePeriod.end, `${rp}.effectivePeriod.end`, { requireTimeWithTz: true, label: `${rt}.effectivePeriod.end` });
    }
    if (typeof res.onsetDateTime === "string") {
      checkDateField(res.onsetDateTime, `${rp}.onsetDateTime`, { allowPartial: true, label: `${rt}.onsetDateTime` });
    }
    if (typeof res.onsetString === "string" && res.onsetString.trim()) {
      const osVal = res.onsetString.trim();
      if (AMBIGUOUS_SLASH_OR_DMY.test(osVal)) {
        addFinding(
          "HIGH",
          "DATE_AMBIGUOUS",
          `${rp}.onsetString`,
          `${rt}.onsetString contains ambiguous non-ISO date "${osVal}" (could be DD/MM or MM/DD).`,
          "Disambiguate against the source chart and convert to ISO 8601 onsetDateTime.",
          { value: osVal }
        );
      } else {
        addFinding(
          "LOW",
          "DATE_UNSTRUCTURED_ONSET",
          `${rp}.onsetString`,
          `${rt}.onsetString uses free-text date "${osVal}".`,
          "Convert to structured ISO onsetDateTime if an exact date is available in the EHR.",
          { value: osVal }
        );
      }
    }
    if (typeof res.abatementDateTime === "string") {
      checkDateField(res.abatementDateTime, `${rp}.abatementDateTime`, { allowPartial: true, label: `${rt}.abatementDateTime` });
    }
    if (typeof res.recordedDate === "string") {
      checkDateField(res.recordedDate, `${rp}.recordedDate`, { allowPartial: false, label: `${rt}.recordedDate` });
    }
    if (typeof res.performedDateTime === "string") {
      checkDateField(res.performedDateTime, `${rp}.performedDateTime`, { requireTimeWithTz: true, label: `${rt}.performedDateTime` });
    }
    if (res.performedPeriod && typeof res.performedPeriod === "object") {
      if (res.performedPeriod.start) checkDateField(res.performedPeriod.start, `${rp}.performedPeriod.start`, { requireTimeWithTz: true, label: `${rt}.performedPeriod.start` });
      if (res.performedPeriod.end) checkDateField(res.performedPeriod.end, `${rp}.performedPeriod.end`, { requireTimeWithTz: true, label: `${rt}.performedPeriod.end` });
    }
    if (typeof res.issued === "string") {
      checkDateField(res.issued, `${rp}.issued`, { requireTimeWithTz: true, label: `${rt}.issued` });
    }
    if (typeof res.date === "string" && ["Composition", "FamilyMemberHistory"].includes(rt)) {
      checkDateField(res.date, `${rp}.date`, { allowPartial: false, label: `${rt}.date` });
    }

    // 5. Required references & dangling reference checks
    if (["Condition", "Observation", "Procedure", "DiagnosticReport", "Composition"].includes(rt)) {
      if (!res.subject || typeof res.subject.reference !== "string" || !res.subject.reference.trim()) {
        addFinding(
          "HIGH",
          "REF_MISSING_REQUIRED",
          `${rp}.subject`,
          `${rt} is missing required subject.reference.`,
          "Link subject.reference to the Patient resource fullUrl or EHR Patient ID."
        );
      }
    }
    if (["AllergyIntolerance", "FamilyMemberHistory"].includes(rt)) {
      if (!res.patient || typeof res.patient.reference !== "string" || !res.patient.reference.trim()) {
        addFinding(
          "HIGH",
          "REF_MISSING_REQUIRED",
          `${rp}.patient`,
          `${rt} is missing required patient.reference.`,
          "Link patient.reference to the Patient resource fullUrl or EHR Patient ID."
        );
      }
    }
    if (["Condition", "Observation", "Procedure"].includes(rt) && encounters.length > 0) {
      if (!res.encounter || typeof res.encounter.reference !== "string" || !res.encounter.reference.trim()) {
        addFinding(
          "MEDIUM",
          "REF_MISSING_ENCOUNTER",
          `${rp}.encounter`,
          `${rt} does not reference the bundle's Encounter.`,
          "Link encounter.reference to the Encounter resource fullUrl or EHR Encounter ID."
        );
      }
    }

    const refs = collectReferences(res, rp);
    for (const ref of refs) {
      const target = ref.reference.trim();
      const isInternalCandidate = target.startsWith("urn:uuid:") || /^[A-Z][A-Za-z]+\/[A-Za-z0-9._-]+$/.test(target);
      if (isInternalCandidate && !knownRefs.has(target)) {
        addFinding(
          "HIGH",
          "REF_DANGLING",
          `${ref.path}.reference`,
          `Reference "${target}" does not resolve to any entry fullUrl or ResourceType/id in this Bundle.`,
          "Fix the reference target or include the referenced resource in the Bundle.",
          { target }
        );
      }
      // Cross-resource subject/patient display name mismatch check
      if (
        typeof ref.display === "string" &&
        ref.display.trim() &&
        (ref.path.endsWith(".subject") || ref.path.endsWith(".patient")) &&
        primaryPatientNormNames.length > 0
      ) {
        const dispNorm = normalizeName(ref.display);
        if (dispNorm && !primaryPatientNormNames.includes(dispNorm)) {
          addFinding(
            "HIGH",
            "NAME_CROSS_RESOURCE_MISMATCH",
            `${ref.path}.display`,
            `Reference display name "${ref.display}" disagrees with Patient.name ("${primaryPatientNames[0]}").`,
            "Reconcile patient identity across all resources before EHR commit.",
            { current: ref.display, expected: primaryPatientNames[0] }
          );
        }
      }
    }

    // 6. Clinical coding traps
    const codings = collectCodings(res, rp);
    const excludedCodes = new Set(Array.isArray(context.excludedCodes) ? context.excludedCodes : []);
    for (const { coding, path: cp } of codings) {
      if (!coding || typeof coding !== "object") continue;
      const sys = typeof coding.system === "string" ? coding.system.trim() : "";
      const code = typeof coding.code === "string" ? coding.code.trim() : "";
      if (!sys || !code) {
        addFinding(
          "MEDIUM",
          "CODE_MISSING_SYSTEM_OR_CODE",
          cp,
          "Coding entry is missing system or code.",
          "Ensure every FHIR coding carries both a canonical system URI and a valid code."
        );
        continue;
      }
      if (/icd-?10/i.test(sys) && ICD10_NO_DECIMAL_RE.test(code)) {
        const withDot = `${code.slice(0, 3)}.${code.slice(3)}`;
        addFinding(
          "HIGH",
          "CODE_ICD10_MISSING_DECIMAL",
          `${cp}.code`,
          `ICD-10 code "${code}" is missing its decimal point (expected "${withDot}"). Corti switched to decimal ICD-10 formatting on May 22, 2026.`,
          `Format ICD-10 code with decimal ("${withDot}") and verify against your EHR code table.`,
          { current: code, expected: withDot }
        );
      }
      if (excludedCodes.has(code)) {
        addFinding(
          "HIGH",
          "CODE_CONFLICT_CONTEXT",
          `${cp}.code`,
          `Extracted code "${code}" conflicts with structured context excludedCodes.`,
          "Clinician review required before writing conflicting code to the EHR.",
          { code }
        );
      }
      if (/snomed/i.test(sys) && NEGATED_SNOMED_CODES.has(code)) {
        const info = NEGATED_SNOMED_CODES.get(code);
        addFinding(
          "MEDIUM",
          "CODE_NEGATED_CONCEPT",
          `${cp}.code`,
          `Pre-coordinated negated/historical SNOMED code "${code}" (${info.label}) detected.`,
          info.recommended,
          { code }
        );
      }
    }
  }

  return buildReport(findings, resourceCounts, allResources.length);
}

function buildReport(findings, resourceCounts, totalResources) {
  findings.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const k = f.severity.toLowerCase();
    if (k in counts) counts[k] += 1;
  }
  const passed = counts.critical === 0 && counts.high === 0;
  const summaryLines = [
    `FHIR Review Gate: ${passed ? "PASS (review warnings if any)" : "BLOCKED — clinician review required"}`,
    `Resources: ${totalResources} (${Object.entries(resourceCounts).map(([k, v]) => `${k}=${v}`).join(", ") || "none"})`,
    `Findings: CRITICAL=${counts.critical} HIGH=${counts.high} MEDIUM=${counts.medium} LOW=${counts.low} INFO=${counts.info}`,
  ];
  for (const f of findings.slice(0, 10)) {
    summaryLines.push(`- [${f.severity}] ${f.ruleId} @ ${f.path}: ${f.message}`);
  }
  if (findings.length > 10) {
    summaryLines.push(`... and ${findings.length - 10} more findings`);
  }

  return {
    ok: true,
    passed,
    summary: {
      totalResources,
      resourceCounts,
      ...counts,
    },
    findings,
    clinicianSummary: summaryLines.join("\n"),
  };
}
