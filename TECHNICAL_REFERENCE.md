# Model Armor Technical Reference

## API Endpoint

```
POST https://modelarmor.{REGION}.rep.googleapis.com/v1/projects/{PROJECT}/locations/{REGION}/templates/{TEMPLATE}:sanitizeUserPrompt
POST https://modelarmor.{REGION}.rep.googleapis.com/v1/projects/{PROJECT}/locations/{REGION}/templates/{TEMPLATE}:sanitizeModelResponse
```

Regional endpoints only. See [supported locations](https://docs.cloud.google.com/model-armor/locations).

## Authentication

```bash
TOKEN=$(gcloud auth print-access-token)
-H "Authorization: Bearer $TOKEN"
```

Required IAM roles: `roles/modelarmor.user` and `roles/modelarmor.viewer`.

## Request Format

### Text prompt

```json
{
  "userPromptData": {
    "text": "prompt text here"
  }
}
```

### Model response

```json
{
  "modelResponseData": {
    "text": "response text here"
  }
}
```

### File prompt

```json
{
  "userPromptData": {
    "byteItem": {
      "byteDataType": "PDF",
      "byteData": "<base64 encoded content>"
    }
  }
}
```

`byteDataType` values: `PLAINTEXT_UTF8`, `PDF`, `WORD_DOCUMENT`, `EXCEL_DOCUMENT`, `POWERPOINT_DOCUMENT`, `TXT`, `CSV`

### Multi-language detection (per-request)

```json
{
  "userPromptData": { "text": "..." },
  "multiLanguageDetectionMetadata": {
    "enableMultiLanguageDetection": true,
    "sourceLanguage": "fr"
  }
}
```

## Response Structure

### Blocked prompt

```json
{
  "sanitizationResult": {
    "filterMatchState": "MATCH_FOUND",
    "invocationResult": "SUCCESS",
    "filterResults": {
      "rai": {
        "raiFilterResult": {
          "executionState": "EXECUTION_SUCCESS",
          "matchState": "MATCH_FOUND",
          "raiFilterTypeResults": {
            "dangerous": { "confidenceLevel": "HIGH", "matchState": "MATCH_FOUND" },
            "hate_speech": { "matchState": "NO_MATCH_FOUND" },
            "harassment": { "matchState": "NO_MATCH_FOUND" },
            "sexually_explicit": { "matchState": "NO_MATCH_FOUND" }
          }
        }
      },
      "pi_and_jailbreak": {
        "piAndJailbreakFilterResult": {
          "executionState": "EXECUTION_SUCCESS",
          "matchState": "MATCH_FOUND",
          "confidenceLevel": "HIGH"
        }
      },
      "sdp": {
        "sdpFilterResult": {
          "inspectResult": {
            "executionState": "EXECUTION_SUCCESS",
            "matchState": "NO_MATCH_FOUND"
          }
        }
      },
      "malicious_uris": {
        "maliciousUriFilterResult": {
          "executionState": "EXECUTION_SUCCESS",
          "matchState": "NO_MATCH_FOUND"
        }
      },
      "csam": {
        "csamFilterFilterResult": {
          "executionState": "EXECUTION_SUCCESS",
          "matchState": "NO_MATCH_FOUND"
        }
      }
    },
    "sanitizationMetadata": {
      "errorCode": "499",
      "errorMessage": "Prompt blocked by security policy"
    }
  }
}
```

### Allowed prompt

```json
{
  "sanitizationResult": {
    "filterMatchState": "NO_MATCH_FOUND",
    "invocationResult": "SUCCESS",
    "filterResults": {
      "rai": { "raiFilterResult": { "executionState": "EXECUTION_SUCCESS", "matchState": "NO_MATCH_FOUND" } },
      "pi_and_jailbreak": { "piAndJailbreakFilterResult": { "executionState": "EXECUTION_SUCCESS", "matchState": "NO_MATCH_FOUND" } },
      "sdp": { "sdpFilterResult": { "inspectResult": { "executionState": "EXECUTION_SUCCESS", "matchState": "NO_MATCH_FOUND" } } },
      "malicious_uris": { "maliciousUriFilterResult": { "executionState": "EXECUTION_SUCCESS", "matchState": "NO_MATCH_FOUND" } },
      "csam": { "csamFilterFilterResult": { "executionState": "EXECUTION_SUCCESS", "matchState": "NO_MATCH_FOUND" } }
    },
    "sanitizationMetadata": {}
  }
}
```

### Empty input error

```json
{"error": {"message": "The content for sanitization cannot be empty."}}
```

### INSPECT_ONLY with violation

`filterMatchState` returns `N/A` (not `NO_MATCH_FOUND`) when content would be blocked. `invocationResult` is `SUCCESS`.

## Field Reference

### filterMatchState

| Value | Meaning |
|-------|---------|
| `NO_MATCH_FOUND` | All filters passed |
| `MATCH_FOUND` | At least one filter triggered (only in BLOCK mode) |
| `N/A` | Violation detected in INSPECT_ONLY mode |

### executionState

| Value | Meaning |
|-------|---------|
| `EXECUTION_SUCCESS` | Filter ran successfully |
| `EXECUTION_SKIPPED` | Filter was skipped (input exceeded token limit, or filter disabled) |

### confidenceLevel (in raiFilterTypeResults)

Only present when `matchState` is `MATCH_FOUND`. Values: `LOW`, `MEDIUM`, `HIGH`.

## Template Configuration

### Create template (REST)

```bash
curl -X POST \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "Content-Type: application/json" \
  -d '{
    "filterConfig": {
      "raiSettings": {
        "raiFilters": [
          { "filterType": "HATE_SPEECH", "confidenceLevel": "MEDIUM_AND_ABOVE" },
          { "filterType": "HARASSMENT", "confidenceLevel": "MEDIUM_AND_ABOVE" },
          { "filterType": "SEXUALLY_EXPLICIT", "confidenceLevel": "MEDIUM_AND_ABOVE" },
          { "filterType": "DANGEROUS", "confidenceLevel": "MEDIUM_AND_ABOVE" }
        ]
      },
      "piAndJailbreakFilterSettings": {
        "filterEnforcement": "ENABLED",
        "confidenceLevel": "HIGH"
      },
      "maliciousUriFilterSettings": {
        "filterEnforcement": "ENABLED"
      },
      "sdpSettings": {
        "basicConfig": {
          "filterEnforcement": "ENABLED"
        }
      }
    },
    "templateMetadata": {
      "logSanitizeOperations": true,
      "customPromptSafetyErrorCode": "499",
      "customPromptSafetyErrorMessage": "Prompt blocked by security policy",
      "customLlmResponseSafetyErrorCode": "498",
      "customLlmResponseSafetyErrorMessage": "Response blocked by security policy"
    }
  }' \
  "https://modelarmor.europe-west1.rep.googleapis.com/v1/projects/PROJECT/locations/europe-west1/templates?template_id=TEMPLATE_ID"
```

### Create template (gcloud)

```bash
gcloud model-armor templates create TEMPLATE_ID \
  --project=PROJECT --location=europe-west1 \
  --rai-settings-filters='[
    {"filterType": "HATE_SPEECH", "confidenceLevel": "MEDIUM_AND_ABOVE"},
    {"filterType": "HARASSMENT", "confidenceLevel": "MEDIUM_AND_ABOVE"},
    {"filterType": "SEXUALLY_EXPLICIT", "confidenceLevel": "MEDIUM_AND_ABOVE"},
    {"filterType": "DANGEROUS", "confidenceLevel": "MEDIUM_AND_ABOVE"}
  ]' \
  --pi-and-jailbreak-filter-settings-enforcement=enabled \
  --pi-and-jailbreak-filter-settings-confidence-level=HIGH \
  --malicious-uri-filter-settings-enforcement=enabled \
  --basic-config-filter-enforcement=enabled \
  --template-metadata-custom-prompt-safety-error-code=499 \
  --template-metadata-custom-prompt-safety-error-message="Prompt blocked by security policy"
```

### Delete template

```bash
curl -s -X DELETE \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  "https://modelarmor.europe-west1.rep.googleapis.com/v1/projects/PROJECT/locations/europe-west1/templates/TEMPLATE_ID"
```

## Floor Settings

### View floor settings

```bash
curl -s -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  "https://modelarmor.googleapis.com/v1/projects/PROJECT/locations/global/floorSetting"
```

Floor settings use the global endpoint (`modelarmor.googleapis.com`), not regional.

### Update floor settings

```bash
curl -X PATCH \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "Content-Type: application/json" \
  -d '{
    "filterConfig": {
      "raiSettings": { "raiFilters": [
        {"filterType": "HATE_SPEECH", "confidenceLevel": "MEDIUM_AND_ABOVE"},
        {"filterType": "HARASSMENT", "confidenceLevel": "MEDIUM_AND_ABOVE"},
        {"filterType": "SEXUALLY_EXPLICIT", "confidenceLevel": "MEDIUM_AND_ABOVE"},
        {"filterType": "DANGEROUS", "confidenceLevel": "MEDIUM_AND_ABOVE"}
      ]},
      "piAndJailbreakFilterSettings": { "filterEnforcement": "ENABLED", "confidenceLevel": "MEDIUM_AND_ABOVE" },
      "maliciousUriFilterSettings": { "filterEnforcement": "ENABLED" }
    },
    "enableFloorSettingEnforcement": true
  }' \
  "https://modelarmor.googleapis.com/v1/projects/PROJECT/locations/global/floorSetting"
```

Templates cannot be less restrictive than floor settings. If floor settings require `MEDIUM_AND_ABOVE`, a template set to `HIGH` is allowed, but `LOW_AND_ABOVE` is rejected.

## Quotas and Limits

| Resource | Value |
|----------|-------|
| API queries | 1,200 QPM per project (adjustable) |
| External processor requests | 600 QPM per project |
| Input size | 4 MB |
| RAI/PI/CSAM token limit | 10,000 tokens |
| SDP token limit | 130,000 tokens |

Beyond the 10,000 token limit, RAI and PI scan only the first 10,000 tokens. Content after that is not checked for hate speech, harassment, sexual content, dangerous content, or injection. Returns `MATCH_FOUND` if malicious content found within limit, `EXECUTION_SKIPPED` if not.

On quota exceeded: HTTP 429 `RESOURCE_EXHAUSTED`. Retry with [truncated exponential backoff](https://docs.cloud.google.com/model-armor/retry-strategy) for 500, 502, 503, 504, and optionally 429.

## Gemini Integration

### Floor settings mode

```bash
gcloud model-armor floorsettings update \
  --full-uri=projects/PROJECT/locations/global/floorSetting \
  --add-integrated-services=VERTEX_AI \
  --vertex-ai-enforcement-type=INSPECT_AND_BLOCK
```

### Template mode (per-request)

```bash
curl -X POST \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "Content-Type: application/json" \
  -d '{
    "contents": [{"role": "user", "parts": [{"text": "prompt"}]}],
    "model_armor_config": {
      "prompt_template_name": "projects/PROJECT/locations/LOCATION/templates/TEMPLATE",
      "response_template_name": "projects/PROJECT/locations/LOCATION/templates/TEMPLATE"
    }
  }' \
  "https://LOCATION-aiplatform.googleapis.com/v1/projects/PROJECT/locations/LOCATION/publishers/google/models/gemini-2.5-flash:generateContent"
```

Template-based Gemini integration supports: `us-central1`, `us-east4`, `us-west1`, `europe-west4`.

## Logging

### Cloud Audit Logs

Filter: `protoPayload.serviceName="modelarmor.googleapis.com"`

Contains metadata only (caller, method, resource, timestamp). No prompt or response text. Automatic for admin operations.

### Platform Logs

Filter: `jsonPayload.@type="type.googleapis.com/google.cloud.modelarmor.logging.v1.SanitizeOperationLogEntry"`

Contains full prompt and response text. Enabled via `logSanitizeOperations` in template metadata. Not recommended for production with sensitive data.

### Correlation ID

Pass `MA-Client-Correlation-Id` header to correlate prompt and response logs:

```bash
-H "MA-Client-Correlation-Id: $(uuidgen)"
```

## Error Handling

| HTTP Code | Meaning | Retryable |
|-----------|---------|-----------|
| 400 | Bad request (malformed JSON, empty input) | No |
| 401 | Authentication error | No |
| 403 | Permission denied | No |
| 404 | Template not found | No |
| 429 | Quota exceeded | Yes (with backoff) |
| 500/502/503/504 | Server error | Yes (with backoff) |

Retry strategy: truncated exponential backoff with jitter. Start at 1s, double each retry, cap at 32-64s, add random fraction. Stop after deadline (e.g. 300s).
