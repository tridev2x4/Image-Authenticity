# API Documentation --- Image Authenticity & Forensics Platform

This document describes the request and response format for integrating
with the Image Authenticity & Forensics Platform.

> **Implementation note:** The exact controller route, HTTP method,
> multipart field name, and response DTO depend on the Spring Boot
> controller in this repository. The examples below use a conventional
> `POST /api/v1/forensics/analyze` endpoint with a multipart field named
> `file`. Update these values to match the implemented controller before
> publishing the API as a contract.

## 1. API Overview

  -----------------------------------------------------------------------
  Property                            Value
  ----------------------------------- -----------------------------------
  API name                            Image Authenticity & Forensics API

  Purpose                             Submit an image for forensic
                                      analysis and receive a structured
                                      report

  Example endpoint                    `POST /api/v1/forensics/analyze`

  Content type                        `multipart/form-data`

  Response type                       `application/json`

  Processing model                    Synchronous request/response in the
                                      example

  Maximum file size                   20 MiB (`20971520` bytes),
                                      configurable
  -----------------------------------------------------------------------

The service calculates a SHA-256 hash, runs configured forensic
analyzers, and combines their results into a report.

## 2. Analyze Image

### Request

**Method:** `POST`\
**Example path:** `/api/v1/forensics/analyze`\
**Content-Type:** `multipart/form-data`

#### Request parameters

  ------------------------------------------------------------------------
  Name             Type                          Required Description
  ---------------- ---------------- --------------------- ----------------
  `file`           Binary file                        Yes Image file to
                                                          analyze

  `name`           String                              No Optional display
                                                          name, if
                                                          supported by the
                                                          controller
  ------------------------------------------------------------------------

The image is validated by the application. Do not rely only on the
filename extension; the service should inspect the file content and
enforce size limits.

#### cURL example

``` bash
curl -X POST "http://localhost:8021/api/v1/forensics/analyze" \
  -H "Accept: application/json" \
  -F "file=@./sample-image.jpg"
```

If the controller accepts a `name` parameter:

``` bash
curl -X POST "http://localhost:8021/api/v1/forensics/analyze" \
  -H "Accept: application/json" \
  -F "file=@./sample-image.jpg" \
  -F "name=sample-image.jpg"
```

#### JavaScript example

``` javascript
const formData = new FormData();
formData.append("file", imageFile);

const response = await fetch(
  "http://localhost:8021/api/v1/forensics/analyze",
  {
    method: "POST",
    headers: {
      Accept: "application/json"
    },
    body: formData
  }
);

const report = await response.json();

if (!response.ok) {
  throw new Error(report.message || "Image analysis failed");
}

console.log(report);
```

Do not manually set the `Content-Type` header when using browser
`FormData`; the browser adds the multipart boundary.

## 3. Successful Response

**HTTP status:** `200 OK`\
**Content-Type:** `application/json`

The following is an illustrative response based on the report structure
used by the application. Actual analyzer details and scores depend on
the submitted image and implementation.

``` json
{
  "fileName": "sample-image.jpg",
  "sha256": "0e08506dcd6525c970251d137eecde2a328ce02ecb94ef2a7884b9c1a98e1ce6",
  "overallAssessment": "NO_STRONG_ANOMALY_DETECTED",
  "forensicRiskScore": 2.49,
  "evidenceCoverage": 100.0,
  "interpretation": "No strong conventional forensic manipulation indicators detected. Independent AI-generation analysis was unavailable or not executed. Absence of detected anomalies does not prove authenticity. The forensic risk score is a heuristic indicator, not the probability that the image is fake.",
  "analyzedAt": "2026-11-28T14:26:36.278312300Z",
  "analyses": [
    {
      "analyzer": "JPEG",
      "status": "COMPLETED",
      "riskScore": 0.0,
      "findings": [],
      "details": {
        "format": "JPEG",
        "width": 1534,
        "height": 664,
        "pixelCount": 1018576,
        "isJpeg": true
      }
    },
    {
      "analyzer": "EXIF",
      "status": "COMPLETED",
      "riskScore": 0.0,
      "findings": [
        "Camera metadata unavailable; it may have been stripped or never recorded."
      ],
      "details": {
        "cameraInformationPresent": false,
        "softwareTagPresent": false
      }
    },
    {
      "analyzer": "C2PA",
      "status": "NOT_PRESENT",
      "riskScore": 0.0,
      "findings": [
        "No embedded C2PA claim found. Absence of credentials is not evidence of manipulation."
      ],
      "details": {
        "manifestFound": false,
        "exitCode": 1
      }
    },
    {
      "analyzer": "ELA",
      "status": "COMPLETED",
      "riskScore": 0.0,
      "findings": [
        "ELA is a heuristic; recompression and image content can create differences."
      ],
      "details": {
        "meanChannelDifference": 0.7513,
        "maxRgbDifference": 60,
        "jpegQuality": 90,
        "brightSampleRatio": 0.0
      }
    },
    {
      "analyzer": "COPY_MOVE",
      "status": "COMPLETED",
      "riskScore": 0.5513,
      "findings": [
        "Repeated distant exact blocks found; natural patterns may also match."
      ],
      "details": {
        "method": "Exact-block SHA-256 baseline",
        "uniqueBlocks": 7074,
        "repeatedBlockHashes": 13
      }
    }
  ],
  "aiGenerationAssessment": "AI_GENERATION_ANALYSIS_UNAVAILABLE",
  "provenanceTrustStatus": "C2PA_NOT_AVAILABLE",
  "finalInterpretation": "No strong conventional forensic manipulation indicators were detected. Independent AI-generation analysis was unavailable, and no usable C2PA provenance information was available. Expert review may be required."
}
```

The `analyses` array above is shortened for readability. In a real
response, it may contain all analyzer results, including overlay, noise,
resampling, edge, geometry, text, heatmap, and other visual evidence
modules.

## 4. Response Field Reference

### Top-level fields

  --------------------------------------------------------------------------
  Field                      Type                    Description
  -------------------------- ----------------------- -----------------------
  `fileName`                 String                  Name of the analyzed
                                                     image

  `sha256`                   String                  SHA-256 hash of the
                                                     analyzed file bytes

  `overallAssessment`        String                  Overall classification
                                                     produced by
                                                     result-fusion logic

  `forensicRiskScore`        Number                  Heuristic risk score
                                                     produced by the
                                                     configured fusion rules

  `evidenceCoverage`         Number                  Application-defined
                                                     measure of analyzer
                                                     coverage

  `interpretation`           String                  Human-readable summary
                                                     of the analysis

  `analyzedAt`               ISO-8601 timestamp      Time the analysis
                                                     report was generated

  `analyses`                 Array                   Individual analyzer
                                                     results

  `aiGenerationAssessment`   String                  Independent
                                                     AI-generation analysis
                                                     result/status, if
                                                     implemented

  `provenanceTrustStatus`    String                  Summary of C2PA
                                                     provenance availability
                                                     or trust

  `finalInterpretation`      String                  Final interpretation
                                                     generated by the
                                                     application
  --------------------------------------------------------------------------

### Analyzer result fields

  -----------------------------------------------------------------------
  Field                   Type                    Description
  ----------------------- ----------------------- -----------------------
  `analyzer`              String                  Analyzer identifier,
                                                  such as `JPEG`, `EXIF`,
                                                  `C2PA`, `ELA`

  `status`                String                  Execution or evidence
                                                  status

  `riskScore`             Number                  Analyzer-specific
                                                  heuristic score

  `findings`              Array of strings        Human-readable findings

  `details`               Object                  Analyzer-specific
                                                  measurements, metadata,
                                                  and flags
  -----------------------------------------------------------------------

The `details` object is intentionally analyzer-specific. Clients should
not assume that every analyzer returns the same keys.

## 5. Common Analyzer Status Values

  -----------------------------------------------------------------------
  Status                              Meaning
  ----------------------------------- -----------------------------------
  `COMPLETED`                         Analyzer executed and returned a
                                      result

  `NOT_PRESENT`                       Evidence source, such as a C2PA
                                      manifest, was not found

  `NOT_VERIFIABLE`                    Verification could not be completed

  `UNSUPPORTED`                       File format or input is not
                                      supported by that analyzer

  `ERROR`                             Analyzer encountered an error, if
                                      used by the implementation

  `UNAVAILABLE`                       Analyzer dependency or capability
                                      was unavailable, if used

  `NOT_EXECUTED`                      Analyzer was not run
  -----------------------------------------------------------------------

A `COMPLETED` status does not mean the image is authentic. `NOT_PRESENT`
is not equivalent to manipulation. A failed or unavailable analyzer must
not be interpreted as a successful verification.

## 6. Error Responses

The exact error body depends on the application's exception handling
(`@ControllerAdvice`, Spring Boot defaults, or controller-specific
responses). The following examples are recommended response shapes;
align them with the actual implementation.

### 400 Bad Request --- Invalid request

``` json
{
  "timestamp": "2026-11-28T14:26:36Z",
  "status": 400,
  "error": "Bad Request",
  "message": "No image file was provided.",
  "path": "/api/v1/forensics/analyze"
}
```

Possible causes: - Required multipart field is missing. - Empty file was
submitted. - File cannot be parsed as an image. - Request parameters are
invalid.

### 413 Payload Too Large --- File exceeds limit

``` json
{
  "timestamp": "2026-11-28T14:26:36Z",
  "status": 413,
  "error": "Payload Too Large",
  "message": "Uploaded file exceeds the maximum allowed size of 20 MiB.",
  "path": "/api/v1/forensics/analyze"
}
```

### 415 Unsupported Media Type --- Unsupported file

``` json
{
  "timestamp": "2026-11-28T14:26:36Z",
  "status": 415,
  "error": "Unsupported Media Type",
  "message": "The uploaded file format is not supported.",
  "path": "/api/v1/forensics/analyze"
}
```

### 500 Internal Server Error --- Unexpected failure

``` json
{
  "timestamp": "2026-11-28T14:26:36Z",
  "status": 500,
  "error": "Internal Server Error",
  "message": "Image analysis could not be completed.",
  "path": "/api/v1/forensics/analyze"
}
```

Avoid returning stack traces, local filesystem paths, command-line
output, or sensitive metadata to API clients. Keep detailed diagnostics
in protected server logs.

## 7. Integration and Client Guidance

-   Use the returned `sha256` to identify the exact file analyzed.
-   Preserve the original file separately from any resized,
    recompressed, or transformed copy.
-   Display analyzer findings and statuses individually; do not rely
    only on the overall score.
-   Treat the score as a heuristic, not a probability.
-   Show unavailable AI analysis clearly rather than implying that AI
    detection passed.
-   Treat missing EXIF or C2PA as unavailable provenance, not proof of
    tampering.
-   Restrict access to reports and image artifacts because they may
    contain sensitive information.

## 8. API Contract Checklist Before Publishing

Confirm these details against the actual Spring Boot controller:

-   [ ] Actual route and HTTP method
-   [ ] Multipart parameter name (`file` or another name)
-   [ ] Whether `name` is accepted as a request parameter
-   [ ] Actual maximum upload size and HTTP status for oversized files
-   [ ] Actual response DTO fields and timestamp format
-   [ ] Actual error response schema
-   [ ] Authentication and authorization requirements
-   [ ] CORS policy for browser clients
-   [ ] Whether analysis is synchronous or asynchronous
-   [ ] Whether artifact paths are returned and how access is protected

## 9. Versioning

For a public or multi-client API, version the route (for example,
`/api/v1`) and document backward-incompatible changes. Keep analyzer
identifiers and status values stable where possible. If the response
schema changes, update this document and any API contract tests.
