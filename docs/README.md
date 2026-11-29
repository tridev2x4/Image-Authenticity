# Image Authenticity & Forensics Platform

A Java/Spring Boot image-forensics service that runs multiple technical
and visual analyzers and combines their findings into a structured
verification report for investigator review.

> **Disclaimer:** This platform performs forensic screening. Its risk
> score is heuristic, not the probability that an image is fake. No
> detected anomaly does not prove authenticity. Results require context
> and, where appropriate, expert review.

## Overview

The service accepts an image, computes its SHA-256 hash, executes
forensic analyzers, and combines the results through the `fuse(...)`
method.

### Current analysis flow

The orchestration shown in the service runs analyzers sequentially:

1.  Visual evidence analysis (`visualEvidenceService.analyze(file)`).
2.  JPEG / image-format check.
3.  EXIF metadata extraction.
4.  C2PA provenance validation.
5.  Error Level Analysis (ELA).
6.  Copy-move screening.
7.  Overlay detection.
8.  Noise analysis.
9.  Resampling detection.
10. Edge analysis.
11. Three additional visual evidence results.
12. Result fusion and final report generation.

``` text
Image file
   |
   v
File validation + SHA-256
   |
   v
Sequential analyzers
   |-- JPEG / image format
   |-- EXIF
   |-- C2PA
   |-- ELA
   |-- Copy-move
   |-- Overlay
   |-- Noise
   |-- Resampling
   |-- Edge
   |-- Additional visual evidence
   |
   v
fuse(name, hash, results)
   |
   v
Structured verification report
```

**Implementation note:** The current code uses `visualResults.get(0)`,
`get(1)`, and `get(2)`. Ensure the visual service always returns at
least three results and that their ordering is stable. Prefer named
analyzer IDs or constants over undocumented positional indexing.

## Analysis modules

  -----------------------------------------------------------------------
  Analyzer                            Purpose
  ----------------------------------- -----------------------------------
  `JPEG`                              Detects image format and basic
                                      properties; deeper JPEG forensic
                                      checks depend on implementation

  `EXIF`                              Extracts available camera, date,
                                      and software metadata

  `C2PA`                              Checks embedded provenance
                                      credentials and validation
                                      information

  `ELA`                               Compares JPEG recompression
                                      differences as a heuristic

  `COPY_MOVE`                         Finds repeated image blocks that
                                      may warrant investigation

  `OVERLAY_DETECTION`                 Screens for selected overlay-like
                                      visual patterns

  `NOISE_ANALYSIS`                    Evaluates local high-frequency
                                      residual variation

  `RESAMPLING_DETECTION`              Screens for periodic patterns
                                      associated with resampling

  `EDGE_ANALYSIS`                     Evaluates regional edge-density
                                      characteristics

  Visual evidence service             Provides additional visual analyzer
                                      results; document exact analyzer
                                      names and order in the
                                      implementation
  -----------------------------------------------------------------------

### C2PA interpretation

C2PA (Coalition for Content Provenance and Authenticity) can carry
signed provenance claims about creation and editing.

-   A validated signature supports the integrity of the signed manifest.
-   A matching content hash supports that the bound image content
    matches the manifest.
-   An untrusted certificate is a trust finding; it does not alone prove
    manipulation.
-   No C2PA manifest means provenance was not available through C2PA,
    not that the image is fake.
-   A C2PA AI-generation claim is provenance information, not an
    independent AI detector result.

### EXIF interpretation

EXIF may contain camera model, capture time, orientation, and software
tags. Metadata can be absent because it was never recorded or was
removed during normal editing, export, or sharing. Missing metadata is
not proof of manipulation.

### ELA and copy-move interpretation

ELA and repeated-block matching are heuristic screening techniques.
Compression differences and repeated natural patterns may produce
findings in unedited images. Review findings alongside the original
image and other evidence.

## Report fields

The final report may include:

-   `fileName` --- submitted filename.
-   `sha256` --- SHA-256 hash of the analyzed file bytes.
-   `overallAssessment` --- assessment produced by the fusion logic.
-   `forensicRiskScore` --- configured heuristic score.
-   `evidenceCoverage` --- application-calculated coverage metric.
-   `analyses` --- individual analyzer outputs.
-   `aiGenerationAssessment` --- independent AI-generation detector
    status/result, if implemented and run.
-   `provenanceTrustStatus` --- C2PA availability or trust summary.
-   `finalInterpretation` --- human-readable summary.

Each analyzer result typically contains `analyzer`, `status`,
`riskScore`, `findings`, and `details`.

Example structure:

``` json
{
  "analyzer": "C2PA",
  "status": "NOT_PRESENT",
  "riskScore": 0.0,
  "findings": ["No embedded C2PA claim found."],
  "details": {"manifestFound": false}
}
```

The example is illustrative; actual status values and details depend on
the implementation.

### Status guidance

-   `COMPLETED`: analyzer executed; does not mean the image is
    authentic.
-   `NOT_PRESENT`: a particular evidence source was not found.
-   `NOT_VERIFIABLE`: verification could not be completed.
-   `UNAVAILABLE` / `NOT_EXECUTED`: detector did not run.
-   Do not treat an unavailable analyzer as a successful zero-risk
    result.
-   Do not describe a heuristic score as a calibrated probability unless
    validated and calibrated on a suitable dataset.

## Technology and prerequisites

Confirm exact versions in the project `pom.xml` before publishing. The
project currently integrates or is configured for:

-   Java and Spring Boot
-   Jackson JSON processing
-   Java ImageIO
-   ExifTool
-   C2PA command-line tool
-   Tesseract OCR
-   Local filesystem for input and analysis artifacts

The conventional forensic analyzers are designed for CPU-based
processing. Independent AI detector models, if added, have separate
runtime and hardware requirements.

## Configuration

Example `application.yml`:

``` yaml
image-root: ${IMAGE_ROOT:../image_validation/}
max-file-bytes: 20971520

exiftool-command: "${EXIFTOOL_COMMAND:../image_validation/ExifTool/exiftool.exe}"
c2patool-command: "${C2PATOOL_COMMAND:../image_validation/c2patool/c2patool.exe}"
tesseract-command: "${TESSERACT_COMMAND:../image_validation/tesseract/tesseract.exe}"

command-timeout-seconds: 20
```

Adjust property names to match your configuration class.

### Configuration notes

-   Use environment variables for environment-specific paths.
-   Do not commit local absolute paths such as `D:/image_validation` or
    `E:/Projects/...`.
-   Relative paths resolve against the process working directory, not
    automatically against `application.yml`.
-   Ensure executables exist and are accessible to the service account.
-   Windows `.exe` paths are not portable to Linux; configure
    OS-specific paths.
-   Do not commit secrets or private credentials.

Example PowerShell environment setup:

``` powershell
$env:IMAGE_ROOT="E:/path/to/image_validation"
$env:EXIFTOOL_COMMAND="E:/path/to/image_validation/ExifTool/exiftool.exe"
$env:C2PATOOL_COMMAND="E:/path/to/image_validation/c2patool/c2patool.exe"
$env:TESSERACT_COMMAND="E:/path/to/image_validation/tesseract/tesseract.exe"
```

## External tools

### ExifTool

Used for metadata extraction. Configure the executable through
`exiftool-command`.

### C2PA tool

Used to inspect and validate C2PA manifests. Configure
`c2patool-command` and ensure command syntax matches the installed tool
version.

### Tesseract OCR

Used to extract readable text. Configure `tesseract-command` and install
the required language data.

Keep third-party binaries outside Git unless redistribution is permitted
by their licenses. Document installation steps for each supported OS.

## Build and run

Typical Maven commands (verify against your repository and wrapper):

``` bash
./mvnw clean package
```

Windows:

``` powershell
mvnw.cmd clean package
```

Without Maven Wrapper:

``` bash
mvn clean package
```

Run the packaged application:

``` bash
java -jar target/<application-jar>.jar
```

Set required environment variables before starting the application.

## Suggested workspace layout

``` text
2025-2026-Workspace/
├── image-authenticity-forensics-source/
│   ├── src/
│   ├── pom.xml
│   └── README.md
└── image_validation/
    ├── ExifTool/
    ├── c2patool/
    ├── tesseract/
    └── analysis-artifacts/
```

This is a development layout example. Configure paths for each
deployment environment.

## Security and operational guidance

-   Validate file content, not only filename extensions.
-   Enforce the configured upload-size limit.
-   Generate server-side filenames for temporary files and artifacts.
-   Use `ProcessBuilder` with executable and arguments separated; do not
    execute user-supplied command strings.
-   Apply timeouts to external processes and terminate timed-out
    processes.
-   Restrict access to uploaded images, OCR output, and forensic
    artifacts.
-   Avoid logging image contents or unnecessary personal metadata.
-   Clean up temporary files reliably.
-   Preserve original evidence and analyze a working copy where
    possible.
-   Record the original file hash and maintain chain-of-custody records
    when required.
-   Run with least-privilege filesystem and process permissions.
-   Review dependency, binary, and model licenses before redistribution.

## Limitations

This is a forensic screening and evidence-collection platform, not a
definitive authenticity certification system.

-   Heuristics can produce false positives and false negatives.
-   Natural patterns may trigger copy-move, noise, edge, or overlay
    findings.
-   Metadata may be absent or altered through ordinary workflows.
-   C2PA may be absent, invalid, or signed by an untrusted certificate.
-   AI conclusions require independent detectors that are actually
    executed and validated.
-   A report with no detected anomaly does not prove that an image is
    original.
-   Expert review and source verification may be necessary for
    investigative or legal conclusions.

## Development and contribution

Before contributing:

1.  Document each analyzer's purpose, inputs, outputs, status values,
    and limitations.
2.  Add tests for normal images, unsupported formats, malformed files,
    and external-tool failures.
3.  Test timeout handling and temporary-file cleanup.
4.  Ensure analyzer failures do not silently become positive
    authenticity claims.
5.  Document and version scoring rules.
6.  Update tests and documentation when analyzer ordering changes.
7.  Never commit sensitive evidence or private investigation images as
    test fixtures.

## License

Add the license applicable to this repository before publishing. Review
licenses for bundled or externally distributed tools and model files as
well.
