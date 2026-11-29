# Image Authenticity Forensics – Spring Boot source

## Stack
- Java 21 / Spring Boot 3.4.5
- ExifTool for EXIF extraction (optional external executable)
- c2patool CLI adapter for C2PA inspection (optional external executable)
- Java ImageIO for JPEG characteristics and ELA-style recompression differences
- Exact repeated-block SHA-256 baseline for copy-move candidate detection
- Java-based screening modules for overlay candidates, local noise variation, resampling periodicity and edge-density variation

## Run
1. Install Java 21 and Maven 3.9+.
2. Install ExifTool and a compatible c2patool; check `exiftool -ver` and `c2patool --help`.
3. Set image directory and start:
   ```bash
   export IMAGE_ROOT=/opt/image-authenticity/input
   mkdir -p "$IMAGE_ROOT"
   mvn clean test
   mvn spring-boot:run
   ```
4. Put `photo.jpg` inside that directory and call:
   ```bash
   curl -X POST 'http://localhost:8021/image-authenticity/api/v1/forensics/analyze-local?fileName=photo.jpg'
   ```

## Analyzer modules
- `JPEG`, `EXIF`, `C2PA`, `ELA`, `COPY_MOVE` – existing analyzers.
- `OVERLAY_DETECTION` – saturation mask and long colored-line candidate screening.
- `NOISE_ANALYSIS` – tile-based high-frequency residual variation screening.
- `RESAMPLING_DETECTION` – row/column gradient periodicity screening.
- `EDGE_ANALYSIS` – tile edge-density variation screening.

Advanced modules downsample images to a maximum dimension of 1800 pixels to bound CPU and memory use. Their results are indicators for human review, not proof that an image has been modified. Scene content, camera processing, lighting, sharpening, denoising, compression and legitimate annotations can trigger similar signals. They do not reliably identify who added an overlay or when it was added.

## Risk and coverage
The fusion weights are heuristic and must be calibrated using a representative, labelled dataset before operational use. `INCONCLUSIVE` is returned when evidence coverage is below 80%; unavailable analyzers are excluded from the risk calculation and reduce coverage. A low score is not a probability of authenticity.

## Important limitations
- C2PA output parsing is version-dependent. Production must validate manifest signature, asset binding, certificate chain and trusted identity lists with a maintained SDK/trust store.
- ELA is not proof of editing.
- Copy-move is an exact repeated-block baseline; it misses transformed/recompressed copies and can flag natural repeated patterns.
- Overlay, noise, resampling and edge modules are screening heuristics and may produce false positives/negatives.
- AI-generated image detection is not yet integrated.
- Add authentication, authorization, audit, sandboxed decoding, malware scanning, symlink-safe directory operations, rate/concurrency limits, tests, monitoring and score calibration before production.

## Visual evidence additions

This revision adds:

- `GEOMETRY_DETECTION`: connected components from a saturated-color mask, with candidate bounds and elongated-component screening.
- `TEXT_DETECTION`: optional Tesseract OCR. Configure `forensics.tesseract-command`; if Tesseract is not installed, this analyzer returns `NOT_VERIFIABLE` without failing the request.
- `HEATMAP_GENERATION`: writes a PNG screening heatmap under the configured artifact directory. Green pixels indicate saturated-color candidates, not confirmed edits.

Configuration:

```yaml
forensics:
  artifact-root: ${FORENSICS_ARTIFACT_ROOT:D:/image_validation/analysis-artifacts}
  tesseract-command: ${TESSERACT_COMMAND:tesseract}
  ocr-timeout-seconds: 30
```

The heatmap analyzer has zero fusion weight because it is a visualization artifact, not independent forensic evidence. Geometry and OCR have low weights; all weights remain normalized to 1.0. OCR text output and heatmap files may contain sensitive image-derived information, so protect the artifact directory and apply retention/access controls.

These are screening heuristics. Connected components are not a full Hough transform or semantic polygon detector, OCR cannot establish when text was added, and a heatmap does not prove manipulation. Validate thresholds against a labeled dataset before production use.
