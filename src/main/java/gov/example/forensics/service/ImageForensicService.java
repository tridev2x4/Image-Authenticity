package gov.example.forensics.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import gov.example.forensics.model.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import javax.imageio.*;
import javax.imageio.stream.ImageInputStream;
import javax.imageio.stream.ImageOutputStream;
import java.awt.image.BufferedImage;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

@Service
public class ImageForensicService {
	
 @Value("${forensics.image-root}") 
 private String imageRoot;
 
 @Value("${forensics.max-file-bytes:20971520}") 
 private long maxBytes;
 
 @Value("${forensics.exiftool-command:exiftool}")
 private String exifTool;
 
 @Value("${forensics.c2patool-command:c2patool}")
 private String c2paTool;
 
 @Value("${forensics.command-timeout-seconds:20}")
 private long timeout;
 
 @Value("${forensics.ela-jpeg-quality:90}") 
 private int elaQuality;
 
 @Value("${forensics.copy-move-block-size:16}")
 private int blockSize;
 
 @Value("${forensics.copy-move-stride:8}") 
 private int stride;
 
 private final ObjectMapper mapper = new ObjectMapper();
 private final AdvancedForensicService advancedForensics;
 private final VisualEvidenceService visualEvidenceService;

 public ImageForensicService(AdvancedForensicService advancedForensics, VisualEvidenceService visualEvidenceService) {
     this.advancedForensics = advancedForensics;
     this.visualEvidenceService = visualEvidenceService;
 }


 
 public VerificationReport analyzeLocalFile(MultipartFile multipartFile)
		 throws Exception {

	 // Validate uploaded file
	 if (multipartFile == null || multipartFile.isEmpty()) {
		 throw new IllegalArgumentException("Please upload an image.");
	 }

	 // Validate file size
	 long fileSize = multipartFile.getSize();

	 if (fileSize <= 0 || fileSize > maxBytes) {
		 throw new IllegalArgumentException(
				 "Empty file or size limit exceeded."
				 );
	 }

	 // Get original filename for report
	 String name = Paths.get(
			 multipartFile.getOriginalFilename() == null
			 ? "uploaded-image"
					 : multipartFile.getOriginalFilename()
			 ).getFileName().toString();

	 // Create temporary file
	 String extension = ".tmp";

	 int dotIndex = name.lastIndexOf(".");
	 if (dotIndex >= 0) {
		 extension = name.substring(dotIndex).toLowerCase(Locale.ROOT);
	 }

	 Path file = Files.createTempFile("image-analysis-", extension);

	 try {

		 // Save uploaded image into temporary file
		 multipartFile.transferTo(file.toFile());

		 // Generate SHA-256 hash of the uploaded original image
		 String hash = sha256(file);

		 // Run forensic analysis sequentially
		 List<AnalysisResult> visualResults =
				 visualEvidenceService.analyze(file);

		 List<AnalysisResult> results = List.of(
				 jpeg(file),
				 exif(file),
				 c2pa(file),
				 ela(file),
				 copyMove(file),
				 advancedForensics.overlayDetection(file),
				 advancedForensics.noiseAnalysis(file),
				 advancedForensics.resamplingDetection(file),
				 advancedForensics.edgeAnalysis(file),
				 visualResults.get(0),
				 visualResults.get(1),
				 visualResults.get(2)
				 );

		 // Generate final verification report
		 return fuse(name, hash, results);

	 } finally {

		 // Delete temporary file after analysis
		 Files.deleteIfExists(file);
	 }
 }


private AnalysisResult jpeg(Path f) {

    try (ImageInputStream in =
                 ImageIO.createImageInputStream(f.toFile())) {

        if (in == null) {
            return result(
                    "JPEG", "UNSUPPORTED", 0,
                    "Unable to create image input stream.",
                    Map.of()
            );
        }

        Iterator<ImageReader> it = ImageIO.getImageReaders(in);

        if (!it.hasNext()) {
            return result(
                    "JPEG", "UNSUPPORTED", 0,
                    "No image reader recognized file.",
                    Map.of()
            );
        }

        ImageReader reader = it.next();

        try {
            reader.setInput(in, true, true);

            String format = reader.getFormatName();
            int width = reader.getWidth(0);
            int height = reader.getHeight(0);

            boolean isJpeg =
                    format.equalsIgnoreCase("JPEG")
                    || format.equalsIgnoreCase("JPG");

            return new AnalysisResult(
                    "JPEG",
                    "COMPLETED",
                    0,
                    isJpeg
                            ? Collections.<String>emptyList()
                            : Collections.singletonList(
                                    "Input is not JPEG; JPEG-specific interpretation is limited."
                            ),
                    Map.of(
                            "format", format,
                            "width", width,
                            "height", height,
                            "pixelCount", (long) width * height,
                            "isJpeg", isJpeg
                    )
            );

        } finally {
            reader.dispose();
        }

    } catch (Exception e) {
        return error("JPEG", e);
    }
}



private AnalysisResult exif(Path file) {
    try {
        String output = CommandRunner.run(
            List.of(
                exifTool,
                "-json",
                "-G1",
                "-a",
                "-Make",
                "-Model",
                "-DateTimeOriginal",
                "-CreateDate",
                "-GPSLatitude",
                "-GPSLongitude",
                "-Software",
                "-ModifyDate",
                file.toString()
            ),
            Duration.ofSeconds(timeout)
        );

        JsonNode root = mapper.readTree(output);

        JsonNode tags = root.isArray() && !root.isEmpty()
            ? root.get(0)
            : mapper.createObjectNode();

        Map<String, Object> details = new LinkedHashMap<>();

        tags.fields().forEachRemaining(entry ->
            details.put(entry.getKey(), entry.getValue().asText())
        );

        boolean camera = details.keySet().stream()
            .anyMatch(key ->
                key.endsWith(":Make") || key.endsWith(":Model")
            );

        boolean software = details.keySet().stream()
            .anyMatch(key -> key.endsWith(":Software"));

        details.put("cameraInformationPresent", camera);
        details.put("softwareTagPresent", software);

        List<String> findings = new ArrayList<>();

        if (!camera) {
            findings.add(
                "Camera metadata unavailable; it may have been stripped or never recorded."
            );
        }

        if (software) {
            findings.add(
                "Software tag present; this alone does not prove editing."
            );
        }

        return new AnalysisResult(
            "EXIF",
            "COMPLETED",
            software ? 10 : 0,
            findings,
            details
        );

    } catch (Exception e) {
        return error("EXIF", e);
    }
}




private AnalysisResult c2pa(Path file) {

    Path outputFile = null;

    try {

        System.out.println("========== C2PA DEBUG ==========");

        System.out.println("C2PA Executable: " + c2paTool);
        System.out.println("Image Path: " + file.toAbsolutePath());
        System.out.println("Image Exists: " + Files.exists(file));
        System.out.println("Timeout: " + timeout);

        Path executablePath = Path.of(c2paTool)
                .toAbsolutePath()
                .normalize();

        Path imagePath = file.toAbsolutePath()
                .normalize();

        if (!Files.exists(executablePath)) {
            throw new IllegalStateException(
                    "C2PA executable not found: " + executablePath
            );
        }

        if (!Files.exists(imagePath)) {
            throw new IllegalStateException(
                    "Image file not found: " + imagePath
            );
        }

        Path workingDirectory = executablePath.getParent();

        outputFile = Files.createTempFile(
                "c2pa-output-", ".json"
        );

        ProcessBuilder builder = new ProcessBuilder(
                executablePath.toString(),
                imagePath.toString()
        );

        builder.directory(workingDirectory.toFile());
        builder.redirectErrorStream(true);
        builder.redirectOutput(outputFile.toFile());

        long startTime = System.currentTimeMillis();

        Process process = builder.start();

        boolean completed = process.waitFor(
                timeout,
                TimeUnit.SECONDS
        );

        long executionTime =
                System.currentTimeMillis() - startTime;

        System.out.println(
                "C2PA Execution Time: " + executionTime + " ms"
        );

        if (!completed) {

            process.destroyForcibly();
            process.waitFor();

            throw new IllegalStateException(
                    "C2PA command timed out after "
                            + timeout + " seconds"
            );
        }

        String output = Files.readString(
                outputFile,
                StandardCharsets.UTF_8
        );

        if (process.exitValue() != 0) {

            if (output.contains("No claim found")) {

                return new AnalysisResult(
                        "C2PA",
                        "NOT_PRESENT",
                        0,
                        List.of(
                                "No embedded C2PA claim found. "
                                + "Absence of credentials is not evidence of manipulation."
                        ),
                        Map.of(
                                "manifestFound", false,
                                "exitCode", process.exitValue()
                        )
                );
            }

            throw new IllegalStateException(
                    "C2PA command failed: " + output
            );
        }

        JsonNode json = mapper.readTree(output);

        String response = json.toString()
                .toLowerCase(Locale.ROOT);

        boolean manifestFound =
                json.has("active_manifest")
                && !json.get("active_manifest").isNull();

        boolean signatureInvalid =
                response.contains("claimsignature.mismatch")
                || response.contains("signature.invalid")
                || response.contains("signature_invalid");

        boolean bindingMismatch =
                response.contains("datahash.mismatch")
                || response.contains("data_hash_mismatch")
                || response.contains("assertion.hasheduri.mismatch");

        boolean certificateUntrusted =
                response.contains("signingcredential.untrusted");

        boolean signatureValidated =
                response.contains("claimsignature.validated");

        boolean dataHashValidated =
                response.contains("assertion.datahash.match");

        String validationState = json.has("validation_state")
                ? json.get("validation_state").asText()
                : "UNKNOWN";

        List<String> findings = new ArrayList<>();

        if (!manifestFound) {

            findings.add(
                    "No active C2PA manifest identified."
            );

        } else {

            findings.add(
                    "C2PA manifest identified successfully."
            );
        }

        if (signatureValidated) {

            findings.add(
                    "C2PA claim signature validation succeeded."
            );
        }

        if (dataHashValidated) {

            findings.add(
                    "Image content hash validation succeeded."
            );
        }

        if (signatureInvalid) {

            findings.add(
                    "C2PA signature validation failure detected."
            );
        }

        if (bindingMismatch) {

            findings.add(
                    "C2PA content-binding mismatch detected."
            );
        }

        if (certificateUntrusted) {

            findings.add(
                    "Signing certificate is not trusted by the current trust configuration."
            );
        }

        int riskScore =
                (signatureInvalid ? 35 : 0)
                + (bindingMismatch ? 45 : 0);

        Map<String, Object> details = new HashMap<>();

        details.put("manifestFound", manifestFound);
        details.put("validationState", validationState);
        details.put("signatureValidated", signatureValidated);
        details.put("dataHashValidated", dataHashValidated);
        details.put("signatureFailureIndicator", signatureInvalid);
        details.put("bindingFailureIndicator", bindingMismatch);
        details.put("certificateUntrusted", certificateUntrusted);
        details.put("rawValidationJson", json);
        details.put("executionTimeMs", executionTime);

        String status = !manifestFound
                ? "NOT_PRESENT"
                : "COMPLETED";

        return new AnalysisResult(
                "C2PA",
                status,
                riskScore,
                findings,
                details
        );

    } catch (Exception e) {

        return new AnalysisResult(
                "C2PA",
                "NOT_VERIFIABLE",
                0,
                List.of(
                        "C2PA verification could not be completed. "
                        + "This is not evidence that the image is fake."
                ),
                Map.of("error", safe(e))
        );

    } finally {

        if (outputFile != null) {
            try {
                Files.deleteIfExists(outputFile);
            } catch (IOException ignored) {
                // Temporary output cleanup failed.
            }
        }
    }
}




private AnalysisResult ela(Path file) {
    try {
        BufferedImage original = ImageIO.read(file.toFile());

        if (original == null) {
            return result(
                "ELA",
                "UNSUPPORTED",
                0,
                "Image decoder could not read file.",
                Map.of()
            );
        }

        Iterator<ImageWriter> writers =
            ImageIO.getImageWritersByFormatName("jpeg");

        if (!writers.hasNext()) {
            throw new IllegalStateException("JPEG writer unavailable");
        }

        ImageWriter writer = writers.next();
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        try (ImageOutputStream imageOutput =
                 ImageIO.createImageOutputStream(bytes)) {

            writer.setOutput(imageOutput);

            ImageWriteParam writeParam = writer.getDefaultWriteParam();

            writeParam.setCompressionMode(
                ImageWriteParam.MODE_EXPLICIT
            );

            writeParam.setCompressionQuality(
                elaQuality / 100f
            );

            writer.write(
                null,
                new IIOImage(original, null, null),
                writeParam
            );

        } finally {
            writer.dispose();
        }

        BufferedImage recompressed = ImageIO.read(
            new ByteArrayInputStream(bytes.toByteArray())
        );

        long sum = 0;
        long count = 0;
        long bright = 0;
        int max = 0;

        for (int y = 0; y < original.getHeight(); y += 2) {
            for (int x = 0; x < original.getWidth(); x += 2) {

                int originalPixel = original.getRGB(x, y);
                int recompressedPixel = recompressed.getRGB(x, y);

                int difference =
                    Math.abs(
                        ((originalPixel >> 16) & 255)
                        - ((recompressedPixel >> 16) & 255)
                    )
                    + Math.abs(
                        ((originalPixel >> 8) & 255)
                        - ((recompressedPixel >> 8) & 255)
                    )
                    + Math.abs(
                        (originalPixel & 255)
                        - (recompressedPixel & 255)
                    );

                sum += difference;
                count++;

                max = Math.max(max, difference);

                if (difference > 60) {
                    bright++;
                }
            }
        }

        double mean = count == 0
            ? 0
            : (double) sum / (3 * count);

        double brightRatio = count == 0
            ? 0
            : (double) bright / count;

        double risk = Math.min(
            25,
            Math.max(
                0,
                (mean - 8) * 1.2 + brightRatio * 20
            )
        );

        return new AnalysisResult(
            "ELA",
            "COMPLETED",
            risk,
            List.of(
                "ELA is a heuristic; recompression and image content can create differences."
            ),
            Map.of(
                "jpegQuality", elaQuality,
                "meanChannelDifference", mean,
                "brightSampleRatio", brightRatio,
                "maxRgbDifference", max
            )
        );

    } catch (Exception e) {
        return error("ELA", e);
    }
}


//Exact repeated-block baseline only;
//not a robust copy-move forensic detector.
private AnalysisResult copyMove(Path file) {
 try {
     BufferedImage image = ImageIO.read(file.toFile());

     if (image == null) {
         return result(
             "COPY_MOVE",
             "UNSUPPORTED",
             0,
             "Image could not be decoded.",
             Map.of()
         );
     }

     Map<String, List<int[]>> blocks = new HashMap<>();

     // Divide the image into overlapping or non-overlapping blocks.
     for (int y = 0; y + blockSize <= image.getHeight(); y += stride) {
         for (int x = 0; x + blockSize <= image.getWidth(); x += stride) {

             String hash = blockHash(image, x, y);

             blocks.computeIfAbsent(
                 hash,
                 key -> new ArrayList<>()
             ).add(new int[]{x, y});
         }
     }

     int repeatedBlocks = 0;
     int distantPairs = 0;

     // Identify identical blocks located far apart.
     for (List<int[]> points : blocks.values()) {

         if (points.size() <= 1) {
             continue;
         }

         boolean distant = false;

         for (int i = 0; i < points.size(); i++) {
             for (int j = i + 1; j < points.size(); j++) {

                 int dx = Math.abs(
                     points.get(i)[0] - points.get(j)[0]
                 );

                 int dy = Math.abs(
                     points.get(i)[1] - points.get(j)[1]
                 );

                 if (dx > blockSize * 2 || dy > blockSize * 2) {
                     distant = true;
                     distantPairs++;
                 }
             }
         }

         if (distant) {
             repeatedBlocks++;
         }
     }

     // Calculate heuristic copy-move risk score.
     double risk = Math.min(
         30,
         (double) repeatedBlocks / Math.max(1, blocks.size()) * 300
     );

     List<String> findings = repeatedBlocks > 0
         ? List.of(
             "Repeated distant exact blocks found; natural patterns may also match."
         )
         : List.of(
             "No exact repeated blocks found; this does not rule out copy-move manipulation."
         );

     Map<String, Object> details = Map.of(
         "uniqueBlocks", blocks.size(),
         "repeatedBlockHashes", repeatedBlocks,
         "distantPairs", distantPairs,
         "method", "Exact-block SHA-256 baseline"
     );

     return new AnalysisResult(
         "COPY_MOVE",
         "COMPLETED",
         risk,
         findings,
         details
     );

 } catch (Exception e) {
     return error("COPY_MOVE", e);
 }
}



private String blockHash(BufferedImage image, int x, int y) throws Exception {

    MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");

    // Read every pixel within the specified block.
    for (int yy = y; yy < y + blockSize; yy++) {
        for (int xx = x; xx < x + blockSize; xx++) {

            int rgb = image.getRGB(xx, yy);

            // Extract and update RGB channel values.
            messageDigest.update((byte) (rgb >> 16));
            messageDigest.update((byte) (rgb >> 8));
            messageDigest.update((byte) rgb);
        }
    }

    // Generate SHA-256 hash and encode it using Base64.
    return Base64.getEncoder().encodeToString(
        messageDigest.digest()
    );
}


private VerificationReport fuse(
        String name,
        String hash,
        List<AnalysisResult> results) {

    // --------------------------------------------
    // 1. FORENSIC ANALYSIS WEIGHTS
    // --------------------------------------------

    Map<String, Double> weights = Map.ofEntries(
            Map.entry("JPEG", 0.06),
            Map.entry("EXIF", 0.06),
            Map.entry("C2PA", 0.18),
            Map.entry("ELA", 0.14),
            Map.entry("COPY_MOVE", 0.14),
            Map.entry("OVERLAY_DETECTION", 0.06),
            Map.entry("NOISE_ANALYSIS", 0.10),
            Map.entry("RESAMPLING_DETECTION", 0.10),
            Map.entry("EDGE_ANALYSIS", 0.08),
            Map.entry("GEOMETRY_DETECTION", 0.06),
            Map.entry("TEXT_DETECTION", 0.02),
            Map.entry("HEATMAP_GENERATION", 0.0)
    );

    double weightedRisk = 0;
    double completedWeight = 0;
    double totalWeight = 0;

    double aiConfidence = -1;
    double aiEditConfidence = -1;

    boolean aiGenerationClaim = false;
    boolean aiEditingClaim = false;

    boolean strongManipulationEvidence = false;

    String c2paTrustStatus = "C2PA_NOT_AVAILABLE";

    List<String> reasons = new ArrayList<>();

    // --------------------------------------------
    // 2. PROCESS INDIVIDUAL ANALYSIS RESULTS
    // --------------------------------------------

    for (AnalysisResult analysis : results) {

        String analyzer = analysis.getAnalyzer();
        String status = analysis.getStatus();

        Map<String, Object> details = analysis.getDetails();

        if (details == null) {
            details = Collections.emptyMap();
        }

        // ----------------------------------------
        // AI GENERATION DETECTION
        // ----------------------------------------

        if ("AI_GENERATION_DETECTION".equals(analyzer)
                && "COMPLETED".equals(status)) {

            Object confidence = details.get("confidence");

            if (confidence instanceof Number) {
                aiConfidence =
                        ((Number) confidence).doubleValue();
            }
        }

        // ----------------------------------------
        // AI EDITING DETECTION
        // ----------------------------------------

        if ("AI_EDIT_DETECTION".equals(analyzer)
                && "COMPLETED".equals(status)) {

            Object confidence = details.get("confidence");

            if (confidence instanceof Number) {
                aiEditConfidence =
                        ((Number) confidence).doubleValue();
            }
        }

        // ----------------------------------------
        // C2PA PROVENANCE ANALYSIS
        // ----------------------------------------

        if ("C2PA".equals(analyzer)
                && "COMPLETED".equals(status)) {

            boolean manifestFound =
                    Boolean.TRUE.equals(details.get("manifestFound"));

            boolean certificateUntrusted =
                    Boolean.TRUE.equals(details.get("certificateUntrusted"));

            boolean signatureValidated =
                    Boolean.TRUE.equals(details.get("signatureValidated"));

            boolean dataHashValidated =
                    Boolean.TRUE.equals(details.get("dataHashValidated"));

            if (manifestFound) {

                if (certificateUntrusted) {

                    c2paTrustStatus =
                            "SIGNING_CERTIFICATE_UNTRUSTED";

                } else if (signatureValidated && dataHashValidated) {

                    c2paTrustStatus =
                            "SIGNATURE_AND_CONTENT_HASH_VALIDATED";

                } else {

                    c2paTrustStatus = "NOT_FULLY_VERIFIED";
                }
            }

            // Extract raw C2PA JSON
            Object rawValidationJson =
                    details.get("rawValidationJson");

            // Extract AI-generation source type
            Object digitalSourceType =
                    findValue(rawValidationJson, "digitalSourceType");

            if (digitalSourceType != null) {

                String sourceType = digitalSourceType.toString()
                        .toLowerCase(Locale.ROOT);

                if (sourceType.contains("trainedalgorithmicmedia")) {
                    aiGenerationClaim = true;
                }
            }

            // Debug logging
            System.out.println("========== C2PA AI DEBUG ==========");

            System.out.println("Raw JSON Type: " +
                    (rawValidationJson == null
                            ? "NULL"
                            : rawValidationJson.getClass().getName()));

            System.out.println("Digital Source Type: " +
                    digitalSourceType);

            System.out.println("AI Generation Claim: " +
                    aiGenerationClaim);

            System.out.println("C2PA Trust Status: " +
                    c2paTrustStatus);

            System.out.println("===================================");
        }

        // ----------------------------------------
        // MANIPULATION INDICATORS
        // ----------------------------------------

        if (analysis.getRiskScore() >= 60
                && !"HEATMAP_GENERATION".equals(analyzer)
                && !"TEXT_DETECTION".equals(analyzer)
                && !"JPEG".equals(analyzer)
                && !"EXIF".equals(analyzer)
                && !"C2PA".equals(analyzer)) {

            strongManipulationEvidence = true;
        }

        // ----------------------------------------
        // WEIGHTED FORENSIC RISK
        // ----------------------------------------

        double weight = weights.getOrDefault(analyzer, 0.0);

        totalWeight += weight;

        boolean completed =
                "COMPLETED".equals(status)
                || "NOT_PRESENT".equals(status);

        if (completed && weight > 0) {

            double riskScore = Math.max(
                    0,
                    Math.min(100, analysis.getRiskScore())
            );

            weightedRisk += riskScore * weight;
            completedWeight += weight;
        }
    }

    // --------------------------------------------
    // 3. CALCULATE RISK AND COVERAGE
    // --------------------------------------------

    double risk = completedWeight == 0
            ? 0
            : weightedRisk / completedWeight;

    double coverage = totalWeight == 0
            ? 0
            : (completedWeight / totalWeight) * 100;

    // --------------------------------------------
    // 4. AI GENERATION ASSESSMENT
    // --------------------------------------------

    String aiGenerationAssessment;

    if (aiConfidence >= 0.85) {

        aiGenerationAssessment =
                "STRONG_AI_GENERATION_INDICATORS";

    } else if (aiConfidence >= 0.70) {

        aiGenerationAssessment =
                "POSSIBLE_AI_GENERATION_INDICATORS";

    } else if (aiGenerationClaim) {

        aiGenerationAssessment =
                "AI_GENERATED_PROVENANCE_CLAIM";

    } else if (aiConfidence >= 0) {

        aiGenerationAssessment =
                "NO_STRONG_AI_GENERATION_INDICATORS";

    } else {

        aiGenerationAssessment =
                "AI_GENERATION_ANALYSIS_UNAVAILABLE";
    }

    // --------------------------------------------
    // 5. AI EDITING ASSESSMENT
    // --------------------------------------------

    String aiEditingAssessment;

    if (aiEditConfidence >= 0.85) {

        aiEditingAssessment =
                "STRONG_AI_EDITING_INDICATORS";

    } else if (aiEditConfidence >= 0.70) {

        aiEditingAssessment =
                "POSSIBLE_AI_EDITING_INDICATORS";

    } else if (aiEditConfidence >= 0) {

        aiEditingAssessment =
                "NO_STRONG_AI_EDITING_INDICATORS";

    } else {

        aiEditingAssessment =
                "AI_EDIT_ANALYSIS_UNAVAILABLE";
    }

    // --------------------------------------------
    // 6. FINAL CLASSIFICATION
    // --------------------------------------------

    String assessment;

    if (coverage < 80) {

        assessment = "INCONCLUSIVE";

        reasons.add(
                "Insufficient forensic evidence coverage."
        );

    } else if (aiConfidence >= 0.85) {

        assessment = "AI_GENERATED_IMAGE";

        reasons.add(
                "Strong AI-generated image indicators detected by the independent AI detector."
        );

    } else if (aiConfidence >= 0.70) {

        assessment = "POSSIBLE_AI_GENERATED_IMAGE";

        reasons.add(
                "Possible AI-generation indicators detected by the independent AI detector."
        );

    } else if (aiEditConfidence >= 0.85) {

        assessment = "AI_EDITED_IMAGE";

        reasons.add(
                "Strong AI-based image editing indicators detected."
        );

    } else if (aiEditConfidence >= 0.70) {

        assessment = "POSSIBLE_AI_EDITED_IMAGE";

        reasons.add(
                "Possible AI-based editing indicators detected."
        );

    } else if (strongManipulationEvidence || risk >= 60) {

        assessment = "SUSPICIOUS_REQUIRES_REVIEW";

        reasons.add(
                "Strong forensic risk indicators detected. "
                + "Expert verification is required before confirming manipulation."
        );

    } else if (risk >= 30) {

        assessment = "SUSPICIOUS_REQUIRES_REVIEW";

        reasons.add(
                "Multiple suspicious forensic indicators detected."
        );

    } else {

        assessment = "NO_STRONG_ANOMALY_DETECTED";

        reasons.add(
                "No strong conventional forensic manipulation indicators detected."
        );
    }

    // --------------------------------------------
    // 7. ADDITIONAL OBSERVATIONS
    // --------------------------------------------

    if (aiGenerationClaim) {

        reasons.add(
                "C2PA metadata contains an AI-generation provenance claim."
        );
    }

    if ("SIGNING_CERTIFICATE_UNTRUSTED".equals(c2paTrustStatus)) {

        reasons.add(
                "C2PA signing certificate is not trusted by the current trust configuration."
        );
    }

    if (aiConfidence < 0) {

        reasons.add(
                "Independent AI-generation detector was unavailable or not executed."
        );
    }

    if (aiEditConfidence < 0) {

        reasons.add(
                "Independent AI-editing detector was unavailable or not executed."
        );
    }

    reasons.add(
            "Absence of detected anomalies does not prove authenticity."
    );

    // --------------------------------------------
    // 8. FINAL INTERPRETATION
    // --------------------------------------------

    String interpretation = String.join(" ", reasons)
            + " Forensic risk score is a heuristic indicator, "
            + "not the probability that the image is fake.";

    // --------------------------------------------
    // 9. FINAL HUMAN-READABLE CONCLUSION
    // --------------------------------------------

    String finalInterpretation = buildFinalInterpretation(
            assessment,
            risk,
            coverage,
            aiGenerationAssessment,
            aiEditingAssessment,
            c2paTrustStatus
    );

    // --------------------------------------------
    // 10. GENERATE VERIFICATION REPORT
    // --------------------------------------------

    return new VerificationReport(
            name,
            hash,
            assessment,
            round(risk),
            round(coverage),
            interpretation,
            Instant.now(),
            results,
            aiGenerationAssessment,
            c2paTrustStatus,
            finalInterpretation
    );
}


/*
private VerificationReport fuse(
        String name,
        String hash,
        List<AnalysisResult> results
) {
    // Define weights for individual forensic analysis techniques.
	Map<String, Double> weights = Map.ofEntries(
	        Map.entry("JPEG", 0.06),
	        Map.entry("EXIF", 0.06),
	        Map.entry("C2PA", 0.18),
	        Map.entry("ELA", 0.14),
	        Map.entry("COPY_MOVE", 0.14),
	        Map.entry("OVERLAY_DETECTION", 0.06),
	        Map.entry("NOISE_ANALYSIS", 0.10),
	        Map.entry("RESAMPLING_DETECTION", 0.10),
	        Map.entry("EDGE_ANALYSIS", 0.08),
	        Map.entry("GEOMETRY_DETECTION", 0.06),
	        Map.entry("TEXT_DETECTION", 0.02),
	        Map.entry("HEATMAP_GENERATION", 0.0)
	);

    double weightedRisk = 0;
    double completedWeight = 0;
    double totalWeight = 0;

    // Calculate weighted risk using completed analysis results.
    for (AnalysisResult analysis : results) {

        double weight = weights.getOrDefault(
            analysis.getAnalyzer(),
            0.0
        );

        totalWeight += weight;

        if ("COMPLETED".equals(analysis.getStatus())) {

            double riskScore = Math.max(
                0,
                Math.min(100, analysis.getRiskScore())
            );

            weightedRisk += riskScore * weight;
            completedWeight += weight;
        }
    }

    // Calculate final risk score and analysis coverage.
    double risk = completedWeight == 0
        ? 0
        : weightedRisk / completedWeight;

    double coverage = totalWeight == 0
        ? 0
        : (completedWeight / totalWeight) * 100;

    // Determine the overall forensic assessment.
    String assessment;

    if (coverage < 80) {
        assessment = "INCONCLUSIVE";
    } else if (risk >= 60) {
        assessment = "HIGH_FORENSIC_RISK_REVIEW_REQUIRED";
    } else if (risk >= 30) {
        assessment = "SUSPICIOUS_REQUIRES_REVIEW";
    } else {
        assessment = "NO_STRONG_ANOMALY_DETECTED";
    }

    return new VerificationReport(
        name,
        hash,
        assessment,
        round(risk),
        round(coverage),
        "Heuristic forensic risk indicator, not probability of fake. "
            + (coverage < 80
                ? "Evidence coverage is insufficient; authenticity remains inconclusive."
                : "No detected anomaly does not prove authenticity."),
        Instant.now(),
        results
    );
}

*/ 

private String sha256(Path file) throws Exception {

    // Initialize SHA-256 message digest.
    MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");

    // Read the file using an input stream.
    try (InputStream inputStream = Files.newInputStream(file)) {

        byte[] buffer = new byte[8192];
        int bytesRead;

        // Process the file in chunks to avoid loading it entirely into memory.
        while ((bytesRead = inputStream.read(buffer)) != -1) {

            messageDigest.update(
                buffer,
                0,
                bytesRead
            );
        }
    }

    // Convert the generated hash into a hexadecimal string.
    return HexFormat.of().formatHex(
        messageDigest.digest()
    );
}

 
 private AnalysisResult result(String n,String s,double risk,String finding,Map<String,Object>d){
	 return new AnalysisResult(n,s,risk,List.of(finding),d);
 }
 
 private AnalysisResult error(String n,Exception e){
	 return new AnalysisResult(n,"ERROR",0,List.of(safe(e)),Map.of("error",safe(e)));
 }
 
 private String safe(Exception e){
	 return e.getMessage()==null?e.getClass().getSimpleName():e.getMessage();
 }
 
 private double round(double n){
	 return Math.round(n*100d)/100d;
 }
 

private String buildFinalInterpretation(
        String assessment,
        double risk,
        double coverage,
        String aiGenerationAssessment,
        String aiEditingAssessment,
        String provenanceTrustStatus) {

    StringBuilder conclusion = new StringBuilder();

    conclusion.append("The forensic analysis recorded a risk score of ")
            .append(round(risk))
            .append("/100, with evidence coverage of ")
            .append(round(coverage))
            .append("%. ");

    // AI generation assessment
    if ("STRONG_AI_GENERATION_INDICATORS"
            .equals(aiGenerationAssessment)) {

        conclusion.append(
                "Strong AI-generation indicators were detected by the independent AI analysis model. "
        );

    } else if ("POSSIBLE_AI_GENERATION_INDICATORS"
            .equals(aiGenerationAssessment)) {

        conclusion.append(
                "Possible AI-generation indicators were detected by the independent AI analysis model. "
        );

    } else if ("AI_GENERATED_PROVENANCE_CLAIM"
            .equals(aiGenerationAssessment)) {

        conclusion.append(
                "C2PA provenance metadata identifies the image as AI-generated. "
        );

    } else if ("AI_GENERATION_ANALYSIS_UNAVAILABLE"
            .equals(aiGenerationAssessment)) {

        conclusion.append(
                "Independent AI-generation analysis was unavailable. "
        );
    }

    // AI editing assessment
    if ("STRONG_AI_EDITING_INDICATORS"
            .equals(aiEditingAssessment)) {

        conclusion.append(
                "Strong AI-based editing indicators were detected. "
        );

    } else if ("POSSIBLE_AI_EDITING_INDICATORS"
            .equals(aiEditingAssessment)) {

        conclusion.append(
                "Possible AI-based editing indicators were detected. "
        );

    } else if ("AI_EDIT_ANALYSIS_UNAVAILABLE"
            .equals(aiEditingAssessment)) {

        conclusion.append(
                "Independent AI-editing analysis was unavailable. "
        );
    }

    // C2PA trust assessment
    if ("SIGNING_CERTIFICATE_UNTRUSTED"
            .equals(provenanceTrustStatus)) {

        conclusion.append(
                "The C2PA claim signature and image content hash were validated, "
                + "but the signing certificate is not trusted by the current configuration. "
        );

    } else if ("SIGNATURE_AND_CONTENT_HASH_VALIDATED"
            .equals(provenanceTrustStatus)) {

        conclusion.append(
                "The C2PA signature and image content hash were validated. "
        );

    } else if ("C2PA_NOT_AVAILABLE"
            .equals(provenanceTrustStatus)) {

        conclusion.append(
                "No usable C2PA provenance information was available. "
        );

    } else {

        conclusion.append(
                "The C2PA provenance trust status could not be fully established. "
        );
    }

    // Overall classification
    switch (assessment) {

        case "AI_GENERATED_IMAGE":

            conclusion.append(
                    "The image is classified as AI-generated based on the independent AI detector's strong indicators. "
            );
            break;

        case "POSSIBLE_AI_GENERATED_IMAGE":

            conclusion.append(
                    "The image has possible AI-generated characteristics and requires further verification. "
            );
            break;

        case "AI_EDITED_IMAGE":

            conclusion.append(
                    "The image has strong AI-editing indicators and requires further verification. "
            );
            break;

        case "POSSIBLE_AI_EDITED_IMAGE":

            conclusion.append(
                    "The image has possible AI-editing characteristics and requires further verification. "
            );
            break;

        case "SUSPICIOUS_REQUIRES_REVIEW":

            conclusion.append(
                    "Suspicious forensic indicators were detected. Expert investigation is recommended. "
            );
            break;

        case "NO_STRONG_ANOMALY_DETECTED":

            conclusion.append(
                    "No strong conventional forensic manipulation indicators were detected. "
            );
            break;

        default:

            conclusion.append(
                    "The available evidence is insufficient for a reliable authenticity assessment. "
            );
    }

    conclusion.append(
            "The forensic risk score is a heuristic indicator, not the probability "
            + "that the image is fake. The final assessment should consider the "
            + "original image, provenance evidence, AI analysis results and expert review."
    );

    return conclusion.toString();
}

 

private Object findValue(Object source, String key) {

    if (source == null || key == null) {
        return null;
    }

    // 1. Handle Jackson JsonNode
    if (source instanceof JsonNode) {

        JsonNode node = (JsonNode) source;

        if (node.isObject()) {

            if (node.has(key)) {

                JsonNode value = node.get(key);

                if (value == null || value.isNull()) {
                    return null;
                }

                return value.isValueNode()
                        ? value.asText()
                        : value;
            }

            Iterator<Map.Entry<String, JsonNode>> fields =
                    node.fields();

            while (fields.hasNext()) {

                Map.Entry<String, JsonNode> entry =
                        fields.next();

                Object result = findValue(entry.getValue(), key);

                if (result != null) {
                    return result;
                }
            }
        }

        if (node.isArray()) {

            for (JsonNode element : node) {

                Object result = findValue(element, key);

                if (result != null) {
                    return result;
                }
            }
        }

        return null;
    }

    // 2. Handle JSON String
    if (source instanceof String) {

        try {

            JsonNode parsed = mapper.readTree(source.toString());

            return findValue(parsed, key);

        } catch (Exception e) {
            return null;
        }
    }

    // 3. Handle Map
    if (source instanceof Map) {

        Map<?, ?> map = (Map<?, ?>) source;

        if (map.containsKey(key)) {
            return map.get(key);
        }

        for (Object value : map.values()) {

            Object result = findValue(value, key);

            if (result != null) {
                return result;
            }
        }
    }

    // 4. Handle List
    if (source instanceof List) {

        List<?> list = (List<?>) source;

        for (Object value : list) {

            Object result = findValue(value, key);

            if (result != null) {
                return result;
            }
        }
    }

    return null;
}

}
