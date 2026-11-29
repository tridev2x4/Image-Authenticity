
package gov.example.forensics.service;

import gov.example.forensics.model.AnalysisResult;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.imageio.ImageIO;

import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * Visual evidence helpers.
 *
 * Results are screening indicators for investigator review,
 * not proof that a region was added after image capture.
 */
@Service
public class VisualEvidenceService {

    private static final int MAX_DIMENSION = 1800;

    @Value("${forensics.artifact-root:${forensics.image-root}/analysis-artifacts}")
    private String artifactRoot;

    @Value("${forensics.tesseract-command:tesseract}")
    private String tesseractCommand;

    @Value("${forensics.ocr-timeout-seconds:30}")
    private long ocrTimeoutSeconds;

    /**
     * Executes all visual evidence analysis methods.
     */
    public List<AnalysisResult> analyze(Path file) {
        return List.of(
                geometry(file),
                text(file), //ocr
                heatmap(file)
        );
    }

    /**
     * Detects saturated-color connected components
     * and identifies elongated component candidates.
     */
    private AnalysisResult geometry(Path file) {

        try {
            BufferedImage image = loadScaled(file);

            if (image == null) {
            	return result(
            	        "GEOMETRY_DETECTION",
            	        "UNSUPPORTED",
            	        0,
            	        List.of("Image could not be decoded."),
            	        Map.of()
            	);
            }

            int width = image.getWidth();
            int height = image.getHeight();

            boolean[][] mask = new boolean[height][width];
            long colored = 0;

            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) {

                    int rgb = image.getRGB(x, y);

                    int r = (rgb >>> 16) & 255;
                    int g = (rgb >>> 8) & 255;
                    int b = rgb & 255;

                    int hi = Math.max(r, Math.max(g, b));
                    int lo = Math.min(r, Math.min(g, b));

                    double saturation = hi == 0
                            ? 0
                            : (double) (hi - lo) / hi;

                    mask[y][x] =
                            saturation > 0.38
                                    && hi > 65
                                    && lo < 210;

                    if (mask[y][x]) {
                        colored++;
                    }
                }
            }

            boolean[][] seen = new boolean[height][width];

            List<Map<String, Object>> regions = new ArrayList<>();

            int[] dx = {-1, 0, 1, -1, 1, -1, 0, 1};
            int[] dy = {-1, -1, -1, 0, 0, 1, 1, 1};

            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) {

                    if (!mask[y][x] || seen[y][x]) {
                        continue;
                    }

                    ArrayDeque<int[]> queue = new ArrayDeque<>();

                    queue.add(new int[]{x, y});
                    seen[y][x] = true;

                    int minX = x;
                    int maxX = x;
                    int minY = y;
                    int maxY = y;
                    int count = 0;

                    while (!queue.isEmpty()) {

                        int[] point = queue.removeFirst();

                        int px = point[0];
                        int py = point[1];

                        count++;

                        minX = Math.min(minX, px);
                        maxX = Math.max(maxX, px);
                        minY = Math.min(minY, py);
                        maxY = Math.max(maxY, py);

                        for (int k = 0; k < 8; k++) {

                            int nx = px + dx[k];
                            int ny = py + dy[k];

                            if (nx >= 0
                                    && nx < width
                                    && ny >= 0
                                    && ny < height
                                    && !seen[ny][nx]
                                    && mask[ny][nx]) {

                                seen[ny][nx] = true;
                                queue.addLast(new int[]{nx, ny});
                            }
                        }
                    }

                    if (count >= 12 && regions.size() < 100) {

                        int boxWidth = maxX - minX + 1;
                        int boxHeight = maxY - minY + 1;

                        double aspectRatio =
                                (double) Math.max(boxWidth, boxHeight)
                                        / Math.max(1, Math.min(boxWidth, boxHeight));

                        regions.add(Map.of(
                                "x", minX,
                                "y", minY,
                                "width", boxWidth,
                                "height", boxHeight,
                                "pixelCount", count,
                                "elongatedComponentCandidate", aspectRatio >= 5.0
                        ));
                    }
                }
            }

            long elongated = regions.stream()
                    .filter(region ->
                            Boolean.TRUE.equals(
                                    region.get("elongatedComponentCandidate")
                            )
                    )
                    .count();

            double ratio = (double) colored / ((long) width * height);

            double risk = Math.min(
                    30,
                    elongated * 3.0 + Math.min(12, ratio * 40)
            );

            List<String> findings = elongated > 0
                    ? List.of(
                            "Elongated saturated-color connected components detected; "
                                    + "review the listed regions for line or polygon annotations. "
                                    + "Natural objects may produce similar shapes."
                    )
                    : List.of(
                            "No elongated saturated-color component detected "
                                    + "by this screening method."
                    );

            return result(
                    "GEOMETRY_DETECTION",
                    "COMPLETED",
                    risk,
                    findings,
                    Map.of(
                            "method", "Saturation-mask connected components and aspect-ratio screening",
                            "analysisWidth", width,
                            "analysisHeight", height,
                            "coloredPixelRatio", ratio,
                            "candidateComponentCount", regions.size(),
                            "elongatedComponentCount", elongated,
                            "candidateRegions", regions,
                            "limitation",
                            "Connected components are not a full Hough transform "
                                    + "or semantic polygon detector; natural colored objects "
                                    + "can trigger candidates."
                    )
            );

        } catch (Exception e) {
            return error("GEOMETRY_DETECTION", e);
        }
    }
    
    
    private AnalysisResult text(Path file) {

        Path output = null;

        try {
            Path directory = Paths.get(artifactRoot)
                    .toAbsolutePath()
                    .normalize();

            Files.createDirectories(directory);

            // ---- Preflight checks (from the earlier TesseractTest) ----
            Path exe = Paths.get(tesseractCommand).toAbsolutePath().normalize();

            if (!Files.isRegularFile(exe)) {
                return result(
                        "TEXT_DETECTION",
                        "NOT_VERIFIABLE",
                        0,
                        List.of("Tesseract executable not found; configure "
                                + "forensics.tesseract-command. "
                                + "This is not evidence of manipulation."),
                        Map.of("engine", "Tesseract OCR",
                               "configuredCommand", tesseractCommand)
                );
            }

            long sizeMb = Files.size(exe) / (1024 * 1024);
            if (sizeMb > 20) {
                return result(
                        "TEXT_DETECTION",
                        "NOT_VERIFIABLE",
                        0,
                        List.of("The configured file looks like the Tesseract installer, "
                                + "not the OCR program. Install Tesseract and point "
                                + "forensics.tesseract-command to the installed "
                                + "tesseract.exe. This is not evidence of manipulation."),
                        Map.of("engine", "Tesseract OCR",
                               "configuredCommand", tesseractCommand,
                               "fileSizeMb", sizeMb)
                );
            }

            Path tessdata = exe.getParent().resolve("tessdata");

            // ---- OCR run ----
            String base = safeBase(file.getFileName().toString());

            output = directory.resolve(base + "-ocr.txt");
            Path errorLog = directory.resolve(base + "-ocr-error.log");

            ProcessBuilder pb = new ProcessBuilder(
                    exe.toString(),
                    file.toAbsolutePath().toString(),
                    "stdout"
            );

            // Keep stderr OUT of the recognized text file
            pb.redirectOutput(output.toFile());
            pb.redirectError(errorLog.toFile());

            if (Files.isDirectory(tessdata)) {
                pb.environment().put("TESSDATA_PREFIX", tessdata.toString());
            }

            Process process = pb.start();

            boolean finished = process.waitFor(
                    Math.max(1, ocrTimeoutSeconds),
                    TimeUnit.SECONDS
            );

            if (!finished) {

                process.destroyForcibly();

                return result(
                        "TEXT_DETECTION",
                        "NOT_VERIFIABLE",
                        0,
                        "OCR timed out; install Tesseract or configure "
                                + "forensics.tesseract-command.",
                        Map.of("engine", "Tesseract OCR")
                );
            }

            String recognizedText = Files.exists(output)
                    ? Files.readString(output, StandardCharsets.UTF_8).trim()
                    : "";

            if (process.exitValue() != 0) {

                String stderr = Files.exists(errorLog)
                        ? Files.readString(errorLog, StandardCharsets.UTF_8).trim()
                        : "";

                return result(
                        "TEXT_DETECTION",
                        "NOT_VERIFIABLE",
                        0,
                        "Tesseract OCR is unavailable or failed; "
                                + "this is not evidence of manipulation.",
                        Map.of(
                                "engine", "Tesseract OCR",
                                "exitCode", process.exitValue(),
                                "stderr", stderr
                        )
                );
            }

            Files.writeString(output, recognizedText, StandardCharsets.UTF_8);

            return result(
                    "TEXT_DETECTION",
                    "COMPLETED",
                    0,
                    recognizedText.isBlank()
                            ? List.of("No readable text detected by OCR.")
                            : List.of(
                                    "Text regions were extracted for investigator review; "
                                            + "text presence alone is not evidence of editing."
                            ),
                    Map.of(
                            "engine", "Tesseract OCR",
                            "textFile", output.toString(),
                            "recognizedText", recognizedText,
                            "textDetected", !recognizedText.isBlank(),
                            "limitation",
                            "OCR identifies readable text but cannot determine "
                                    + "whether it was added after image capture."
                    )
            );

        } catch (java.io.IOException e) {

            boolean elevation = String.valueOf(e.getMessage()).contains("error=740");

            return result(
                    "TEXT_DETECTION",
                    "NOT_VERIFIABLE",
                    0,
                    List.of(elevation
                            ? "The configured file requires administrator rights "
                              + "(likely the Tesseract installer). Install Tesseract and "
                              + "configure forensics.tesseract-command. "
                              + "This is not evidence of manipulation."
                            : "OCR could not be executed; configure Tesseract. "
                              + "This is not evidence of manipulation."),
                    Map.of(
                            "error", safe(e),
                            "configuredCommand", tesseractCommand
                    )
            );

        } catch (InterruptedException e) {

            Thread.currentThread().interrupt();

            return result(
                    "TEXT_DETECTION",
                    "NOT_VERIFIABLE",
                    0,
                    List.of("OCR was interrupted. This is not evidence of manipulation."),
                    Map.of("error", safe(e))
            );

        } catch (Exception e) {

            return result(
                    "TEXT_DETECTION",
                    "NOT_VERIFIABLE",
                    0,
                    List.of("OCR could not be executed; configure Tesseract. "
                            + "This is not evidence of manipulation."),
                    Map.of(
                            "error", safe(e),
                            "configuredCommand", tesseractCommand
                    )
            );
        }
    }
    
    

    /**
     * Extracts readable text from the image using Tesseract OCR.
     */
   /* private AnalysisResult text(Path file) {

        Path output = null;

        try {
            Path directory = Paths.get(artifactRoot)
                    .toAbsolutePath()
                    .normalize();

            Files.createDirectories(directory);

            String base = safeBase(file.getFileName().toString());

            output = directory.resolve(base + "-ocr.txt");

            Process process = new ProcessBuilder(
                    tesseractCommand,
                    file.toString(),
                    "stdout"
            )
                    .redirectErrorStream(true)
                    .redirectOutput(output.toFile())
                    .start();

            boolean finished = process.waitFor(
                    Math.max(1, ocrTimeoutSeconds),
                    TimeUnit.SECONDS
            );

            if (!finished) {

                process.destroyForcibly();

                return result(
                        "TEXT_DETECTION",
                        "NOT_VERIFIABLE",
                        0,
                        "OCR timed out; install Tesseract or configure "
                                + "forensics.tesseract-command.",
                        Map.of("engine", "Tesseract OCR")
                );
            }

            String recognizedText = Files.exists(output)
                    ? Files.readString(output, StandardCharsets.UTF_8).trim()
                    : "";

            if (process.exitValue() != 0) {

                return result(
                        "TEXT_DETECTION",
                        "NOT_VERIFIABLE",
                        0,
                        "Tesseract OCR is unavailable or failed; "
                                + "this is not evidence of manipulation.",
                        Map.of(
                                "engine", "Tesseract OCR",
                                "exitCode", process.exitValue()
                        )
                );
            }

            Files.writeString(
                    output,
                    recognizedText,
                    StandardCharsets.UTF_8
            );

            return result(
                    "TEXT_DETECTION",
                    "COMPLETED",
                    0,
                    recognizedText.isBlank()
                            ? List.of("No readable text detected by OCR.")
                            : List.of(
                                    "Text regions were extracted for investigator review; "
                                            + "text presence alone is not evidence of editing."
                            ),
                    Map.of(
                            "engine", "Tesseract OCR",
                            "textFile", output.toString(),
                            "recognizedText", recognizedText,
                            "textDetected", !recognizedText.isBlank(),
                            "limitation",
                            "OCR identifies readable text but cannot determine "
                                    + "whether it was added after image capture."
                    )
            );

        } catch (Exception e) {

            return result(
                    "TEXT_DETECTION",
                    "NOT_VERIFIABLE",
                    0,
                    List.of(
                            "OCR could not be executed; configure Tesseract. "
                                    + "This is not evidence of manipulation."
                    ),
                    Map.of(
                            "error", safe(e),
                            "configuredCommand", tesseractCommand
                    )
            );
        }
    }*/

    /**
     * Generates a visual heatmap of saturated-color candidate pixels.
     */
    private AnalysisResult heatmap(Path file) {

        try {
            BufferedImage image = loadScaled(file);

            if (image == null) {
                return result(
                        "HEATMAP_GENERATION",
                        "UNSUPPORTED",
                        0,
                        "Image could not be decoded.",
                        Map.of()
                );
            }

            int width = image.getWidth();
            int height = image.getHeight();

            BufferedImage heat = new BufferedImage(
                    width,
                    height,
                    BufferedImage.TYPE_INT_RGB
            );

            long highlighted = 0;

            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) {

                    int rgb = image.getRGB(x, y);

                    int r = (rgb >>> 16) & 255;
                    int g = (rgb >>> 8) & 255;
                    int b = rgb & 255;

                    int hi = Math.max(r, Math.max(g, b));
                    int lo = Math.min(r, Math.min(g, b));

                    double saturation = hi == 0
                            ? 0
                            : (double) (hi - lo) / hi;

                    boolean candidate =
                            saturation > 0.38
                                    && hi > 65
                                    && lo < 210;

                    int gray = (int) (
                            0.299 * r
                                    + 0.587 * g
                                    + 0.114 * b
                    );

                    int output = candidate
                            ? 0x00FF40
                            : (gray << 16) | (gray << 8) | gray;

                    heat.setRGB(x, y, output);

                    if (candidate) {
                        highlighted++;
                    }
                }
            }

            Path directory = Paths.get(artifactRoot)
                    .toAbsolutePath()
                    .normalize();

            Files.createDirectories(directory);

            Path heatPath = directory.resolve(
                    safeBase(file.getFileName().toString())
                            + "-overlay-heatmap.png"
            );

            ImageIO.write(
                    heat,
                    "png",
                    heatPath.toFile()
            );

            return result(
                    "HEATMAP_GENERATION",
                    "COMPLETED",
                    0,
                    List.of(
                            "Overlay screening heatmap generated. "
                                    + "Highlighted pixels are saturated-color candidates, "
                                    + "not confirmed edits."
                    ),
                    Map.of(
                            "heatmapPath", heatPath.toString(),
                            "analysisWidth", width,
                            "analysisHeight", height,
                            "highlightedPixelCount", highlighted,
                            "highlightColor", "green",
                            "limitation",
                            "Heatmap visualizes color-mask candidates only; "
                                    + "it is not a manipulation mask."
                    )
            );

        } catch (Exception e) {
            return error("HEATMAP_GENERATION", e);
        }
    }

    /**
     * Loads an image and scales it down when it exceeds MAX_DIMENSION.
     */
    private BufferedImage loadScaled(Path file) throws IOException {

        BufferedImage source = ImageIO.read(file.toFile());

        if (source == null) {
            return null;
        }

        int max = Math.max(
                source.getWidth(),
                source.getHeight()
        );

        if (max <= MAX_DIMENSION) {
            return source;
        }

        double scale = (double) MAX_DIMENSION / max;

        int width = Math.max(
                1,
                (int) Math.round(source.getWidth() * scale)
        );

        int height = Math.max(
                1,
                (int) Math.round(source.getHeight() * scale)
        );

        BufferedImage destination = new BufferedImage(
                width,
                height,
                BufferedImage.TYPE_INT_RGB
        );

        Graphics2D graphics = destination.createGraphics();

        try {
            graphics.setRenderingHint(
                    RenderingHints.KEY_INTERPOLATION,
                    RenderingHints.VALUE_INTERPOLATION_BILINEAR
            );

            graphics.drawImage(
                    source,
                    0,
                    0,
                    width,
                    height,
                    null
            );

        } finally {
            graphics.dispose();
        }

        return destination;
    }

    /**
     * Sanitizes the filename before generating artifact names.
     */
    private String safeBase(String name) {

        int dot = name.lastIndexOf('.');

        String base = dot > 0
                ? name.substring(0, dot)
                : name;

        return base.replaceAll(
                "[^A-Za-z0-9._-]",
                "_"
        );
    }

    private String safe(Exception e) {

        return e.getMessage() == null
                ? e.getClass().getSimpleName()
                : e.getMessage();
    }

    private AnalysisResult result(
            String analyzer,
            String status,
            double risk,
            List<String> findings,
            Map<String, Object> details) {

        return new AnalysisResult(
                analyzer,
                status,
                risk,
                findings,
                details
        );
    }

    
    private AnalysisResult result(
            String analyzer,
            String status,
            double risk,
            String finding,
            Map<String, Object> details) {

        return result(
                analyzer,
                status,
                risk,
                List.of(finding),
                details
        );
    }
    
    private AnalysisResult error(
            String analyzer,
            Exception e) {

        return result(
                analyzer,
                "ERROR",
                0,
                List.of(safe(e)),
                Map.of("error", safe(e))
        );
    }
}
