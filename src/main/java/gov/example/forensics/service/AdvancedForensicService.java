package gov.example.forensics.service;

import gov.example.forensics.model.AnalysisResult;
import org.springframework.stereotype.Service;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.nio.file.Path;
import java.util.*;

/**
 * Lightweight image-forensic screening methods.
 * These methods produce indicators for human review, not proof of manipulation.
 */
@Service
public class AdvancedForensicService {

    private static final int MAX_ANALYSIS_DIMENSION = 1800;

    public AnalysisResult overlayDetection(Path file) {
        try {
            BufferedImage image = loadScaled(file);
            if (image == null) return unsupported("OVERLAY_DETECTION", "Image could not be decoded.");

            int width = image.getWidth();
            int height = image.getHeight();
            boolean[][] mask = new boolean[height][width];
            long coloredPixels = 0;
            int minX = width, minY = height, maxX = -1, maxY = -1;

            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) {
                    int rgb = image.getRGB(x, y);
                    int r = (rgb >>> 16) & 255;
                    int g = (rgb >>> 8) & 255;
                    int b = rgb & 255;
                    int max = Math.max(r, Math.max(g, b));
                    int min = Math.min(r, Math.min(g, b));
                    double saturation = max == 0 ? 0 : (double) (max - min) / max;
                    boolean candidate = saturation >= 0.38 && max >= 65 && min <= 210;
                    mask[y][x] = candidate;
                    if (candidate) {
                        coloredPixels++;
                        minX = Math.min(minX, x);
                        minY = Math.min(minY, y);
                        maxX = Math.max(maxX, x);
                        maxY = Math.max(maxY, y);
                    }
                }
            }

            int longestRun = 0;
            int[] directions = {0, 1};
            for (int y = 0; y < height; y++) {
                int run = 0;
                for (int x = 0; x < width; x++) {
                    run = mask[y][x] ? run + 1 : 0;
                    longestRun = Math.max(longestRun, run);
                }
            }
            for (int x = 0; x < width; x++) {
                int run = 0;
                for (int y = 0; y < height; y++) {
                    run = mask[y][x] ? run + 1 : 0;
                    longestRun = Math.max(longestRun, run);
                }
            }
            // Diagonal runs catch long polygon edges and drawn guide lines.
            for (int startX = 0; startX < width; startX++) {
                longestRun = Math.max(longestRun, diagonalRun(mask, startX, 0, 1, 1));
                longestRun = Math.max(longestRun, diagonalRun(mask, startX, height - 1, 1, -1));
            }
            for (int startY = 1; startY < height; startY++) {
                longestRun = Math.max(longestRun, diagonalRun(mask, 0, startY, 1, 1));
                longestRun = Math.max(longestRun, diagonalRun(mask, 0, startY, 1, -1));
            }

            double coloredRatio = (double) coloredPixels / ((long) width * height);
            boolean lineCandidate = longestRun >= Math.max(35, Math.min(width, height) / 18);
            double risk = Math.min(35, (lineCandidate ? 18 : 0) + Math.min(17, coloredRatio * 900));
            List<String> findings = new ArrayList<>();
            if (lineCandidate) findings.add("Long saturated-color line candidate detected; it may be an annotation, graphic, object edge or natural scene feature.");
            if (coloredRatio > 0.002) findings.add("Elevated saturated-color pixel concentration detected; visual review is recommended.");
            if (findings.isEmpty()) findings.add("No strong colored-line overlay indicator detected by this screening method.");

            Map<String, Object> details = new LinkedHashMap<>();
            details.put("method", "Saturation mask and long-run screening");
            details.put("analysisWidth", width);
            details.put("analysisHeight", height);
            details.put("coloredPixelCount", coloredPixels);
            details.put("coloredPixelRatio", coloredRatio);
            details.put("longestColorRunPixels", longestRun);
            details.put("longLineCandidate", lineCandidate);
            details.put("coloredCandidateBounds", maxX >= 0
                    ? Map.of("x", minX, "y", minY, "width", maxX - minX + 1, "height", maxY - minY + 1)
                    : Map.of());
            details.put("limitation", "Cannot determine whether a line was added after capture; colored objects and scene edges can produce similar results.");
            return new AnalysisResult("OVERLAY_DETECTION", "COMPLETED", risk, findings, details);
        } catch (Exception e) {
            return error("OVERLAY_DETECTION", e);
        }
    }

    public AnalysisResult noiseAnalysis(Path file) {
        try {
            BufferedImage image = loadScaled(file);
            if (image == null) return unsupported("NOISE_ANALYSIS", "Image could not be decoded.");
            int tile = 64;
            List<Double> tileMeans = new ArrayList<>();
            for (int y0 = 1; y0 < image.getHeight() - 1; y0 += tile) {
                for (int x0 = 1; x0 < image.getWidth() - 1; x0 += tile) {
                    double sum = 0;
                    long count = 0;
                    int yEnd = Math.min(image.getHeight() - 1, y0 + tile);
                    int xEnd = Math.min(image.getWidth() - 1, x0 + tile);
                    for (int y = y0; y < yEnd; y += 2) {
                        for (int x = x0; x < xEnd; x += 2) {
                            double center = luminance(image.getRGB(x, y));
                            double neighbors = (luminance(image.getRGB(x - 1, y)) + luminance(image.getRGB(x + 1, y))
                                    + luminance(image.getRGB(x, y - 1)) + luminance(image.getRGB(x, y + 1))) / 4.0;
                            sum += Math.abs(center - neighbors);
                            count++;
                        }
                    }
                    if (count > 0) tileMeans.add(sum / count);
                }
            }
            double mean = average(tileMeans);
            double cv = coefficientOfVariation(tileMeans);
            double risk = Math.min(25, Math.max(0, (cv - 0.35) * 25));
            List<String> findings = cv > 0.65
                    ? List.of("Local high-frequency residual variation is elevated; texture, lighting, denoising and compression can also cause this.")
                    : List.of("No strong regional noise-inconsistency indicator detected; this does not rule out editing.");
            return new AnalysisResult("NOISE_ANALYSIS", "COMPLETED", risk, findings, Map.of(
                    "method", "Tile-based four-neighbor high-frequency residual screening",
                    "tileSize", tile,
                    "tileCount", tileMeans.size(),
                    "meanResidual", mean,
                    "residualCoefficientOfVariation", cv,
                    "limitation", "Scene texture, shadows, sharpening, denoising and JPEG compression affect noise estimates."
            ));
        } catch (Exception e) {
            return error("NOISE_ANALYSIS", e);
        }
    }

    public AnalysisResult resamplingDetection(Path file) {
        try {
            BufferedImage image = loadScaled(file);
            if (image == null) return unsupported("RESAMPLING_DETECTION", "Image could not be decoded.");
            double[] row = new double[image.getHeight()];
            double[] col = new double[image.getWidth()];
            for (int y = 0; y < image.getHeight(); y++) {
                double sum = 0;
                for (int x = 0; x < image.getWidth(); x += 3) sum += luminance(image.getRGB(x, y));
                row[y] = sum / Math.max(1, (image.getWidth() + 2) / 3);
            }
            for (int x = 0; x < image.getWidth(); x++) {
                double sum = 0;
                for (int y = 0; y < image.getHeight(); y += 3) sum += luminance(image.getRGB(x, y));
                col[x] = sum / Math.max(1, (image.getHeight() + 2) / 3);
            }
            double rowPeriodicity = periodicity(row);
            double colPeriodicity = periodicity(col);
            double peak = Math.max(rowPeriodicity, colPeriodicity);
            double risk = Math.min(20, Math.max(0, (peak - 0.25) * 25));
            List<String> findings = peak > 0.55
                    ? List.of("Periodic interpolation-like signal detected; JPEG structure and repeated textures may also create periodicity.")
                    : List.of("No strong periodic resampling indicator detected; resampling cannot be ruled out.");
            return new AnalysisResult("RESAMPLING_DETECTION", "COMPLETED", risk, findings, Map.of(
                    "method", "One-dimensional gradient periodicity screening",
                    "rowPeriodicityScore", rowPeriodicity,
                    "columnPeriodicityScore", colPeriodicity,
                    "strongestPeriodicityScore", peak,
                    "limitation", "This is a screening heuristic, not a validated detector of geometric transformations."
            ));
        } catch (Exception e) {
            return error("RESAMPLING_DETECTION", e);
        }
    }

    public AnalysisResult edgeAnalysis(Path file) {
        try {
            BufferedImage image = loadScaled(file);
            if (image == null) return unsupported("EDGE_ANALYSIS", "Image could not be decoded.");
            int tile = 64;
            List<Double> densities = new ArrayList<>();
            long edgeCount = 0;
            long samples = 0;
            for (int y0 = 1; y0 < image.getHeight() - 1; y0 += tile) {
                for (int x0 = 1; x0 < image.getWidth() - 1; x0 += tile) {
                    long localEdges = 0;
                    long localSamples = 0;
                    for (int y = y0; y < Math.min(image.getHeight() - 1, y0 + tile); y += 2) {
                        for (int x = x0; x < Math.min(image.getWidth() - 1, x0 + tile); x += 2) {
                            double gx = luminance(image.getRGB(x + 1, y)) - luminance(image.getRGB(x - 1, y));
                            double gy = luminance(image.getRGB(x, y + 1)) - luminance(image.getRGB(x, y - 1));
                            if (Math.hypot(gx, gy) > 35) localEdges++;
                            localSamples++;
                        }
                    }
                    if (localSamples > 0) {
                        densities.add((double) localEdges / localSamples);
                        edgeCount += localEdges;
                        samples += localSamples;
                    }
                }
            }
            double mean = average(densities);
            double cv = coefficientOfVariation(densities);
            double risk = Math.min(20, Math.max(0, (cv - 0.8) * 12));
            List<String> findings = cv > 1.25
                    ? List.of("Edge-density variation between image tiles is elevated; object boundaries and scene complexity can naturally cause this.")
                    : List.of("No strong regional edge-density inconsistency detected.");
            return new AnalysisResult("EDGE_ANALYSIS", "COMPLETED", risk, findings, Map.of(
                    "method", "Sobel-like gradient magnitude and tile edge-density screening",
                    "edgeThreshold", 35,
                    "meanEdgeDensity", mean,
                    "edgeDensityCoefficientOfVariation", cv,
                    "edgeSamples", edgeCount,
                    "totalSamples", samples,
                    "limitation", "This method does not identify semantic object boundaries or prove that an overlay was added."
            ));
        } catch (Exception e) {
            return error("EDGE_ANALYSIS", e);
        }
    }

    private BufferedImage loadScaled(Path file) throws Exception {
        BufferedImage source = ImageIO.read(file.toFile());
        if (source == null) return null;
        int max = Math.max(source.getWidth(), source.getHeight());
        if (max <= MAX_ANALYSIS_DIMENSION) return source;
        double scale = (double) MAX_ANALYSIS_DIMENSION / max;
        int width = Math.max(1, (int) Math.round(source.getWidth() * scale));
        int height = Math.max(1, (int) Math.round(source.getHeight() * scale));
        BufferedImage scaled = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        java.awt.Graphics2D g = scaled.createGraphics();
        try {
            g.setRenderingHint(java.awt.RenderingHints.KEY_INTERPOLATION, java.awt.RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            g.drawImage(source, 0, 0, width, height, null);
        } finally {
            g.dispose();
        }
        return scaled;
    }

    private int diagonalRun(boolean[][] mask, int x, int y, int dx, int dy) {
        int run = 0;
        while (y >= 0 && y < mask.length && x >= 0 && x < mask[0].length) {
            run = mask[y][x] ? run + 1 : 0;
            x += dx;
            y += dy;
        }
        return run;
    }

    private double periodicity(double[] signal) {
        if (signal.length < 32) return 0;
        double[] gradient = new double[signal.length - 1];
        for (int i = 0; i < gradient.length; i++) gradient[i] = signal[i + 1] - signal[i];
        double best = 0;
        for (int lag = 2; lag <= 8; lag++) {
            double numerator = 0, a2 = 0, b2 = 0;
            for (int i = 0; i < gradient.length - lag; i++) {
                numerator += gradient[i] * gradient[i + lag];
                a2 += gradient[i] * gradient[i];
                b2 += gradient[i + lag] * gradient[i + lag];
            }
            double corr = (a2 == 0 || b2 == 0) ? 0 : numerator / Math.sqrt(a2 * b2);
            best = Math.max(best, corr);
        }
        return Math.max(0, best);
    }

    private double luminance(int rgb) {
        int r = (rgb >>> 16) & 255, g = (rgb >>> 8) & 255, b = rgb & 255;
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }

    private double average(List<Double> values) {
        if (values.isEmpty()) return 0;
        double sum = 0;
        for (double value : values) sum += value;
        return sum / values.size();
    }

    private double coefficientOfVariation(List<Double> values) {
        if (values.size() < 2) return 0;
        double mean = average(values);
        if (mean < 1e-9) return 0;
        double sum = 0;
        for (double value : values) sum += (value - mean) * (value - mean);
        return Math.sqrt(sum / values.size()) / mean;
    }

    private AnalysisResult unsupported(String analyzer, String message) {
        return new AnalysisResult(analyzer, "UNSUPPORTED", 0, List.of(message), Map.of());
    }

    private AnalysisResult error(String analyzer, Exception e) {
        String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        return new AnalysisResult(analyzer, "ERROR", 0, List.of(message), Map.of("error", message));
    }
}
