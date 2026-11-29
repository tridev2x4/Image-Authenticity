package gov.example.forensics;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;

public class TesseractTest {

    // Change this to wherever Tesseract is actually INSTALLED (not the setup file)
    private static final String TESSERACT_DIR = "C:/Program Files/Tesseract-OCR";
    private static final String TESSERACT_EXE = TESSERACT_DIR + "/tesseract.exe";
    private static final String TESSDATA_DIR  = TESSERACT_DIR + "/tessdata";

    public static void main(String[] args) {

        File exe = new File(TESSERACT_EXE);

        // Sanity checks before launching
        if (!exe.exists()) {
            System.err.println("tesseract.exe not found at: " + exe.getAbsolutePath());
            return;
        }

        long sizeMb = exe.length() / (1024 * 1024);
        System.out.println("tesseract.exe size: " + sizeMb + " MB");
        if (sizeMb > 20) {
            System.err.println("This file is very large and is probably the INSTALLER, "
                    + "not the OCR program. Run it once to install Tesseract, "
                    + "then point TESSERACT_DIR to the install folder.");
            return;
        }

        if (!new File(TESSDATA_DIR).isDirectory()) {
            System.err.println("Warning: tessdata folder not found at: " + TESSDATA_DIR);
        }

        try {
            ProcessBuilder pb = new ProcessBuilder(TESSERACT_EXE, "--version");
            pb.redirectErrorStream(true);
            pb.environment().put("TESSDATA_PREFIX", TESSDATA_DIR);

            Process process = pb.start();

            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    System.out.println(line);
                }
            }

            int exitCode = process.waitFor();
            System.out.println("Exit code: " + exitCode);
            System.out.println(exitCode == 0
                    ? "Tesseract is working successfully."
                    : "Tesseract execution failed.");

        } catch (Exception e) {
            System.err.println("Error executing Tesseract:");
            e.printStackTrace();
        }
    }
}