
package gov.example.forensics;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

public class C2PATest {

    public static void main(String[] args) throws Exception {

        String executable =
                "D:/image_validation/c2patool/c2patool.exe";

        String image =
                "D:/image_validation/C2PAVerificationRedFort2.png";

        Path exePath = Path.of(executable);
        Path imagePath = Path.of(image);

        System.out.println("Executable exists: " +
                Files.exists(exePath));

        System.out.println("Image exists: " +
                Files.exists(imagePath));

        System.out.println("Java version: " +
                System.getProperty("java.version"));

        System.out.println("Working directory: " +
                System.getProperty("user.dir"));

        System.out.println("\nStarting C2PA process...");

        Path logFile = Path.of(
                "D:/image_validation/c2pa-java-output.txt"
        );

        ProcessBuilder builder = new ProcessBuilder(
                List.of(
                        executable,
                        image
                )
        );

        builder.directory(new File("D:/image_validation/c2patool"));

        builder.redirectErrorStream(true);
        builder.redirectOutput(logFile.toFile());

        long start = System.currentTimeMillis();

        Process process = builder.start();

        System.out.println("Process ID: " + process.pid());

        boolean completed = process.waitFor(
                Duration.ofSeconds(180).toMillis(),
                TimeUnit.MILLISECONDS
        );

        long elapsed = System.currentTimeMillis() - start;

        System.out.println("Elapsed time: " + elapsed + " ms");

        System.out.println("Process alive: " + process.isAlive());

        if (!completed) {
            System.out.println("C2PA process timed out.");

            process.destroyForcibly();
            process.waitFor();

        } else {
            System.out.println("Exit code: " +
                    process.exitValue());
        }

        if (Files.exists(logFile)) {
            System.out.println("\nC2PA Output:");

            System.out.println(
                    Files.readString(logFile)
            );
        }
    }
}
