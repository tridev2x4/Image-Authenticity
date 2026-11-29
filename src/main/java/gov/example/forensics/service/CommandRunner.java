
package gov.example.forensics.service;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

public final class CommandRunner {

    private CommandRunner() {
        // Utility class; prevent object creation.
    }

    public static String run(List<String> command, Duration timeout)
            throws Exception {

        Process process = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .start();

        if (!process.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
            process.destroyForcibly();

            throw new IllegalStateException(
                    "Command timed out: " + command.get(0)
            );
        }

        String output = new String(
                process.getInputStream().readAllBytes()
        );

        if (process.exitValue() != 0) {
            throw new IllegalStateException(
                    "Command failed: " + output
            );
        }

        return output;
    }
}
