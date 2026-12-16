package com.ironcorelabs.not_ironcore_alloy_java;

import com.ironcorelabs.ironcore_alloy_java.AlloyException;
import com.ironcorelabs.ironcore_alloy_java.SubscriptionConfiguration;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.Comparator;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** A credential the mock console leases to, and what the console has received from it. */
record TestSubscription(String accessKey, String secretKey, Path cacheDir) {
    @FunctionalInterface
    interface Condition {
        boolean holds() throws Exception;
    }

    /** How the mock console answers an access key's lease requests. */
    sealed interface LeaseScript {
        String json();

        record GrantAfter(Duration delay) implements LeaseScript {
            public String json() {
                return "{\"delay_ms\": " + delay.toMillis() + "}";
            }
        }

        enum Refuse implements LeaseScript {
            NO_ACTIVE_SUBSCRIPTION;

            public String json() {
                return "{\"answer\": {\"refuse\": {\"error\": \"refused by the test\", \"code\": \""
                        + name().toLowerCase(Locale.ROOT) + "\"}}}";
            }
        }
    }

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final Pattern LEASE_REQUESTS = Pattern.compile("\"lease_requests\"\\s*:\\s*(\\d+)");
    private static final Pattern USAGE = Pattern.compile("\"usage\"\\s*:\\s*\\{([^}]*)}");
    private static final Pattern OPERATIONS = Pattern.compile("\"operations\"\\s*:\\s*(\\d+)");
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final SecureRandom RANDOM = new SecureRandom();

    static TestSubscription create() {
        try {
            Path cacheDir = Files.createTempDirectory("ironcore-alloy-test");
            Runtime.getRuntime().addShutdownHook(new Thread(() -> deleteRecursively(cacheDir)));
            return new TestSubscription("ak_" + randomBase64Url(12), "sk_" + randomBase64Url(32), cacheDir);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    SubscriptionConfiguration configuration() throws AlloyException {
        return new SubscriptionConfiguration(accessKey, secretKey, cacheDir.toString());
    }

    int leaseRequests() throws IOException, InterruptedException {
        String activity = activity();
        Matcher leaseRequests = LEASE_REQUESTS.matcher(activity);
        if (!leaseRequests.find()) {
            throw new AssertionError("no lease_requests in the mock console's answer: " + activity);
        }
        return Integer.parseInt(leaseRequests.group(1));
    }

    /** The {@code operations} usage the mock console has received, 0 before any report of it. */
    int operations() throws IOException, InterruptedException {
        String activity = activity();
        Matcher usage = USAGE.matcher(activity);
        if (!usage.find()) {
            throw new AssertionError("no usage in the mock console's answer: " + activity);
        }
        Matcher operations = OPERATIONS.matcher(usage.group(1));
        return operations.find() ? Integer.parseInt(operations.group(1)) : 0;
    }

    /** Applies from this key's next lease request. */
    void scriptLeases(LeaseScript script) throws IOException, InterruptedException {
        send(mockRequest("/lease-script")
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(script.json()))
                .build(), 204);
    }

    void awaitLeaseRequests(int expected) throws Exception {
        await(expected + " lease requests from " + accessKey, () -> leaseRequests() == expected);
    }

    static void await(String awaited, Condition condition) throws Exception {
        long deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.holds()) {
            if (System.nanoTime() >= deadline) {
                throw new AssertionError("timed out waiting for " + awaited);
            }
            Thread.sleep(25);
        }
    }

    private String activity() throws IOException, InterruptedException {
        return send(mockRequest("").build(), 200);
    }

    private static String send(HttpRequest request, int expectedStatus) throws IOException, InterruptedException {
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != expectedStatus) {
            throw new AssertionError("the mock console answered " + response.statusCode() + " to "
                    + request.method() + " " + request.uri() + ": " + response.body());
        }
        return response.body();
    }

    private HttpRequest.Builder mockRequest(String path) {
        String consoleUrl = Objects.requireNonNull(System.getenv("IRONCORE_ALLOY_DEV_CONSOLE_URL"),
                "IRONCORE_ALLOY_DEV_CONSOLE_URL is unset: run the tests under mock-console");
        return HttpRequest.newBuilder(URI.create(consoleUrl + "/mock/access-keys/" + accessKey + path))
                .timeout(TIMEOUT);
    }

    private static String randomBase64Url(int byteCount) {
        byte[] bytes = new byte[byteCount];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void deleteRecursively(Path directory) {
        try (Stream<Path> paths = Files.walk(directory)) {
            paths.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
        } catch (IOException | UncheckedIOException e) {
            // A client still running at JVM exit may be writing here.
        }
    }
}
