package com.ironcorelabs.not_ironcore_alloy_java;

import com.ironcorelabs.ironcore_alloy_java.Standalone;
import java.nio.file.Path;

/** Started as a child JVM by {@link StandaloneSubscriptionTest}. */
public final class ShutdownHookMain {
    public static void main(String[] args) throws Exception {
        TestSubscription subscription = new TestSubscription(args[0], args[1], Path.of(args[2]));
        Standalone sdk = new Standalone(StandaloneSubscriptionTest.standaloneConfiguration(), subscription.configuration());
        StandaloneSubscriptionTest.encryptVector(sdk.vector());
        Runtime.getRuntime().addShutdownHook(new Thread(sdk::close));
        // Closing cancels a check-in that has not been sent yet.
        subscription.awaitLeaseRequests(1);
    }
}
