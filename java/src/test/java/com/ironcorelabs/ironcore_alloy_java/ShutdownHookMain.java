package com.ironcorelabs.not_ironcore_alloy_java;

import com.ironcorelabs.ironcore_alloy_java.Standalone;
import java.nio.file.Path;

/** Started as a child JVM by {@link StandaloneSubscriptionTest}. */
public final class ShutdownHookMain {
    static final int VECTOR_OPERATIONS = 3;

    public static void main(String[] args) throws Exception {
        TestSubscription subscription = new TestSubscription(args[0], args[1], Path.of(args[2]));
        Standalone sdk = new Standalone(StandaloneSubscriptionTest.standaloneConfiguration(), subscription.configuration());
        for (int i = 0; i < VECTOR_OPERATIONS; i++) {
            StandaloneSubscriptionTest.encryptVector(sdk.vector());
        }
        Runtime.getRuntime().addShutdownHook(new Thread(sdk::close));
    }
}
