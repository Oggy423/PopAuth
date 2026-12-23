package com.popauth.app;

/**
 * Bridge to the Rust passkey engine (rust/src, built as libpopauth_core.so).
 * All passkey cryptography happens in Rust; this class only passes JSON in and out.
 */
final class PasskeyCore {
    private static boolean loaded;

    static {
        try {
            System.loadLibrary("popauth_core");
            loaded = true;
        } catch (UnsatisfiedLinkError e) {
            loaded = false;
        }
    }

    private PasskeyCore() {}

    static boolean isLoaded() {
        return loaded;
    }

    private static void need() {
        if (!loaded) throw new IllegalStateException("The passkey engine is missing from this build");
    }

    static String create(String requestJson) {
        need();
        return nativeCreate(requestJson);
    }

    static String assertion(String requestJson) {
        need();
        return nativeAssert(requestJson);
    }

    static boolean rpMatchesOrigin(String origin, String rpId) {
        need();
        return nativeRpMatchesOrigin(origin, rpId);
    }

    private static native String nativeCreate(String requestJson);

    private static native String nativeAssert(String requestJson);

    private static native boolean nativeRpMatchesOrigin(String origin, String rpId);
}
