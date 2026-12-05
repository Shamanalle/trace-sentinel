package com.kasper.tracesentinel.api;

final class TraceSentinelApiHolder {

    private static volatile TraceSentinelAPI instance;

    private TraceSentinelApiHolder() {
    }

    static TraceSentinelAPI get() {
        return instance;
    }

    static void set(TraceSentinelAPI api) {
        instance = api;
    }
}
