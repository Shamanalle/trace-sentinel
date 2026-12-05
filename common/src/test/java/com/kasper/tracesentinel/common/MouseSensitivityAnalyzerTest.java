package com.kasper.tracesentinel.common;

import com.kasper.tracesentinel.common.biometrics.MouseSensitivityAnalyzer;
import com.kasper.tracesentinel.common.biometrics.MouseSensitivityAnalyzer.Estimate;
import com.kasper.tracesentinel.common.biometrics.MouseSensitivityAnalyzer.SessionSampler;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

class MouseSensitivityAnalyzerTest {

    private static final int[] REALISTIC_STEPS = {
            1, 2, 3, 1, 5, 2, 4, 3, 7, 1,
            2, 6, 3, 5, 2, 1, 8, 3, 4, 5,
            1, 3, 2, 9, 4, 1, 5, 2, 3, 6
    };

    private static double[] synthesizeDeltas(double targetPct, int sampleCount, long seed) {
        double step = MouseSensitivityAnalyzer.stepForPct(targetPct);
        Random rng = new Random(seed);
        double[] deltas = new double[sampleCount];
        float pitch = 0.0f;
        int dir = 1;
        for (int i = 0; i < sampleCount; i++) {
            int k = REALISTIC_STEPS[i % REALISTIC_STEPS.length] + rng.nextInt(3);
            double rawDelta = k * step;
            float next = pitch + (float) (dir * rawDelta);
            if (Math.abs(next) >= 75.0f) {
                dir = -dir;
                next = pitch + (float) (dir * rawDelta);
            }
            deltas[i] = Math.abs((double) next - (double) pitch);
            pitch = next;
        }
        return deltas;
    }

    @Test
    void formulaRoundTripAndKnownVanillaSteps() {
        assertEquals(0.0096, MouseSensitivityAnalyzer.stepForPct(0.0), 1e-12);
        assertEquals(0.15, MouseSensitivityAnalyzer.stepForPct(100.0), 1e-12);
        assertEquals(0.6144, MouseSensitivityAnalyzer.stepForPct(200.0), 1e-12);
        // 143% is the 2^(1/3) harmonic of 100% (~0.30 deg = 2 * 0.15 deg)
        assertEquals(0.30, MouseSensitivityAnalyzer.stepForPct(143.0), 0.002);

        for (int pct = 0; pct <= 200; pct++) {
            double step = MouseSensitivityAnalyzer.stepForPct(pct);
            assertEquals(pct, MouseSensitivityAnalyzer.pctForStep(step), 1e-9,
                    "pctForStep round-trip mismatch at " + pct + "%");
        }
        assertEquals(-1.0, MouseSensitivityAnalyzer.pctForStep(0.0));
        assertEquals(-1.0, MouseSensitivityAnalyzer.pctForStep(-0.15));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 25, 50, 52, 70, 73, 90, 100, 127, 143, 168, 200})
    void keySensitivitiesResolveExactlyWithoutHarmonicJump(int targetPct) {
        double[] deltas = synthesizeDeltas(targetPct, 110, 42L + targetPct);
        Estimate est = MouseSensitivityAnalyzer.analyzeDeltas(deltas, deltas.length);

        assertTrue(est.valid(), "Expected valid estimate for " + targetPct + "%");
        assertEquals(targetPct, est.pct(), "Sensitivity mismatch at " + targetPct + "% (got " + est + ")");
        assertFalse(est.nonInteger(), "Integer slider sensitivity should not be marked nonInteger at " + targetPct + "%");
        assertTrue(est.inlierRate() >= 0.95, "Expected >=0.95 inlierRate at " + targetPct + "%: " + est);
        assertTrue(est.confidence() >= 0.90, "Expected >=0.90 confidence at " + targetPct + "%: " + est);
        assertEquals(110, est.sampleCount());
    }

    @Test
    void fullSweepZeroToTwoHundredPercentZeroHarmonicErrors() {
        for (int pct = 0; pct <= 200; pct++) {
            double[] deltas = synthesizeDeltas(pct, 100, 1000L + pct);
            Estimate est = MouseSensitivityAnalyzer.analyzeDeltas(deltas, deltas.length);
            assertTrue(est.valid(), "Estimate invalid at " + pct + "%");
            assertEquals(pct, est.pct(), "Harmonic or quantization error at " + pct + "% -> " + est);
            assertTrue(est.inlierRate() >= MouseSensitivityAnalyzer.MIN_INLIER_RATE);
            assertTrue(est.confidence() >= MouseSensitivityAnalyzer.MIN_CONFIDENCE);
        }
    }

    @Test
    void explicitHarmonicPairSeparationBothDirections() {
        // True base values must NEVER jump up by 2^(1/3) even when 70% of steps are even multiples
        int[][] harmonicPairs = {
                {100, 143},
                {70, 106},
                {52, 83},
                {90, 130}
        };
        for (int[] pair : harmonicPairs) {
            int basePct = pair[0];
            int harmonicPct = pair[1];

            // 70% even multiples + 30% odd multiples of base step -> must still resolve basePct, NEVER harmonicPct
            double baseStep = MouseSensitivityAnalyzer.stepForPct(basePct);
            double[] mostlyEven = new double[100];
            for (int i = 0; i < 100; i++) {
                int k = (i % 10 < 7) ? ((i % 4 + 1) * 2) : ((i % 3) * 2 + 1);
                mostlyEven[i] = k * baseStep;
            }
            Estimate baseEst = MouseSensitivityAnalyzer.analyzeDeltas(mostlyEven, mostlyEven.length);
            assertTrue(baseEst.valid());
            assertEquals(basePct, baseEst.pct(),
                    "True " + basePct + "% jumped to harmonic " + baseEst.pct() + "%");
            assertNotEquals(harmonicPct, baseEst.pct());

            // True harmonicPct must resolve as harmonicPct, NEVER collapsing down to sub-harmonic basePct
            double[] trueHarmonic = synthesizeDeltas(harmonicPct, 100, 999L + harmonicPct);
            Estimate harmEst = MouseSensitivityAnalyzer.analyzeDeltas(trueHarmonic, trueHarmonic.length);
            assertTrue(harmEst.valid());
            assertEquals(harmonicPct, harmEst.pct(),
                    "True " + harmonicPct + "% collapsed to subharmonic " + harmEst.pct() + "%");
            assertNotEquals(basePct, harmEst.pct());
        }
    }

    @Test
    void fineGridDetectsManualNonIntegerOptionsTxtSensitivity() {
        // Use medium/large integer multiples (k=4..18) so adjacent integer steps (67% / 68%) accumulate > tol error
        double targetRaw = 67.4;
        double step = MouseSensitivityAnalyzer.stepForPct(targetRaw);
        double[] deltas = new double[100];
        for (int i = 0; i < 100; i++) {
            int k = 4 + (i % 15);
            deltas[i] = k * step;
        }

        Estimate est = MouseSensitivityAnalyzer.analyzeDeltas(deltas, deltas.length);
        assertTrue(est.valid(), "Expected valid fine-grid estimate for 67.4%");
        assertTrue(est.nonInteger(), "Expected nonInteger=true for 67.4% (got " + est + ")");
        assertEquals(67.4, est.rawPct(), 0.25);
        assertEquals(67, est.pct());
        assertTrue(est.inlierRate() >= 0.95);
        assertTrue(est.confidence() >= 0.90);
    }

    @Test
    void outlierImmunityVsPureRandomNoise() {
        // 90% clean 73% samples + 10% wild outlier spikes -> still valid (inlierRate >= 0.85)
        double[] withOutliers = synthesizeDeltas(73.0, 100, 777L);
        Random rng = new Random(12345L);
        for (int i = 0; i < 10; i++) {
            withOutliers[i * 10] = 0.37129 + rng.nextDouble() * 5.0;
        }
        Estimate est = MouseSensitivityAnalyzer.analyzeDeltas(withOutliers, withOutliers.length);
        assertTrue(est.valid(), "Should tolerate 10% outlier spikes");
        assertEquals(73, est.pct());
        assertTrue(est.inlierRate() >= MouseSensitivityAnalyzer.MIN_INLIER_RATE);

        // Pure random uniform noise -> INVALID
        double[] noise = new double[128];
        for (int i = 0; i < noise.length; i++) {
            noise[i] = 0.05 + rng.nextDouble() * 14.0;
        }
        Estimate noiseEst = MouseSensitivityAnalyzer.analyzeDeltas(noise, noise.length);
        assertFalse(noiseEst.valid(), "Random noise must never produce a valid estimate: " + noiseEst);
        assertEquals(-1, noiseEst.pct());

        // Insufficient samples -> INVALID
        double[] tooShort = synthesizeDeltas(73.0, 59, 55L);
        assertFalse(MouseSensitivityAnalyzer.analyzeDeltas(tooShort, tooShort.length).valid());
        assertFalse(MouseSensitivityAnalyzer.analyzeDeltas(null, 100).valid());
    }

    @Test
    void sessionSamplerTeleportAndZoomSuppression() {
        SessionSampler sampler = new SessionSampler();
        double step = MouseSensitivityAnalyzer.stepForPct(73.0);
        long now = 10_000L;
        float pitch = 0.0f;

        // Prime initial pitch
        assertNull(sampler.recordPitch(pitch, now, false));

        // Feed 30 clean samples
        for (int i = 0; i < 30; i++) {
            now += 50L;
            int k = REALISTIC_STEPS[i % REALISTIC_STEPS.length];
            pitch = bouncePitch(pitch, (float) (k * step));
            assertNull(sampler.recordPitch(pitch, now, false));
        }

        // Trigger teleport: samples inside 350ms AND next 3 packets after window must be ignored
        sampler.markTeleport(now);
        for (int i = 0; i < 10; i++) {
            now += 30L; // +300ms total (< 350ms)
            pitch = (i % 2 == 0) ? 41.37f : -29.81f; // wild teleport snaps
            assertNull(sampler.recordPitch(pitch, now, false));
        }
        // Jump past 350ms window, feed 3 skip packets of wild noise
        now += 100L;
        for (int i = 0; i < 3; i++) {
            now += 50L;
            pitch = (i % 2 == 0) ? 17.123f : -13.987f;
            assertNull(sampler.recordPitch(pitch, now, false));
        }

        // Simulate spyglass zoom (suppressSampling=true) with slow non-vanilla deltas
        for (int i = 0; i < 25; i++) {
            now += 50L;
            pitch += 0.0173f;
            assertNull(sampler.recordPitch(pitch, now, true));
        }

        // Edge pitches (+/-89+), NaN, Infinity must be safely ignored
        assertNull(sampler.recordPitch(Float.NaN, now + 50L, false));
        assertNull(sampler.recordPitch(Float.POSITIVE_INFINITY, now + 100L, false));
        assertNull(sampler.recordPitch(89.5f, now + 150L, false));
        pitch = 0.0f;
        now += 200L;
        assertNull(sampler.recordPitch(pitch, now, false));

        // Feed remaining 30 clean samples to reach checkpoint 60
        Estimate at60 = null;
        for (int i = 30; i < 65 && at60 == null; i++) {
            now += 50L;
            int k = REALISTIC_STEPS[i % REALISTIC_STEPS.length];
            pitch = bouncePitch(pitch, (float) (k * step));
            at60 = sampler.recordPitch(pitch, now, false);
        }

        assertNotNull(at60, "Expected checkpoint estimate at 60 clean samples");
        assertTrue(at60.valid());
        assertEquals(73, at60.pct());
        assertEquals(60, at60.sampleCount());
        assertFalse(sampler.isStabilized(), "Should not stabilize before 100 samples");
    }

    @Test
    void sessionSamplerCheckpoints60And100And128AndReset() {
        SessionSampler sampler = new SessionSampler();
        double step = MouseSensitivityAnalyzer.stepForPct(127.0);
        long now = 50_000L;
        float pitch = 0.0f;

        // First pitch only initializes lastPitch
        assertNull(sampler.recordPitch(pitch, now, false));

        Estimate cp60 = null;
        Estimate cp100 = null;
        int validRecorded = 0;
        for (int i = 0; i < 120; i++) {
            now += 50L;
            int k = REALISTIC_STEPS[i % REALISTIC_STEPS.length];
            pitch = bouncePitch(pitch, (float) (k * step));
            Estimate est = sampler.recordPitch(pitch, now, false);
            validRecorded++;
            if (validRecorded == 60) {
                cp60 = est;
            } else if (validRecorded == 100) {
                cp100 = est;
            } else {
                assertNull(est, "Unexpected evaluation outside checkpoints at sample " + validRecorded);
            }
        }

        assertNotNull(cp60);
        assertEquals(127, cp60.pct());
        assertEquals(60, cp60.sampleCount());

        assertNotNull(cp100);
        assertEquals(127, cp100.pct());
        assertEquals(100, cp100.sampleCount());
        assertTrue(sampler.isStabilized());
        assertEquals(cp100, sampler.getLatestEstimate());

        // Reset must clear stabilized state and allow re-estimation at a different sensitivity
        sampler.reset();
        assertFalse(sampler.isStabilized());
        assertEquals(Estimate.INVALID, sampler.getLatestEstimate());

        // Test 128-sample checkpoint: pollute first 20 samples so 60 fails inlierRate (< 0.85),
        // then feed clean 84% samples so checkpoint 128 wraps/succeeds
        double step84 = MouseSensitivityAnalyzer.stepForPct(84.0);
        Random rng = new Random(99L);
        pitch = 0.0f;
        assertNull(sampler.recordPitch(pitch, now, false));

        // 18 noisy deltas (at 60 total: 42/60 = 0.70 < 0.85 -> null; at 100: 82/100 = 0.82 < 0.85 -> null;
        // at 128: 110/128 = 0.859 >= 0.85 -> valid at 128!)
        for (int i = 0; i < 18; i++) {
            now += 50L;
            float delta = 0.413f + rng.nextFloat() * 4.7f;
            pitch = bouncePitch(pitch, delta);
            assertNull(sampler.recordPitch(pitch, now, false));
        }

        Estimate cp128 = null;
        for (int i = 0; i < 110; i++) {
            now += 50L;
            int k = REALISTIC_STEPS[i % REALISTIC_STEPS.length];
            pitch = bouncePitch(pitch, (float) (k * step84));
            Estimate est = sampler.recordPitch(pitch, now, false);
            if (i == 109) {
                cp128 = est;
            } else {
                assertNull(est, "Expected null prior to 128-sample recovery checkpoint at clean idx " + i);
            }
        }

        assertNotNull(cp128, "Expected recovery estimate at 128-sample ring buffer checkpoint");
        assertTrue(cp128.valid());
        assertEquals(84, cp128.pct());
        assertEquals(128, cp128.sampleCount());
    }

    @Test
    void resolveStableModeAndHistoryHelpers() {
        // Established mode of 73% must resist a single noisy session of 115%
        int[] established = {73, 73, 73, 73};
        assertEquals(73, MouseSensitivityAnalyzer.resolveStableMode(established, 115, 0.88, 73));

        // Low-confidence or out-of-range sample preserves prevModePct
        assertEquals(73, MouseSensitivityAnalyzer.resolveStableMode(established, 115, 0.75, 73));
        assertEquals(73, MouseSensitivityAnalyzer.resolveStableMode(established, -1, 0.99, 73));
        assertEquals(73, MouseSensitivityAnalyzer.resolveStableMode(established, 201, 0.99, 73));

        // Empty history adopts valid newPct
        assertEquals(88, MouseSensitivityAnalyzer.resolveStableMode(new int[0], 88, 0.92, -1));

        // Tie favors newest confident session
        assertEquals(115, MouseSensitivityAnalyzer.resolveStableMode(new int[]{73, 73, 115}, 115, 0.95, 73));

        // Classification helpers
        assertTrue(MouseSensitivityAnalyzer.isDefaultSensitivity(99));
        assertTrue(MouseSensitivityAnalyzer.isDefaultSensitivity(100));
        assertTrue(MouseSensitivityAnalyzer.isDefaultSensitivity(101));
        assertFalse(MouseSensitivityAnalyzer.isDefaultSensitivity(102));
        assertTrue(MouseSensitivityAnalyzer.isCommonRoundSensitivity(50));
        assertTrue(MouseSensitivityAnalyzer.isCommonRoundSensitivity(100));
        assertFalse(MouseSensitivityAnalyzer.isCommonRoundSensitivity(73));

        // History append + encode/decode round-trip
        int[] hist = new int[0];
        for (int v : new int[]{73, 73, 74, 73, 73}) {
            hist = MouseSensitivityAnalyzer.appendHistory(hist, v, 4);
        }
        assertArrayEquals(new int[]{73, 74, 73, 73}, hist);
        String encoded = MouseSensitivityAnalyzer.encodeHistory(hist);
        assertEquals("73,74,73,73", encoded);
        assertArrayEquals(hist, MouseSensitivityAnalyzer.decodeHistory(encoded));
        assertArrayEquals(new int[]{50, 100}, MouseSensitivityAnalyzer.decodeHistory("50, bad, -5, 250, 100"));
        assertEquals(0, MouseSensitivityAnalyzer.decodeHistory("").length);
    }

    private static float bouncePitch(float currentPitch, float magnitude) {
        float next = currentPitch + magnitude;
        if (next > 70.0f) {
            next = currentPitch - magnitude;
        }
        if (next < -70.0f) {
            next = currentPitch + magnitude;
        }
        return next;
    }
}
