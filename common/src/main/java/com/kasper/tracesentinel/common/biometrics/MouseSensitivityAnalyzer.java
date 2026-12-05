package com.kasper.tracesentinel.common.biometrics;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Biometric Minecraft client mouse sensitivity analyzer over the {@code deltaPitch} rotation stream.
 *
 * <p>Solves two fundamental failure modes of naive pairwise GCD estimators:
 * <ol>
 *   <li><b>2^(1/3) harmonic jump</b> (100% -&gt; 143%, 70% -&gt; 106%, 52% -&gt; 83%, 90% -&gt; 130%):
 *       uses a grid maximum-likelihood quantizer derived directly from the vanilla Minecraft rotation formula
 *       {@code step(pct) = ((pct / 200.0) * 0.6 + 0.2)^3 * 1.2} ({@code 8.0 * 0.15}).
 *       For true 100% sensitivity, odd multiples of 0.15 deg immediately reject the 143% (0.30 deg)
 *       candidate, while for true 143% the maximum-step family rule selects 143% instead of collapsing
 *       into the 100% subharmonic.</li>
 *   <li><b>Transient noise from teleports, world switches, zoom mods, and cinematic camera</b>:
 *       uses a zero-allocation 128-sample ring buffer on the packet hot path, teleport suppression,
 *       a strict inlier threshold ({@code inlierRate >= 0.85}), and multi-session mode stabilization.</li>
 * </ol>
 */
public final class MouseSensitivityAnalyzer {

    public static final int RING_CAPACITY = 128;
    public static final int MIN_ESTIMATE_SAMPLES = 60;
    public static final int STABLE_SAMPLES = 100;
    public static final double MIN_INLIER_RATE = 0.85;
    public static final double MIN_CONFIDENCE = 0.80;

    private static final double MIN_DELTA_PITCH = 0.004;
    private static final double MAX_DELTA_PITCH = 25.0;
    private static final float MAX_ABS_PITCH = 89.0f;
    private static final long TELEPORT_IGNORE_MS = 350L;
    private static final int TELEPORT_SKIP_PACKETS = 3;

    /** Precomputed pitch step sizes for integer slider percentages 0..200%. */
    private static final double[] INT_STEPS = new double[201];

    static {
        for (int pct = 0; pct <= 200; pct++) {
            INT_STEPS[pct] = stepForPct(pct);
        }
    }

    private MouseSensitivityAnalyzer() {
    }

    public static double stepForPct(double pct) {
        double sens = pct / 200.0;
        double f = sens * 0.6 + 0.2;
        return f * f * f * 1.2;
    }

    public static double pctForStep(double step) {
        if (step <= 0.0) {
            return -1.0;
        }
        double f = Math.cbrt(step / 1.2);
        double sens = (f - 0.2) / 0.6;
        return sens * 200.0;
    }

    /** Sensitivity estimation output from a batch of {@code deltaPitch} samples. */
    public record Estimate(
            boolean valid,
            int pct,
            double rawPct,
            double confidence,
            double inlierRate,
            int sampleCount,
            boolean nonInteger
    ) {
        public static final Estimate INVALID = new Estimate(false, -1, -1.0, 0.0, 0.0, 0, false);
    }

    /**
     * Thread-safe, lightweight per-player sampler (~1.1 KB RAM, zero allocations on rotation packets).
     * Invoked from Netty packet threads on {@code PLAYER_ROTATION} / {@code POSITION_AND_ROTATION}.
     */
    public static final class SessionSampler {
        private final double[] ring = new double[RING_CAPACITY];
        private int writePos = 0;
        private int count = 0;
        private float lastPitch = 0.0f;
        private boolean hasLastPitch = false;
        private long ignoreUntilMs = 0L;
        private int skipPackets = 0;
        private int lastEvaluatedAt = 0;
        private volatile boolean stabilized = false;
        private volatile Estimate latestEstimate = Estimate.INVALID;

        public synchronized void markTeleport(long nowMs) {
            this.hasLastPitch = false;
            this.ignoreUntilMs = Math.max(this.ignoreUntilMs, nowMs + TELEPORT_IGNORE_MS);
            this.skipPackets = Math.max(this.skipPackets, TELEPORT_SKIP_PACKETS);
        }

        public synchronized void reset() {
            this.writePos = 0;
            this.count = 0;
            this.hasLastPitch = false;
            this.ignoreUntilMs = 0L;
            this.skipPackets = 0;
            this.lastEvaluatedAt = 0;
            this.stabilized = false;
            this.latestEstimate = Estimate.INVALID;
        }

        public boolean isStabilized() {
            return stabilized;
        }

        public Estimate getLatestEstimate() {
            return latestEstimate;
        }

        /**
         * Records a client pitch update. Returns a non-null valid estimate only at checkpoints
         * (60, 100, 128 samples) to avoid unnecessary CPU load on Netty threads.
         */
        public Estimate recordPitch(float pitch, long nowMs, boolean suppressSampling) {
            if (stabilized) {
                return null;
            }
            if (Float.isNaN(pitch) || Float.isInfinite(pitch)) {
                return null;
            }
            synchronized (this) {
                if (stabilized) {
                    return null;
                }
                if (suppressSampling || nowMs < ignoreUntilMs) {
                    this.lastPitch = pitch;
                    this.hasLastPitch = true;
                    return null;
                }
                if (skipPackets > 0) {
                    skipPackets--;
                    this.lastPitch = pitch;
                    this.hasLastPitch = true;
                    return null;
                }
                if (!hasLastPitch) {
                    this.lastPitch = pitch;
                    this.hasLastPitch = true;
                    return null;
                }
                float prev = this.lastPitch;
                this.lastPitch = pitch;
                if (Math.abs(pitch) >= MAX_ABS_PITCH || Math.abs(prev) >= MAX_ABS_PITCH) {
                    return null;
                }
                double delta = Math.abs((double) pitch - (double) prev);
                if (delta < MIN_DELTA_PITCH || delta > MAX_DELTA_PITCH) {
                    return null;
                }
                ring[writePos] = delta;
                writePos = (writePos + 1) % RING_CAPACITY;
                if (count < RING_CAPACITY) {
                    count++;
                }

                boolean checkpoint = (count == MIN_ESTIMATE_SAMPLES && lastEvaluatedAt < MIN_ESTIMATE_SAMPLES)
                        || (count == STABLE_SAMPLES && lastEvaluatedAt < STABLE_SAMPLES)
                        || (count == RING_CAPACITY && (lastEvaluatedAt < RING_CAPACITY || (writePos == 0)));
                if (!checkpoint) {
                    return null;
                }
                lastEvaluatedAt = count;
                double[] copy = new double[count];
                System.arraycopy(ring, 0, copy, 0, count);
                Estimate est = analyzeDeltas(copy, count);
                if (est.valid()) {
                    this.latestEstimate = est;
                    if (count >= STABLE_SAMPLES && est.confidence() >= 0.90) {
                        this.stabilized = true;
                    }
                    return est;
                }
                return null;
            }
        }
    }

    /**
     * Runs the grid ML quantizer over a batch of {@code deltaPitch} samples.
     * Pure stateless function suitable for unit testing and offline verification.
     */
    public static Estimate analyzeDeltas(double[] deltas, int length) {
        if (deltas == null || length < MIN_ESTIMATE_SAMPLES) {
            return Estimate.INVALID;
        }
        int n = Math.min(length, deltas.length);
        double[] clean = new double[n];
        int m = 0;
        for (int i = 0; i < n; i++) {
            double d = deltas[i];
            if (Double.isFinite(d) && d >= MIN_DELTA_PITCH && d <= MAX_DELTA_PITCH) {
                clean[m++] = d;
            }
        }
        if (m < MIN_ESTIMATE_SAMPLES) {
            return Estimate.INVALID;
        }

        // Step 1: Search 201 integer slider percentages (0..200%)
        Candidate bestInt = searchIntegerGrid(clean, m);
        if (bestInt != null && bestInt.inlierRate >= MIN_INLIER_RATE && bestInt.confidence >= MIN_CONFIDENCE) {
            return new Estimate(
                    true,
                    (int) Math.round(bestInt.pct),
                    Math.round(bestInt.pct * 10.0) / 10.0,
                    round3(bestInt.confidence),
                    round3(bestInt.inlierRate),
                    m,
                    false
            );
        }

        // Step 2: Fine 0.2% grid for players who edited options.txt manually (non-integer sensitivity)
        Candidate bestFine = searchFineGrid(clean, m);
        if (bestFine != null && bestFine.inlierRate >= MIN_INLIER_RATE && bestFine.confidence >= MIN_CONFIDENCE) {
            double roundedRaw = Math.round(bestFine.pct * 10.0) / 10.0;
            int nearestInt = (int) Math.round(roundedRaw);
            boolean nonInt = Math.abs(roundedRaw - nearestInt) >= 0.15;
            return new Estimate(
                    true,
                    nearestInt,
                    roundedRaw,
                    round3(bestFine.confidence),
                    round3(bestFine.inlierRate),
                    m,
                    nonInt
            );
        }

        return Estimate.INVALID;
    }

    private record Candidate(double pct, double step, double inlierRate, double avgNormErr, double confidence) {
    }

    private static Candidate searchIntegerGrid(double[] clean, int m) {
        Candidate[] qualified = new Candidate[201];
        int qCount = 0;
        for (int pct = 200; pct >= 0; pct--) {
            double step = INT_STEPS[pct];
            Candidate c = evaluateCandidate(clean, m, pct, step, 0.022, 0.0008);
            if (c != null && c.inlierRate >= MIN_INLIER_RATE) {
                qualified[qCount++] = c;
            }
        }
        if (qCount == 0) {
            return null;
        }
        return selectBestHarmonicCandidate(qualified, qCount);
    }

    private static Candidate searchFineGrid(double[] clean, int m) {
        Candidate[] qualified = new Candidate[1001];
        int qCount = 0;
        for (int idx = 1000; idx >= 0; idx--) {
            double pct = idx * 0.2;
            double step = stepForPct(pct);
            Candidate c = evaluateCandidate(clean, m, pct, step, 0.018, 0.0007);
            if (c != null && c.inlierRate >= MIN_INLIER_RATE) {
                qualified[qCount++] = c;
            }
        }
        if (qCount == 0) {
            return null;
        }
        return selectBestHarmonicCandidate(qualified, qCount);
    }

    private static Candidate evaluateCandidate(
            double[] clean,
            int m,
            double pct,
            double step,
            double relTol,
            double minAbsTol
    ) {
        // Keep maximum absolute error below 0.30 step so quantization cannot degenerate
        double tol = Math.min(step * 0.30, Math.max(minAbsTol, step * relTol));
        int inliers = 0;
        double sumNormErr = 0.0;
        double sumK = 0.0;
        for (int i = 0; i < m; i++) {
            double d = clean[i];
            long k = Math.max(1L, Math.round(d / step));
            double err = Math.abs(d - k * step);
            if (err <= tol) {
                inliers++;
                sumNormErr += (err / step);
                sumK += k;
            }
        }
        double inlierRate = (double) inliers / m;
        if (inlierRate < MIN_INLIER_RATE) {
            return null;
        }
        double avgNormErr = inliers > 0 ? (sumNormErr / inliers) : 1.0;
        double avgK = inliers > 0 ? (sumK / inliers) : 999.0;
        // Guard against tiny degenerate steps that match arbitrary deltas via huge integer multipliers
        if (avgK > 220.0 && pct < 15.0) {
            return null;
        }
        double errPenalty = Math.min(0.45, avgNormErr * 12.0);
        double conf = Math.max(0.0, Math.min(1.0, inlierRate * (1.0 - errPenalty)));
        return new Candidate(pct, step, inlierRate, avgNormErr, conf);
    }

    /**
     * Among all candidates meeting {@code inlierRate >= 0.85}, selects the largest-step harmonic
     * family (rejecting trivial subharmonics step/2, step/3) and picks the highest-quality candidate
     * within that neighborhood.
     */
    private static Candidate selectBestHarmonicCandidate(Candidate[] qualified, int qCount) {
        // qualified is already sorted descending by pct (and therefore by step)
        double maxStep = qualified[0].step;
        double familyFloorStep = maxStep * 0.82;

        Candidate best = null;
        for (int i = 0; i < qCount; i++) {
            Candidate c = qualified[i];
            if (c.step < familyFloorStep) {
                break;
            }
            if (best == null) {
                best = c;
                continue;
            }
            double scoreC = c.inlierRate - c.avgNormErr * 6.0;
            double scoreB = best.inlierRate - best.avgNormErr * 6.0;
            if (scoreC > scoreB + 1e-6) {
                best = c;
            }
        }
        return best;
    }

    /**
     * Resolves a stable statistical mode across recent sessions (up to 12 sessions)
     * so a single noisy session cannot overwrite a player's established sensitivity profile.
     */
    public static int resolveStableMode(int[] recentHistory, int newPct, double newConf, int prevModePct) {
        if (newPct < 0 || newPct > 200 || newConf < MIN_CONFIDENCE) {
            return prevModePct;
        }
        if (recentHistory == null || recentHistory.length == 0) {
            return newPct;
        }
        Map<Integer, Integer> counts = new LinkedHashMap<>();
        for (int val : recentHistory) {
            if (val >= 0 && val <= 200) {
                counts.merge(val, 1, Integer::sum);
            }
        }
        counts.merge(newPct, 1, Integer::sum);

        int bestPct = newPct;
        int bestCount = -1;
        for (Map.Entry<Integer, Integer> entry : counts.entrySet()) {
            int pct = entry.getKey();
            int cnt = entry.getValue();
            if (cnt > bestCount || (cnt == bestCount && pct == newPct)) {
                bestCount = cnt;
                bestPct = pct;
            }
        }
        return bestPct;
    }

    public static boolean isDefaultSensitivity(int pct) {
        return pct >= 99 && pct <= 101;
    }

    public static boolean isCommonRoundSensitivity(int pct) {
        return pct == 50 || pct == 60 || pct == 70 || pct == 75 || pct == 80
                || pct == 90 || pct == 100 || pct == 120 || pct == 150 || pct == 200;
    }

    public static int[] appendHistory(int[] existing, int value, int maxLen) {
        if (value < 0 || value > 200) {
            return existing != null ? existing : new int[0];
        }
        if (existing == null || existing.length == 0) {
            return new int[]{value};
        }
        int keep = Math.min(existing.length, Math.max(1, maxLen) - 1);
        int[] out = new int[keep + 1];
        System.arraycopy(existing, existing.length - keep, out, 0, keep);
        out[keep] = value;
        return out;
    }

    public static String encodeHistory(int[] hist) {
        if (hist == null || hist.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(hist.length * 4);
        for (int i = 0; i < hist.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(hist[i]);
        }
        return sb.toString();
    }

    public static int[] decodeHistory(String raw) {
        if (raw == null || raw.isBlank()) {
            return new int[0];
        }
        String[] parts = raw.split(",");
        int[] tmp = new int[parts.length];
        int n = 0;
        for (String p : parts) {
            try {
                int v = Integer.parseInt(p.trim());
                if (v >= 0 && v <= 200) {
                    tmp[n++] = v;
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return Arrays.copyOf(tmp, n);
    }

    private static double round3(double v) {
        return Math.round(v * 1000.0) / 1000.0;
    }
}
