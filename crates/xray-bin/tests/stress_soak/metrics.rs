//! Soak RSS metric evaluation for plateau and low-watermark leak checks.

const MIN_RSS_SAMPLES: usize = 30;
const MIN_LOW_WATERMARKS: usize = 3;
const PLATEAU_MIN_KIB: u128 = 50 * 1024;
const LEAK_TOTAL_DRIFT_KIB: u128 = 2 * 1024;
const LEAK_SEGMENT_MIN_KIB: u128 = 256;

fn mean_kib(samples: &[u64]) -> u128 {
    let sum = samples
        .iter()
        .fold(0u128, |acc, &sample| acc.saturating_add(u128::from(sample)));
    sum / samples.len() as u128
}

pub(super) fn evaluate(
    rss_samples: &[u64],
    low_watermarks: &[u64],
    churn_rounds: u64,
) -> Result<String, String> {
    if churn_rounds == 0 {
        return Err("soak metrics rejected: workload churn_rounds is zero".to_string());
    }
    if rss_samples.is_empty() {
        return Err("soak metrics rejected: no RSS samples".to_string());
    }
    if rss_samples.len() < MIN_RSS_SAMPLES {
        return Err(format!(
            "soak metrics rejected: {} RSS samples is below the minimum {}",
            rss_samples.len(),
            MIN_RSS_SAMPLES
        ));
    }
    if rss_samples.contains(&0) {
        return Err("soak metrics rejected: RSS samples contain zero".to_string());
    }
    if low_watermarks.is_empty() {
        return Err("soak metrics rejected: no low-watermark rounds".to_string());
    }
    if low_watermarks.len() < MIN_LOW_WATERMARKS {
        return Err(format!(
            "soak metrics rejected: {} low-watermark rounds is below the minimum {}",
            low_watermarks.len(),
            MIN_LOW_WATERMARKS
        ));
    }
    if low_watermarks.contains(&0) {
        return Err("soak metrics rejected: low-watermark rounds contain zero".to_string());
    }

    let third = rss_samples.len() / 3;
    let early = mean_kib(&rss_samples[..third]);
    let late = mean_kib(&rss_samples[rss_samples.len() - third..]);
    let plateau_growth = late.saturating_sub(early);
    let plateau_ceiling = PLATEAU_MIN_KIB.max(early * 5 / 100);
    if plateau_growth > plateau_ceiling {
        return Err(format!(
            "soak metrics rejected: plateau RSS grew {plateau_growth} KiB ({early} -> {late} KiB), exceeding the {plateau_ceiling} KiB bound"
        ));
    }

    let min_segment = low_watermarks
        .windows(2)
        .map(|pair| u128::from(pair[1].saturating_sub(pair[0])))
        .min()
        .unwrap_or(0);
    let first = low_watermarks[0];
    let last = low_watermarks[low_watermarks.len() - 1];
    let total_drift = u128::from(last.saturating_sub(first));
    let per_10k = total_drift.saturating_mul(10_000) / u128::from(churn_rounds);
    let platform_growth_consistent = plateau_growth >= LEAK_SEGMENT_MIN_KIB;

    if total_drift >= LEAK_TOTAL_DRIFT_KIB
        && min_segment >= LEAK_SEGMENT_MIN_KIB
        && platform_growth_consistent
    {
        return Err(format!(
            "soak metrics rejected: low-watermark leak: {:?}, drift normalized by total workload {total_drift} KiB over {churn_rounds} rounds, per 10k rounds {per_10k} KiB, min segment {min_segment} KiB, plateau {early} -> {late} KiB (+{plateau_growth} KiB)",
            low_watermarks
        ));
    }

    Ok(format!(
        "soak metrics ok: plateau {early} -> {late} KiB (+{plateau_growth} KiB, bound {plateau_ceiling} KiB), low watermarks {:?} drift normalized by total workload {total_drift} KiB over {churn_rounds} rounds, per 10k rounds {per_10k} KiB, min segment {min_segment} KiB",
        low_watermarks
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASELINE_KIB: u64 = 11 * 1024;

    fn rss_linear(start: u64, step: u64, len: usize) -> Vec<u64> {
        (0..len)
            .map(|i| start + step * u64::try_from(i).expect("index fits u64"))
            .collect()
    }

    #[test]
    fn soak_metrics_rejects_synthetic_monotonic_leak_missed_by_old_threshold() {
        let rss = rss_linear(BASELINE_KIB, 40, 60);
        let early = mean_kib(&rss[..20]);
        let late = mean_kib(&rss[40..]);
        let old_ceiling = PLATEAU_MIN_KIB.max(early / 20);
        assert!(late - early <= old_ceiling);
        let low = [BASELINE_KIB, BASELINE_KIB + 1_200, BASELINE_KIB + 2_400];
        let err = evaluate(&rss, &low, 200_000)
            .expect_err("sustained low-watermark growth must be rejected as a leak");
        assert!(err.contains("leak"), "{err}");
        assert!(err.contains("per 10k"), "{err}");
    }

    #[test]
    fn soak_metrics_accepts_fluctuating_noise() {
        let rss: Vec<u64> = (0..60)
            .map(|i| match i % 4 {
                0 => BASELINE_KIB,
                1 => BASELINE_KIB + 180,
                2 => BASELINE_KIB - 120,
                _ => BASELINE_KIB + 96,
            })
            .collect();
        let low = [BASELINE_KIB, BASELINE_KIB + 150, BASELINE_KIB - 80];
        evaluate(&rss, &low, 50_000).expect("non-monotonic fluctuation must not be a leak");
    }

    #[test]
    fn soak_metrics_accepts_single_peak() {
        let mut rss = vec![BASELINE_KIB; 60];
        rss[50] = 45 * 1024;
        let low = [BASELINE_KIB, 14 * 1024, BASELINE_KIB];
        evaluate(&rss, &low, 100_000).expect("single peak must not be classified as leak");
    }

    #[test]
    fn soak_metrics_preserves_one_time_step_and_hard_cap() {
        let rss = rss_linear(BASELINE_KIB, 40, 60);
        let stepped = [BASELINE_KIB, BASELINE_KIB + 3_000, BASELINE_KIB + 3_000];
        evaluate(&rss, &stepped, 100_000)
            .expect("a one-time step must not be classified as a sustained leak");

        let mut step_rss = vec![BASELINE_KIB; 60];
        for sample in &mut step_rss[30..] {
            *sample = 90 * 1024;
        }
        let stable = [BASELINE_KIB, BASELINE_KIB, BASELINE_KIB];
        let err = evaluate(&step_rss, &stable, 100_000)
            .expect_err("a step beyond the P5 hard cap must still be rejected");
        assert!(err.contains("plateau"), "{err}");
    }

    #[test]
    fn soak_metrics_rejects_insufficient_samples() {
        let ok_rss = vec![BASELINE_KIB; MIN_RSS_SAMPLES];
        let ok_low = [BASELINE_KIB; MIN_LOW_WATERMARKS];
        assert!(evaluate(&ok_rss, &ok_low, 10_000).is_ok());
        assert!(evaluate(&ok_rss[..MIN_RSS_SAMPLES - 1], &ok_low, 10_000).is_err());
        assert!(evaluate(&[], &ok_low, 10_000).is_err());
        assert!(evaluate(&ok_rss, &[], 10_000).is_err());
        assert!(evaluate(&ok_rss, &ok_low[..MIN_LOW_WATERMARKS - 1], 10_000).is_err());
        let mut zero_rss = ok_rss.clone();
        zero_rss[5] = 0;
        assert!(evaluate(&zero_rss, &ok_low, 10_000).is_err());
        let mut zero_low = ok_low;
        zero_low[1] = 0;
        assert!(evaluate(&ok_rss, &zero_low, 10_000).is_err());
    }

    #[test]
    fn soak_metrics_total_drift_threshold_boundary() {
        let rss = rss_linear(BASELINE_KIB, 40, 60);
        let at_threshold = [BASELINE_KIB, BASELINE_KIB + 1_024, BASELINE_KIB + 2_048];
        let err = evaluate(&rss, &at_threshold, 100_000)
            .expect_err("total drift at the threshold must be rejected");
        assert!(err.contains("normalized by total workload"), "{err}");
        let below_threshold = [BASELINE_KIB, BASELINE_KIB + 1_024, BASELINE_KIB + 2_047];
        evaluate(&rss, &below_threshold, 100_000)
            .expect("total drift below the threshold must not be rejected");
    }

    #[test]
    fn soak_metrics_segment_drift_threshold_boundary() {
        let rss = rss_linear(BASELINE_KIB, 40, 60);
        let at_threshold = [BASELINE_KIB, BASELINE_KIB + 256, BASELINE_KIB + 2_304];
        evaluate(&rss, &at_threshold, 100_000)
            .expect_err("minimum segment at the threshold must be rejected");
        let below_threshold = [BASELINE_KIB, BASELINE_KIB + 255, BASELINE_KIB + 2_304];
        evaluate(&rss, &below_threshold, 100_000)
            .expect("minimum segment below the threshold must not be rejected");
    }

    #[test]
    fn soak_metrics_platform_growth_threshold_boundary() {
        let low = [BASELINE_KIB, BASELINE_KIB + 1_024, BASELINE_KIB + 2_048];
        let at_threshold: Vec<u64> = (0..30)
            .map(|i| {
                if i >= 20 {
                    BASELINE_KIB + 256
                } else {
                    BASELINE_KIB
                }
            })
            .collect();
        evaluate(&at_threshold, &low, 100_000)
            .expect_err("platform growth at the threshold must be rejected");
        let below_threshold: Vec<u64> = (0..30)
            .map(|i| {
                if i >= 20 {
                    BASELINE_KIB + 255
                } else {
                    BASELINE_KIB
                }
            })
            .collect();
        evaluate(&below_threshold, &low, 100_000)
            .expect("platform growth below the threshold must not be rejected");
    }

    #[test]
    fn soak_metrics_rejects_insufficient_workload() {
        let rss = vec![BASELINE_KIB; MIN_RSS_SAMPLES];
        let low = [BASELINE_KIB; MIN_LOW_WATERMARKS];
        let err = evaluate(&rss, &low, 0).expect_err("zero churn workload must be rejected");
        assert!(err.contains("workload"), "{err}");
    }

    #[test]
    fn soak_metrics_handles_extreme_values_without_overflow() {
        let rss = vec![u64::MAX; MIN_RSS_SAMPLES];
        let low = [u64::MAX - 2_400, u64::MAX - 1_200, u64::MAX];
        evaluate(&rss, &low, u64::MAX).expect("extreme values must not overflow");
    }
}
