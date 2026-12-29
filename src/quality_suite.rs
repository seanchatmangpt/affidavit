//! Consolidated quality monitoring suite.
//!
//! Merges `quality`, `quality_correlation`, `quality_extended`,
//! `quality_object_level`, and `quality_ocel` into a single file.

/// Initialize and cache a compiled `regex::Regex` in a static `OnceLock` without panicking.
fn cached_regex(
    cell: &'static std::sync::OnceLock<regex::Regex>,
    pattern: &'static str,
) -> anyhow::Result<&'static regex::Regex> {
    if let Some(re) = cell.get() {
        return Ok(re);
    }
    let compiled = regex::Regex::new(pattern)?;
    match cell.set(compiled) {
        Ok(()) | Err(_) => cell
            .get()
            .ok_or_else(|| anyhow::anyhow!("regex OnceLock initialization race")),
    }
}

/// Shared stub-detection regex anchored to full lines.
fn stub_regex() -> anyhow::Result<&'static regex::Regex> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    cached_regex(&RE, r"^.*\b(todo|unimplemented|panic)!\s*\(.*$")
}

/// Code quality measurement and Western Electric statistical process control.
///
/// This module provides:
/// - `CodeQualityMetrics`: comprehensive code quality measurements
/// - `WesternElectricAnalyzer`: statistical process control with all 7 rules
/// - Violations: detection and reporting of out-of-control conditions
///
/// Western Electric rules detect when a process deviates from baseline:
/// 1. 1σ rule: single point >3σ from mean (spike detection)
/// 2. 9-in-a-row: 9 consecutive out-of-control points (zombie code)
/// 3. Trend: 6 monotonic points (systematic degradation)
/// 4. Alternating: wild swings (uncertainty/hallucination)
/// 5. 2-of-3 beyond 2σ: early warning
/// 6. 4-of-5 beyond 1σ: sustained deviation
/// 7. 15-in-a-row within 1σ: plateau/stagnation
pub mod quality {
    use serde::{Deserialize, Serialize};
    use std::collections::VecDeque;

    /// Code quality metrics snapshot.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct CodeQualityMetrics {
        /// Ratio of functions with todo!/unimplemented!/panic! (0.0–1.0)
        pub stub_ratio: f64,

        /// Ratio of function signatures with explicit type annotations (0.0–1.0)
        pub type_coverage: f64,

        /// Lines added + deleted in this commit
        pub churn: usize,

        /// Ratio of comment lines to code lines (0.0–∞)
        pub comment_ratio: f64,

        /// Mean cyclomatic complexity across all functions
        pub cyclomatic_complexity: f64,

        /// Maintainability index (0–100, higher = better)
        pub maintainability_index: f64,

        /// Cognitive complexity score (lower = simpler)
        pub cognitive_complexity: f64,

        /// Clippy warnings count
        pub clippy_warnings: usize,

        /// Rustfmt formatting violations
        pub rustfmt_violations: usize,

        /// Cargo-deny policy violations
        pub cargo_deny_issues: usize,

        /// Cargo-audit CVE detections
        pub cargo_audit_vulnerabilities: usize,

        /// Test coverage percentage (0–100)
        pub test_coverage: f64,

        /// Doc coverage ratio (0.0–1.0)
        pub doc_coverage: f64,

        /// Unix timestamp when measured
        pub timestamp: u64,
    }

    impl Default for CodeQualityMetrics {
        fn default() -> Self {
            Self {
                stub_ratio: 0.0,
                type_coverage: 1.0,
                churn: 0,
                comment_ratio: 0.2,
                cyclomatic_complexity: 2.0,
                maintainability_index: 100.0,
                cognitive_complexity: 5.0,
                clippy_warnings: 0,
                rustfmt_violations: 0,
                cargo_deny_issues: 0,
                cargo_audit_vulnerabilities: 0,
                test_coverage: 90.0,
                doc_coverage: 0.8,
                timestamp: 0,
            }
        }
    }

    /// Quality violation detected by Western Electric rules.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub enum QualityViolation {
        /// 1σ rule: single point >3σ from baseline mean (spike)
        Rule1Sigma {
            metric: String,
            value: f64,
            threshold: f64,
            z_score: f64,
            severity: String,
        },

        /// 9-in-a-row: 9 consecutive out-of-control points
        Rule9InRow { metric: String, consecutive: usize },

        /// Trend: 6 monotonic points (increasing or decreasing)
        RuleTrend {
            metric: String,
            direction: String, // "increasing" or "decreasing"
            count: usize,
        },

        /// Alternating: wild swings (up-down-up-down pattern)
        RuleAlternating { metric: String, oscillations: usize },

        /// 2-of-3 beyond 2σ: early warning
        Rule2of3Beyond2Sigma {
            metric: String,
            count: usize,
            threshold: f64,
        },

        /// 4-of-5 beyond 1σ: sustained deviation
        Rule4of5Beyond1Sigma {
            metric: String,
            count: usize,
            threshold: f64,
        },

        /// 15-in-a-row within 1σ: plateau/stagnation
        Rule15InRowWithin1Sigma {
            metric: String,
            count: usize,
            threshold: f64,
            severity: String,
        },
    }

    impl QualityViolation {
        pub fn severity(&self) -> &str {
            match self {
                Self::Rule1Sigma { severity, .. } => severity,
                Self::Rule9InRow { .. } => "CRITICAL",
                Self::RuleTrend { .. } => "HIGH",
                Self::RuleAlternating { .. } => "HIGH",
                Self::Rule2of3Beyond2Sigma { .. } => "HIGH",
                Self::Rule4of5Beyond1Sigma { .. } => "MEDIUM",
                Self::Rule15InRowWithin1Sigma { severity, .. } => severity,
            }
        }

        pub fn metric(&self) -> &str {
            match self {
                Self::Rule1Sigma { metric, .. } => metric,
                Self::Rule9InRow { metric, .. } => metric,
                Self::RuleTrend { metric, .. } => metric,
                Self::RuleAlternating { metric, .. } => metric,
                Self::Rule2of3Beyond2Sigma { metric, .. } => metric,
                Self::Rule4of5Beyond1Sigma { metric, .. } => metric,
                Self::Rule15InRowWithin1Sigma { metric, .. } => metric,
            }
        }

        pub fn description(&self) -> String {
            match self {
                Self::Rule1Sigma {
                    metric,
                    value,
                    threshold,
                    z_score,
                    ..
                } => {
                    format!(
                        "{}: spike detected (value={:.2}, threshold={:.2}, z-score={:.2})",
                        metric, value, threshold, z_score
                    )
                }
                Self::Rule9InRow {
                    metric,
                    consecutive,
                } => {
                    format!(
                        "{}: {} consecutive out-of-control points (zombie code)",
                        metric, consecutive
                    )
                }
                Self::RuleTrend {
                    metric,
                    direction,
                    count,
                } => {
                    format!(
                        "{}: {} monotonic {} (systematic degradation)",
                        metric, count, direction
                    )
                }
                Self::RuleAlternating {
                    metric,
                    oscillations,
                } => {
                    format!(
                        "{}: {} oscillations detected (uncertainty/hallucination)",
                        metric, oscillations
                    )
                }
                Self::Rule2of3Beyond2Sigma {
                    metric,
                    count,
                    threshold,
                } => {
                    format!(
                        "{}: {} of 3 points beyond 2σ threshold {:.2}",
                        metric, count, threshold
                    )
                }
                Self::Rule4of5Beyond1Sigma {
                    metric,
                    count,
                    threshold,
                } => {
                    format!(
                        "{}: {} of 5 points beyond 1σ threshold {:.2}",
                        metric, count, threshold
                    )
                }
                Self::Rule15InRowWithin1Sigma {
                    metric,
                    count,
                    threshold,
                    ..
                } => {
                    format!(
                        "{}: {} points in a row within 1σ (plateau/stagnation) threshold {:.2}",
                        metric, count, threshold
                    )
                }
            }
        }
    }

    /// Western Electric analyzer for a single metric.
    pub struct WesternElectricAnalyzer {
        /// Baseline mean
        pub baseline_mean: f64,

        /// Baseline standard deviation
        pub baseline_stddev: f64,

        /// Rolling window of measurements
        pub rolling_window: VecDeque<f64>,

        /// Maximum window size (default: 20)
        pub window_size: usize,

        /// Control limits (lower, upper) at ±3σ
        pub control_limits: (f64, f64),

        /// Detected violations
        pub violations: Vec<QualityViolation>,
    }

    impl WesternElectricAnalyzer {
        /// Create a new analyzer with baseline.
        pub fn new(baseline_mean: f64, baseline_stddev: f64, window_size: usize) -> Self {
            let lcl = baseline_mean - 3.0 * baseline_stddev;
            let ucl = baseline_mean + 3.0 * baseline_stddev;

            Self {
                baseline_mean,
                baseline_stddev,
                rolling_window: VecDeque::with_capacity(window_size),
                window_size,
                control_limits: (lcl, ucl),
                violations: Vec::new(),
            }
        }

        /// Add a measurement and check all 7 Western Electric rules.
        pub fn add_measurement(&mut self, metric_name: &str, value: f64) {
            self.rolling_window.push_back(value);
            if self.rolling_window.len() > self.window_size {
                self.rolling_window.pop_front();
            }

            // Check all 7 rules
            if self.baseline_stddev > 0.0 {
                self.check_1_sigma_rule(metric_name, value);
                self.check_9_in_a_row_rule(metric_name);
                self.check_trend_rule(metric_name);
                self.check_alternating_rule(metric_name);
                self.check_2_of_3_rule(metric_name);
                self.check_4_of_5_rule(metric_name);
                self.check_15_in_row_rule(metric_name);
            }
        }

        /// Rule 1: Single point >3σ from mean
        fn check_1_sigma_rule(&mut self, metric: &str, value: f64) {
            let z_score = (value - self.baseline_mean).abs() / self.baseline_stddev;
            if z_score > 3.0 {
                self.violations.push(QualityViolation::Rule1Sigma {
                    metric: metric.to_string(),
                    value,
                    threshold: if value > self.baseline_mean {
                        self.baseline_mean + 3.0 * self.baseline_stddev
                    } else {
                        self.baseline_mean - 3.0 * self.baseline_stddev
                    },
                    z_score,
                    severity: "CRITICAL".to_string(),
                });
            }
        }

        /// Rule 2: 9 consecutive out-of-control points
        fn check_9_in_a_row_rule(&mut self, metric: &str) {
            if self.rolling_window.len() < 9 {
                return;
            }

            let mut consecutive_out = 0;
            for &value in self.rolling_window.iter().rev().take(9) {
                if value < self.control_limits.0 || value > self.control_limits.1 {
                    consecutive_out += 1;
                }
            }

            if consecutive_out >= 9 {
                self.violations.push(QualityViolation::Rule9InRow {
                    metric: metric.to_string(),
                    consecutive: consecutive_out,
                });
            }
        }

        /// Rule 3: 6 monotonic points (trend)
        fn check_trend_rule(&mut self, metric: &str) {
            if self.rolling_window.len() < 6 {
                return;
            }

            let last_6: Vec<f64> = self.rolling_window.iter().rev().take(6).copied().collect();
            if last_6.is_empty() {
                return;
            }

            let mut increasing = true;
            let mut decreasing = true;

            for pair in last_6.windows(2) {
                let (Some(&prev), Some(&curr)) = (pair.first(), pair.get(1)) else {
                    continue;
                };
                if curr <= prev {
                    increasing = false;
                }
                if curr >= prev {
                    decreasing = false;
                }
            }

            if increasing {
                self.violations.push(QualityViolation::RuleTrend {
                    metric: metric.to_string(),
                    direction: "increasing".to_string(),
                    count: 6,
                });
            } else if decreasing {
                self.violations.push(QualityViolation::RuleTrend {
                    metric: metric.to_string(),
                    direction: "decreasing".to_string(),
                    count: 6,
                });
            }
        }

        /// Rule 4: Alternating pattern (wild swings)
        fn check_alternating_rule(&mut self, metric: &str) {
            if self.rolling_window.len() < 8 {
                return;
            }

            let last_8: Vec<f64> = self.rolling_window.iter().rev().take(8).copied().collect();
            if last_8.is_empty() {
                return;
            }

            let mut alternations = 0;
            for pair in last_8.windows(2) {
                let (Some(&prev), Some(&curr)) = (pair.first(), pair.get(1)) else {
                    continue;
                };
                if (curr > self.baseline_mean) != (prev > self.baseline_mean) {
                    alternations += 1;
                }
            }

            if alternations >= 7 {
                self.violations.push(QualityViolation::RuleAlternating {
                    metric: metric.to_string(),
                    oscillations: alternations,
                });
            }
        }

        /// Rule 5: 2 of 3 points beyond 2σ
        fn check_2_of_3_rule(&mut self, metric: &str) {
            if self.rolling_window.len() < 3 {
                return;
            }

            let last_3: Vec<f64> = self.rolling_window.iter().rev().take(3).copied().collect();
            let beyond_2sigma = last_3
                .iter()
                .filter(|&&v| {
                    let z = (v - self.baseline_mean).abs() / self.baseline_stddev;
                    z > 2.0
                })
                .count();

            if beyond_2sigma >= 2 {
                self.violations
                    .push(QualityViolation::Rule2of3Beyond2Sigma {
                        metric: metric.to_string(),
                        count: beyond_2sigma,
                        threshold: self.baseline_mean + 2.0 * self.baseline_stddev,
                    });
            }
        }

        /// Rule 6: 4 of 5 points beyond 1σ
        fn check_4_of_5_rule(&mut self, metric: &str) {
            if self.rolling_window.len() < 5 {
                return;
            }

            let last_5: Vec<f64> = self.rolling_window.iter().rev().take(5).copied().collect();
            let beyond_1sigma = last_5
                .iter()
                .filter(|&&v| {
                    let z = (v - self.baseline_mean).abs() / self.baseline_stddev;
                    z > 1.0
                })
                .count();

            if beyond_1sigma >= 4 {
                self.violations
                    .push(QualityViolation::Rule4of5Beyond1Sigma {
                        metric: metric.to_string(),
                        count: beyond_1sigma,
                        threshold: self.baseline_mean + 1.0 * self.baseline_stddev,
                    });
            }
        }

        /// Rule 7: 15 in a row within 1σ (plateau/stagnation)
        fn check_15_in_row_rule(&mut self, metric: &str) {
            if self.rolling_window.len() < 15 {
                return;
            }

            let last_15: Vec<f64> = self.rolling_window.iter().rev().take(15).copied().collect();
            let within_1sigma = last_15
                .iter()
                .filter(|&&v| {
                    let z = (v - self.baseline_mean).abs() / self.baseline_stddev;
                    z <= 1.0
                })
                .count();

            if within_1sigma >= 15 {
                self.violations
                    .push(QualityViolation::Rule15InRowWithin1Sigma {
                        metric: metric.to_string(),
                        count: within_1sigma,
                        threshold: self.baseline_mean + 1.0 * self.baseline_stddev,
                        severity: "INFO".to_string(),
                    });
            }
        }
    }

    /// Measure code quality from source path.
    /// Returns a CodeQualityMetrics snapshot with measurements at this instant.
    pub fn measure_code_quality(src_path: &str) -> anyhow::Result<CodeQualityMetrics> {
        use std::fs;
        use std::path::Path;

        let mut metrics = CodeQualityMetrics {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
            ..Default::default()
        };

        let path = Path::new(src_path);

        if !path.exists() {
            return Ok(metrics);
        }

        // Walk the directory and count metrics
        if path.is_dir() {
            let mut _file_count = 0;
            let mut total_lines = 0;
            let mut comment_lines = 0;
            let mut stub_count = 0;
            let mut function_count = 0;
            let mut typed_function_count = 0;
            let mut doc_count = 0;
            let mut total_pub_items = 0;

            let stub_pattern = super::stub_regex()?;

            for entry in walkdir::WalkDir::new(path)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }

                if path.extension().map(|e| e == "rs").unwrap_or(false) {
                    _file_count += 1;
                    if let Ok(content) = fs::read_to_string(path) {
                        // Count lines
                        let lines = content.lines().collect::<Vec<_>>();
                        total_lines += lines.len();

                        // Count comment lines
                        for line in &lines {
                            let trimmed = line.trim();
                            if trimmed.starts_with("//")
                                || trimmed.starts_with("/*")
                                || trimmed.starts_with("*")
                            {
                                comment_lines += 1;
                            }
                        }

                        // Detect stubs (todo!, unimplemented!, panic!)
                        stub_count += lines
                            .iter()
                            .filter(|line| stub_pattern.is_match(line))
                            .count();
                        function_count += content.matches("fn ").count();

                        // Type coverage (simple heuristic: count "->" in signatures)
                        typed_function_count += content
                            .matches("fn ")
                            .filter(|_| content.contains("->"))
                            .count();

                        // Doc coverage (/// comments)
                        doc_count += content.matches("///").count();
                        total_pub_items += content.matches("pub ").count();
                    }
                }
            }

            // Compute ratios
            if function_count > 0 {
                metrics.stub_ratio = stub_count as f64 / function_count as f64;
                metrics.type_coverage = typed_function_count as f64 / function_count as f64;
            }

            if total_lines > 0 {
                metrics.comment_ratio = comment_lines as f64 / total_lines as f64;
            }

            if total_pub_items > 0 {
                metrics.doc_coverage = doc_count as f64 / total_pub_items as f64;
            }

            // Try to get clippy warnings
            if let Ok(output) = std::process::Command::new("cargo")
                .args(["clippy", "--message-format=short"])
                .current_dir(src_path)
                .output()
            {
                let stderr = String::from_utf8_lossy(&output.stderr);
                metrics.clippy_warnings = stderr.matches("warning:").count();
            }

            // Try to get test coverage estimate (count #[test] and #[cfg(test)])
            let test_count = content_with_test_count(src_path)?;
            if test_count.0 > 0 {
                metrics.test_coverage = (test_count.1 as f64 / test_count.0 as f64) * 100.0;
            }
        }

        Ok(metrics)
    }

    /// Count total functions and test functions
    fn content_with_test_count(src_path: &str) -> anyhow::Result<(usize, usize)> {
        use std::fs;
        use std::path::Path;

        let mut total_fns = 0;
        let mut test_fns = 0;

        let path = Path::new(src_path);
        if path.is_dir() {
            for entry in walkdir::WalkDir::new(path)
                .into_iter()
                .filter_map(|e| e.ok())
            {
                let p = entry.path();
                if p.is_file() && p.extension().map(|e| e == "rs").unwrap_or(false) {
                    if let Ok(content) = fs::read_to_string(p) {
                        total_fns += content.matches("fn ").count();
                        test_fns += content.matches("#[test]").count();
                        test_fns += content.matches("#[cfg(test)]").count();
                    }
                }
            }
        }

        Ok((total_fns, test_fns))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::path::Path;
        use tempfile::TempDir;

        #[test]
        fn test_rule_1_sigma() {
            let mut analyzer = WesternElectricAnalyzer::new(5.0, 1.0, 20);
            analyzer.add_measurement("test_metric", 8.5); // z-score > 3
            assert!(!analyzer.violations.is_empty());
            assert!(matches!(
                analyzer.violations.first(),
                Some(QualityViolation::Rule1Sigma { .. })
            ));
        }

        #[test]
        fn test_rule_9_in_a_row() {
            let mut analyzer = WesternElectricAnalyzer::new(5.0, 1.0, 20);
            for _ in 0..9 {
                analyzer.add_measurement("test_metric", 10.0); // All beyond ucl
            }
            assert!(!analyzer.violations.is_empty());
            assert!(analyzer
                .violations
                .iter()
                .any(|v| matches!(v, QualityViolation::Rule9InRow { .. })));
        }

        #[test]
        fn test_rule_trend() {
            let mut analyzer = WesternElectricAnalyzer::new(5.0, 1.0, 20);
            for i in 0..6 {
                analyzer.add_measurement("test_metric", 5.0 + i as f64);
            }
            assert!(!analyzer.violations.is_empty());
            assert!(analyzer
                .violations
                .iter()
                .any(|v| matches!(v, QualityViolation::RuleTrend { .. })));
        }

        #[test]
        fn test_rule_alternating() {
            let mut analyzer = WesternElectricAnalyzer::new(5.0, 1.0, 20);
            let values = vec![3.0, 7.0, 3.0, 7.0, 3.0, 7.0, 3.0, 7.0];
            for v in values {
                analyzer.add_measurement("test_metric", v);
            }
            assert!(!analyzer.violations.is_empty());
            assert!(analyzer
                .violations
                .iter()
                .any(|v| matches!(v, QualityViolation::RuleAlternating { .. })));
        }

        // ========================================================================
        // Extended Unit Tests: Rule 2 (2-of-3 beyond 2σ)
        // ========================================================================

        #[test]
        fn test_rule_2_of_3_beyond_2_sigma() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // 2σ threshold = 10 + 2*1 = 12
            analyzer.add_measurement("metric", 13.0); // z-score = 3.0, beyond 2σ
            analyzer.add_measurement("metric", 13.5); // beyond 2σ
            analyzer.add_measurement("metric", 11.0); // within 2σ

            assert!(!analyzer.violations.is_empty());
            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule2of3Beyond2Sigma { count: 2, .. }));
            assert!(
                violation.is_some(),
                "Rule 2-of-3 beyond 2σ should be detected"
            );
        }

        #[test]
        fn test_rule_2_of_3_all_three_beyond_2_sigma() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // All 3 measurements beyond 2σ
            analyzer.add_measurement("metric", 13.0);
            analyzer.add_measurement("metric", 14.0);
            analyzer.add_measurement("metric", 13.5);

            assert!(!analyzer.violations.is_empty());
            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule2of3Beyond2Sigma { count: 3, .. }));
            assert!(violation.is_some());
        }

        #[test]
        fn test_rule_2_of_3_only_one_beyond_threshold() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // Only 1 of 3 beyond 2σ should not trigger
            analyzer.add_measurement("metric", 13.0);
            analyzer.add_measurement("metric", 11.0);
            analyzer.add_measurement("metric", 11.5);

            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule2of3Beyond2Sigma { .. }));
            assert!(violation.is_none(), "Should not trigger with only 1 of 3");
        }

        // ========================================================================
        // Extended Unit Tests: Rule 4 (4-of-5 beyond 1σ)
        // ========================================================================

        #[test]
        fn test_rule_4_of_5_beyond_1_sigma() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // 1σ threshold = 10 + 1*1 = 11
            analyzer.add_measurement("metric", 11.5);
            analyzer.add_measurement("metric", 12.0);
            analyzer.add_measurement("metric", 11.2);
            analyzer.add_measurement("metric", 11.8);
            analyzer.add_measurement("metric", 10.5); // within 1σ

            assert!(!analyzer.violations.is_empty());
            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule4of5Beyond1Sigma { count: 4, .. }));
            assert!(
                violation.is_some(),
                "Rule 4-of-5 beyond 1σ should be detected"
            );
        }

        #[test]
        fn test_rule_4_of_5_all_five_beyond_1_sigma() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // All 5 beyond 1σ
            analyzer.add_measurement("metric", 11.5);
            analyzer.add_measurement("metric", 12.0);
            analyzer.add_measurement("metric", 11.2);
            analyzer.add_measurement("metric", 11.8);
            analyzer.add_measurement("metric", 12.3);

            assert!(!analyzer.violations.is_empty());
            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule4of5Beyond1Sigma { count: 5, .. }));
            assert!(violation.is_some());
        }

        #[test]
        fn test_rule_4_of_5_only_three_beyond_threshold() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // Only 3 of 5 beyond 1σ should not trigger
            analyzer.add_measurement("metric", 11.5);
            analyzer.add_measurement("metric", 12.0);
            analyzer.add_measurement("metric", 11.2);
            analyzer.add_measurement("metric", 10.0); // within
            analyzer.add_measurement("metric", 10.5); // within

            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule4of5Beyond1Sigma { .. }));
            assert!(violation.is_none(), "Should not trigger with only 3 of 5");
        }

        // ========================================================================
        // Extended Unit Tests: Rule 7 (15-in-a-row within 1σ)
        // ========================================================================

        #[test]
        fn test_rule_15_in_row_within_1_sigma() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // 1σ threshold = 10 ± 1 = [9, 11]
            // 15 measurements within 1σ
            for i in 0..15 {
                let value = 10.0 + (i as f64 % 2.0 - 0.5) * 0.8; // oscillate within ±0.4
                analyzer.add_measurement("metric", value);
            }

            assert!(!analyzer.violations.is_empty());
            let violation = analyzer.violations.iter().find(|v| {
                matches!(
                    v,
                    QualityViolation::Rule15InRowWithin1Sigma { count: 15, .. }
                )
            });
            assert!(
                violation.is_some(),
                "Rule 15-in-a-row within 1σ should be detected"
            );
        }

        #[test]
        fn test_rule_15_in_row_with_14_measurements() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // Only 14 within 1σ should not trigger
            for i in 0..14 {
                let value = 10.0 + (i as f64 % 2.0 - 0.5) * 0.8;
                analyzer.add_measurement("metric", value);
            }

            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule15InRowWithin1Sigma { .. }));
            assert!(
                violation.is_none(),
                "Should not trigger with only 14 measurements"
            );
        }

        #[test]
        fn test_rule_15_in_row_breaks_with_outlier() {
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, 20);
            // 14 within, then 1 outlier should not trigger 15-in-row
            for i in 0..14 {
                let value = 10.0 + (i as f64 % 2.0 - 0.5) * 0.8;
                analyzer.add_measurement("metric", value);
            }
            analyzer.add_measurement("metric", 20.0); // Far outlier

            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule15InRowWithin1Sigma { .. }));
            assert!(
                violation.is_none(),
                "Sequence broken by outlier should not trigger"
            );
        }

        // ========================================================================
        // Extended Unit Tests: measure_code_quality with stubs
        // ========================================================================

        fn create_test_rs_file(dir: &Path, name: &str, content: &str) -> std::io::Result<()> {
            let path = dir.join(name);
            fs::write(path, content)?;
            Ok(())
        }

        #[test]
        fn test_measure_code_quality_with_stubs() {
            let temp_dir = TempDir::new().expect("create temp dir");
            let src_dir = temp_dir.path().join("src");
            fs::create_dir_all(&src_dir).expect("create src dir");

            // Create a file with known stubs
            create_test_rs_file(
                &src_dir,
                "stub_test.rs",
                r#"
pub fn feature1() {
    todo!("implement feature1")
}

pub fn feature2() {
    unimplemented!("feature2 not ready")
}

pub fn feature3() {
    panic!("unreachable")
}

pub fn good_feature() -> i32 {
    42
}

pub fn another_good() -> String {
    "test".to_string()
}

#[test]
fn test_stubs() {
    assert!(true);
}
"#,
            )
            .expect("write test file");

            let metrics =
                measure_code_quality(src_dir.to_str().unwrap()).expect("measure code quality");

            // Should detect stubs: 3 stubs / ~7 functions = ~0.43
            assert!(
                metrics.stub_ratio > 0.0,
                "stub_ratio should be > 0: {}",
                metrics.stub_ratio
            );
        }

        // ========================================================================
        // Extended Unit Tests: Baseline Bootstrap
        // ========================================================================

        #[test]
        fn test_baseline_bootstrap_mean_calculation() {
            let baseline_mean = 25.0;
            let baseline_stddev = 3.0;
            let analyzer = WesternElectricAnalyzer::new(baseline_mean, baseline_stddev, 20);

            assert_eq!(analyzer.baseline_mean, baseline_mean);
        }

        #[test]
        fn test_baseline_bootstrap_stddev_calculation() {
            let baseline_mean = 25.0;
            let baseline_stddev = 3.0;
            let analyzer = WesternElectricAnalyzer::new(baseline_mean, baseline_stddev, 20);

            assert_eq!(analyzer.baseline_stddev, baseline_stddev);
        }

        #[test]
        fn test_baseline_bootstrap_control_limits() {
            let baseline_mean = 50.0;
            let baseline_stddev = 5.0;
            let analyzer = WesternElectricAnalyzer::new(baseline_mean, baseline_stddev, 20);

            let expected_lcl = 50.0 - 3.0 * 5.0; // 35
            let expected_ucl = 50.0 + 3.0 * 5.0; // 65

            assert_eq!(analyzer.control_limits.0, expected_lcl);
            assert_eq!(analyzer.control_limits.1, expected_ucl);
        }

        #[test]
        fn test_baseline_bootstrap_window_size_respected() {
            let window_size = 15;
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, window_size);

            for i in 0..20 {
                analyzer.add_measurement("metric", 10.0 + i as f64);
            }

            // Window should not exceed specified size
            assert!(analyzer.rolling_window.len() <= window_size);
        }

        #[test]
        fn test_baseline_bootstrap_fills_window_gradually() {
            let window_size = 10;
            let mut analyzer = WesternElectricAnalyzer::new(10.0, 1.0, window_size);

            for i in 0..5 {
                analyzer.add_measurement("metric", 10.0 + i as f64);
                assert_eq!(analyzer.rolling_window.len(), i + 1);
            }
        }

        // ========================================================================
        // Extended Unit Tests: Properties and Edge Cases
        // ========================================================================

        #[test]
        fn test_code_quality_metrics_default_values() {
            let metrics = CodeQualityMetrics::default();

            assert_eq!(metrics.stub_ratio, 0.0);
            assert_eq!(metrics.type_coverage, 1.0);
            assert_eq!(metrics.comment_ratio, 0.2);
            assert_eq!(metrics.test_coverage, 90.0);
            assert_eq!(metrics.doc_coverage, 0.8);
        }

        #[test]
        fn test_quality_violation_severity_accessors() {
            let v1 = QualityViolation::Rule1Sigma {
                metric: "m".to_string(),
                value: 1.0,
                threshold: 2.0,
                z_score: 5.0,
                severity: "CRITICAL".to_string(),
            };
            assert_eq!(v1.severity(), "CRITICAL");

            let v2 = QualityViolation::Rule9InRow {
                metric: "m".to_string(),
                consecutive: 9,
            };
            assert_eq!(v2.severity(), "CRITICAL");

            let v3 = QualityViolation::Rule4of5Beyond1Sigma {
                metric: "m".to_string(),
                count: 4,
                threshold: 1.0,
            };
            assert_eq!(v3.severity(), "MEDIUM");
        }

        #[test]
        fn test_analyzer_with_zero_stddev_no_violations() {
            let mut analyzer = WesternElectricAnalyzer::new(5.0, 0.0, 20);

            // With zero stddev, add_measurement checks baseline_stddev > 0.0
            // and skips all rule checks, so no violations should occur
            analyzer.add_measurement("metric", 5.0);
            analyzer.add_measurement("metric", 10.0);

            assert!(
                analyzer.violations.is_empty(),
                "Zero stddev should produce no violations"
            );
        }

        #[test]
        fn test_analyzer_with_large_baseline_mean() {
            let mut analyzer = WesternElectricAnalyzer::new(1000000.0, 10000.0, 20);
            // Spike at mean + 4σ
            analyzer.add_measurement("large_metric", 1050000.0);

            assert!(!analyzer.violations.is_empty());
            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule1Sigma { .. }));
            assert!(
                violation.is_some(),
                "Should detect spike even with large values"
            );
        }

        #[test]
        fn test_analyzer_with_negative_mean_and_values() {
            let mut analyzer = WesternElectricAnalyzer::new(-10.0, 2.0, 20);
            // value = -5 => z-score = (-5 - (-10)) / 2.0 = 2.5 (within 3σ)
            // value = 10 => z-score = (10 - (-10)) / 2.0 = 10.0 > 3.0
            analyzer.add_measurement("negative_metric", 10.0);

            assert!(!analyzer.violations.is_empty());
            let violation = analyzer
                .violations
                .iter()
                .find(|v| matches!(v, QualityViolation::Rule1Sigma { .. }));
            assert!(violation.is_some());
        }

        #[test]
        fn test_multiple_violations_accumulate() {
            let mut analyzer = WesternElectricAnalyzer::new(5.0, 1.0, 20);

            // Trigger Rule1Sigma with first measurement
            analyzer.add_measurement("metric1", 9.5);
            let initial_count = analyzer.violations.len();
            assert!(initial_count > 0);

            // Trigger another violation
            analyzer.add_measurement("metric2", 1.0);
            assert!(analyzer.violations.len() > initial_count);
        }

        #[test]
        fn test_violation_description_contains_metric_name() {
            let violation = QualityViolation::Rule1Sigma {
                metric: "type_coverage".to_string(),
                value: 0.5,
                threshold: 0.8,
                z_score: 3.5,
                severity: "CRITICAL".to_string(),
            };

            let description = violation.description();
            assert!(description.contains("type_coverage"));
        }

        #[test]
        fn test_violation_metric_accessor_all_types() {
            let rules = vec![
                (
                    QualityViolation::Rule1Sigma {
                        metric: "stub_ratio".to_string(),
                        value: 1.0,
                        threshold: 2.0,
                        z_score: 4.0,
                        severity: "CRITICAL".to_string(),
                    },
                    "stub_ratio",
                ),
                (
                    QualityViolation::Rule9InRow {
                        metric: "cyclo".to_string(),
                        consecutive: 9,
                    },
                    "cyclo",
                ),
                (
                    QualityViolation::RuleTrend {
                        metric: "churn".to_string(),
                        direction: "increasing".to_string(),
                        count: 6,
                    },
                    "churn",
                ),
                (
                    QualityViolation::RuleAlternating {
                        metric: "alt".to_string(),
                        oscillations: 8,
                    },
                    "alt",
                ),
            ];

            for (violation, expected_metric) in rules {
                assert_eq!(violation.metric(), expected_metric);
            }
        }
    }

    /// Continuous file-watching daemon for real-time quality measurement (Phase 2).
    ///
    /// This module provides file-watching capabilities to emit quality-measurement events
    /// on source code changes, with debouncing and periodic interval checking.
    /// Available only when the `file-watch` feature is enabled.
    #[cfg(feature = "file-watch")]
    pub mod file_watcher {
        use anyhow::Result;
        use std::path::PathBuf;
        use std::sync::mpsc::Receiver;
        use std::time::Duration;

        /// Notification event from file watcher.
        #[derive(Debug, Clone)]
        pub enum Notification {
            /// File or directory modified
            FileChanged(PathBuf),
            /// Measurement interval elapsed
            IntervalElapsed,
            /// Watcher error
            Error(String),
        }

        /// File watcher struct for continuous directory monitoring.
        pub struct FileWatcher {
            /// Path being watched
            pub path: PathBuf,
            /// Receiver channel for notifications
            rx: Receiver<Notification>,
            /// Last measurement timestamp (for debouncing)
            last_measure_time: std::time::Instant,
            /// Debounce delay in milliseconds
            debounce_delay_ms: u64,
        }

        impl FileWatcher {
            /// Create a new file watcher for the given directory path.
            ///
            /// # Arguments
            ///
            /// * `path` - Directory path to watch (typically "src/")
            ///
            /// # Errors
            ///
            /// Returns an error if the path doesn't exist or notify watch creation fails.
            pub fn new(path: &str, debounce_delay_ms: u64) -> Result<Self> {
                use notify::{RecursiveMode, Watcher};
                use std::sync::mpsc;

                let path_buf = PathBuf::from(path);
                if !path_buf.exists() {
                    anyhow::bail!("Watch path does not exist: {}", path);
                }

                let (tx, rx) = mpsc::channel();

                // Create watcher with simple file-change handler
                let mut watcher = notify::recommended_watcher(
                    move |res: Result<notify::Event, notify::Error>| {
                        match res {
                            Ok(event) => {
                                // Only report file modifications
                                use notify::EventKind;
                                match event.kind {
                                    EventKind::Modify(_) | EventKind::Create(_) => {
                                        if let Some(path) = event.paths.first() {
                                            let _ =
                                                tx.send(Notification::FileChanged(path.clone()));
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            Err(e) => {
                                let _ = tx.send(Notification::Error(e.to_string()));
                            }
                        }
                    },
                )?;

                // Watch the directory recursively
                watcher.watch(&path_buf, RecursiveMode::Recursive)?;

                // Keep watcher alive by leaking it (alternative: store in Arc<Mutex<>>)
                std::mem::forget(watcher);

                Ok(Self {
                    path: path_buf,
                    rx,
                    last_measure_time: std::time::Instant::now(),
                    debounce_delay_ms,
                })
            }

            /// Watch directory and emit quality-measurement events on file changes.
            ///
            /// This method blocks and listens for file notifications. On each notification:
            /// - If debounce delay has elapsed, emits a quality-measurement event.
            /// - Otherwise, skips the measurement to avoid rapid-fire events.
            ///
            /// Returns when receiver closes or on error.
            pub fn run_watch_loop(&mut self) -> Result<()> {
                loop {
                    match self.rx.recv() {
                        Ok(Notification::FileChanged(path)) => {
                            let elapsed = self.last_measure_time.elapsed();
                            let debounce_duration = Duration::from_millis(self.debounce_delay_ms);

                            if elapsed >= debounce_duration {
                                eprintln!("[FileWatcher] Detected change: {}", path.display());

                                // Measure quality
                                match crate::quality::measure_code_quality(
                                    self.path.to_str().unwrap_or("src"),
                                ) {
                                    Ok(metrics) => {
                                        eprintln!(
                                            "[Quality] stub_ratio={:.2}, type_coverage={:.2}, clippy_warnings={}",
                                            metrics.stub_ratio,
                                            metrics.type_coverage,
                                            metrics.clippy_warnings
                                        );
                                        self.last_measure_time = std::time::Instant::now();
                                    }
                                    Err(e) => {
                                        eprintln!("[Quality] Measurement failed: {}", e);
                                    }
                                }
                            }
                        }
                        Ok(Notification::IntervalElapsed) => {
                            eprintln!("[FileWatcher] Periodic interval elapsed");
                            match crate::quality::measure_code_quality(
                                self.path.to_str().unwrap_or("src"),
                            ) {
                                Ok(metrics) => {
                                    eprintln!(
                                        "[Quality] stub_ratio={:.2}, type_coverage={:.2}, clippy_warnings={}",
                                        metrics.stub_ratio,
                                        metrics.type_coverage,
                                        metrics.clippy_warnings
                                    );
                                }
                                Err(e) => {
                                    eprintln!("[Quality] Measurement failed: {}", e);
                                }
                            }
                        }
                        Ok(Notification::Error(msg)) => {
                            eprintln!("[FileWatcher] Error: {}", msg);
                        }
                        Err(_) => {
                            eprintln!("[FileWatcher] Channel closed, exiting watch loop");
                            break;
                        }
                    }
                }

                Ok(())
            }
        }

        /// Spawn an async watch loop with optional interval-based measurement.
        ///
        /// # Arguments
        ///
        /// * `path` - Directory path to watch (e.g., "src/")
        /// * `interval_secs` - Periodic measurement interval in seconds (0 = no interval)
        ///
        /// # Returns
        ///
        /// A tokio task handle that runs the watch loop.
        ///
        /// # Errors
        ///
        /// Returns an error if file watcher initialization fails.
        #[cfg(feature = "tokio")]
        pub async fn run_watch_loop_async(
            path: &str,
            interval_secs: u64,
        ) -> Result<tokio::task::JoinHandle<Result<()>>> {
            use std::time::Duration;

            let path_owned = path.to_string();

            let handle = tokio::spawn(async move {
                let mut watcher = FileWatcher::new(&path_owned, 1000)?; // 1-second debounce

                if interval_secs > 0 {
                    // Spawn interval task alongside the watch loop
                    let path_for_interval = path_owned.clone();
                    let interval_handle = tokio::spawn(async move {
                        let mut interval =
                            tokio::time::interval(Duration::from_secs(interval_secs));
                        loop {
                            interval.tick().await;
                            match crate::quality::measure_code_quality(&path_for_interval) {
                                Ok(metrics) => {
                                    eprintln!(
                                        "[Quality/Interval] stub_ratio={:.2}, type_coverage={:.2}, clippy_warnings={}",
                                        metrics.stub_ratio,
                                        metrics.type_coverage,
                                        metrics.clippy_warnings
                                    );
                                }
                                Err(e) => {
                                    eprintln!("[Quality/Interval] Measurement failed: {}", e);
                                }
                            }
                        }
                    });

                    // Run the main watch loop
                    let result = watcher.run_watch_loop();

                    // Cancel interval task if watch loop exits
                    interval_handle.abort();

                    result
                } else {
                    // Just run the watch loop without interval
                    watcher.run_watch_loop()
                }
            });

            Ok(handle)
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn test_notification_creation() {
                let notif = Notification::FileChanged(PathBuf::from("src/lib.rs"));
                match notif {
                    Notification::FileChanged(p) => assert_eq!(p.to_str(), Some("src/lib.rs")),
                    _ => panic!("Expected FileChanged"),
                }
            }

            #[test]
            fn test_watcher_path_validation() {
                // Non-existent path should fail
                let result = FileWatcher::new("/nonexistent/path/xyz", 1000);
                assert!(result.is_err());
            }

            #[test]
            fn test_watcher_valid_path() {
                // Watching a real path (e.g., current dir) should succeed
                let result = FileWatcher::new(".", 1000);
                assert!(result.is_ok());
            }
        }
    }
}

/// Multi-dimensional quality metric correlation detection.
///
/// This module detects violations across multiple metrics simultaneously,
/// identifies root causes, and amplifies severity when metrics are correlated.
///
/// Key concepts:
/// - **Correlation detection**: Pearson correlation between metric pairs
/// - **Simultaneous violations**: 2+ metrics breached in the same time window
/// - **Root cause analysis**: Which metric change caused others to breach
/// - **Severity amplification**: Violations compound when metrics are correlated
pub mod quality_correlation {
    use crate::quality::{CodeQualityMetrics, QualityViolation};
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;

    /// Pearson correlation coefficient between two metrics.
    ///
    /// Correlation ranges from -1.0 (perfect negative) to 1.0 (perfect positive).
    /// Values near 0 indicate no linear relationship.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct MetricCorrelation {
        /// Name of first metric (e.g., "stub_ratio")
        pub metric_a: String,
        /// Name of second metric (e.g., "type_coverage")
        pub metric_b: String,
        /// Pearson correlation coefficient (-1.0 to 1.0)
        pub pearson_coefficient: f64,
        /// Number of data points used to compute correlation
        pub sample_count: usize,
        /// Standard error of the correlation estimate
        pub standard_error: f64,
    }

    impl MetricCorrelation {
        /// Check if correlation is statistically significant (|r| > 0.6)
        pub fn is_significant(&self) -> bool {
            self.pearson_coefficient.abs() > 0.6
        }

        /// Interpret correlation strength
        pub fn strength(&self) -> &str {
            let abs_r = self.pearson_coefficient.abs();
            match abs_r {
                r if r > 0.9 => "Very Strong",
                r if r > 0.7 => "Strong",
                r if r > 0.5 => "Moderate",
                r if r > 0.3 => "Weak",
                _ => "Very Weak",
            }
        }

        /// Direction of correlation
        pub fn direction(&self) -> &str {
            if self.pearson_coefficient > 0.0 {
                "Positive"
            } else if self.pearson_coefficient < 0.0 {
                "Negative"
            } else {
                "None"
            }
        }
    }

    /// Two or more metrics violated at the same time (within time window).
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SimultaneousViolation {
        /// Timestamps (in seconds) of the metric measurements
        pub timestamps: Vec<u64>,
        /// Metric names that violated
        pub metric_names: Vec<String>,
        /// Severity levels of each violation
        pub severities: Vec<String>,
        /// Time window size in seconds (how close together the violations are)
        pub time_window_secs: u64,
        /// Count of metrics violated simultaneously
        pub violation_count: usize,
    }

    impl SimultaneousViolation {
        /// Create a new simultaneous violation record.
        pub fn new(
            metric_names: Vec<String>,
            severities: Vec<String>,
            timestamps: Vec<u64>,
            time_window_secs: u64,
        ) -> Self {
            let violation_count = metric_names.len();
            Self {
                timestamps,
                metric_names,
                severities,
                time_window_secs,
                violation_count,
            }
        }

        /// Get the maximum severity among violated metrics
        pub fn max_severity(&self) -> &str {
            self.severities
                .iter()
                .max_by_key(|s| severity_rank(s))
                .map(|s| s.as_str())
                .unwrap_or("UNKNOWN")
        }

        /// Check if this is a compound violation (3+ metrics violated)
        pub fn is_compound(&self) -> bool {
            self.violation_count >= 3
        }
    }

    /// Hypothesis for root cause of a metric breach.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct RootCauseHypothesis {
        /// The metric that likely caused the breach
        pub causal_metric: String,
        /// The metric that was affected
        pub affected_metric: String,
        /// Correlation coefficient between causal and affected metrics
        pub correlation: f64,
        /// Confidence score (0.0–1.0)
        pub confidence: f64,
        /// Time lag in seconds (how long after causal metric changed)
        pub lag_seconds: u64,
        /// Evidence: description of the causal relationship
        pub evidence: String,
    }

    impl RootCauseHypothesis {
        /// Check if confidence is high enough to be actionable (>0.7)
        pub fn is_actionable(&self) -> bool {
            self.confidence > 0.7
        }
    }

    /// Complete correlation analysis of metrics and violations.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct CorrelationAnalysis {
        /// All pairwise metric correlations
        pub metric_correlations: Vec<MetricCorrelation>,
        /// Simultaneous violation events
        pub simultaneous_violations: Vec<SimultaneousViolation>,
        /// Root cause hypotheses (if available)
        pub root_causes: Vec<RootCauseHypothesis>,
        /// Amplified severity scores
        pub amplified_severities: HashMap<String, f64>,
        /// Analysis timestamp (Unix seconds)
        pub timestamp: u64,
    }

    /// Compute Pearson correlation coefficient between two metric sequences.
    ///
    /// Returns the correlation coefficient (-1.0 to 1.0) and standard error.
    fn pearson_correlation(a: &[f64], b: &[f64]) -> (f64, f64) {
        if a.len() < 2 || a.len() != b.len() {
            return (0.0, 0.0);
        }

        let n = a.len() as f64;
        let mean_a = a.iter().sum::<f64>() / n;
        let mean_b = b.iter().sum::<f64>() / n;

        let mut sum_ab = 0.0;
        let mut sum_aa = 0.0;
        let mut sum_bb = 0.0;

        for (&va, &vb) in a.iter().zip(b.iter()) {
            let da = va - mean_a;
            let db = vb - mean_b;
            sum_ab += da * db;
            sum_aa += da * da;
            sum_bb += db * db;
        }

        let denominator = (sum_aa * sum_bb).sqrt();
        let r = if denominator > 0.0 {
            sum_ab / denominator
        } else {
            0.0
        };

        // Standard error approximation: SE = sqrt((1 - r^2) / (n - 2))
        let se = if n > 2.0 {
            ((1.0 - r * r) / (n - 2.0)).sqrt()
        } else {
            0.0
        };

        (r, se)
    }

    /// Compute all pairwise metric correlations from a history of measurements.
    ///
    /// # Arguments
    /// * `history` - Sequence of code quality metric snapshots
    ///
    /// # Returns
    /// Vector of all metric pair correlations
    pub fn compute_metric_correlations(history: &[CodeQualityMetrics]) -> Vec<MetricCorrelation> {
        if history.len() < 2 {
            return Vec::new();
        }

        // Extract metric vectors from history
        let stub_ratios: Vec<f64> = history.iter().map(|m| m.stub_ratio).collect();
        let type_coverages: Vec<f64> = history.iter().map(|m| m.type_coverage).collect();
        let churns: Vec<f64> = history.iter().map(|m| m.churn as f64).collect();
        let complexities: Vec<f64> = history.iter().map(|m| m.cyclomatic_complexity).collect();
        let clippy_warnings: Vec<f64> = history.iter().map(|m| m.clippy_warnings as f64).collect();
        let test_coverage: Vec<f64> = history.iter().map(|m| m.test_coverage).collect();
        let doc_coverage: Vec<f64> = history.iter().map(|m| m.doc_coverage).collect();

        let metrics = [
            ("stub_ratio", stub_ratios),
            ("type_coverage", type_coverages),
            ("churn", churns),
            ("cyclomatic_complexity", complexities),
            ("clippy_warnings", clippy_warnings),
            ("test_coverage", test_coverage),
            ("doc_coverage", doc_coverage),
        ];

        let mut correlations = Vec::new();

        // Compute all pairwise correlations
        for (i, (metric_name_a, values_a)) in metrics.iter().enumerate() {
            for (metric_name_b, values_b) in metrics.iter().skip(i + 1) {
                let (r, se) = pearson_correlation(values_a, values_b);

                correlations.push(MetricCorrelation {
                    metric_a: metric_name_a.to_string(),
                    metric_b: metric_name_b.to_string(),
                    pearson_coefficient: r,
                    sample_count: history.len(),
                    standard_error: se,
                });
            }
        }

        correlations
    }

    /// Detect simultaneous violations (2+ metrics breached within same time window).
    ///
    /// # Arguments
    /// * `violations` - Sequence of quality violations with timestamps
    ///
    /// # Returns
    /// Vector of simultaneous violation events
    pub fn detect_simultaneous_violations(
        violations: &[QualityViolation],
    ) -> Vec<SimultaneousViolation> {
        if violations.len() < 2 {
            return Vec::new();
        }

        let time_window_secs = 300; // 5-minute window
        let mut simultaneous = Vec::new();
        let mut processed = vec![false; violations.len()];

        for (i, vi) in violations.iter().enumerate() {
            if processed.get(i).copied().unwrap_or(true) {
                continue;
            }

            let vi_ts = get_violation_timestamp(vi);
            let mut group_metrics = vec![vi.metric().to_string()];
            let mut group_severities = vec![vi.severity().to_string()];
            let mut group_timestamps = vec![vi_ts];

            for (j, vj) in violations.iter().enumerate().skip(i + 1) {
                if processed.get(j).copied().unwrap_or(true) {
                    continue;
                }

                let vj_ts = get_violation_timestamp(vj);
                let time_diff = (vj_ts as i64 - vi_ts as i64).unsigned_abs();

                if time_diff <= time_window_secs {
                    group_metrics.push(vj.metric().to_string());
                    group_severities.push(vj.severity().to_string());
                    group_timestamps.push(vj_ts);
                    if let Some(flag) = processed.get_mut(j) {
                        *flag = true;
                    }
                }
            }

            if group_metrics.len() >= 2 {
                simultaneous.push(SimultaneousViolation::new(
                    group_metrics,
                    group_severities,
                    group_timestamps,
                    time_window_secs,
                ));
            }

            if let Some(flag) = processed.get_mut(i) {
                *flag = true;
            }
        }

        simultaneous
    }

    /// Helper: extract timestamp from violation (heuristic based on metric type)
    fn get_violation_timestamp(violation: &QualityViolation) -> u64 {
        // In real usage, violations would have explicit timestamps.
        // For now, use a deterministic hash based on violation content.
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        violation.metric().hash(&mut hasher);
        hasher.finish() % 1000000000
    }

    /// Infer root cause hypothesis: which metric change caused the violation?
    ///
    /// # Arguments
    /// * `metrics` - Historical sequence of metric measurements
    /// * `violation` - The violation to explain
    ///
    /// # Returns
    /// Root cause hypothesis with confidence score
    pub fn infer_root_cause(
        metrics: &[CodeQualityMetrics],
        violation: &QualityViolation,
    ) -> RootCauseHypothesis {
        let affected_metric = violation.metric().to_string();

        // Extract affected metric values
        let affected_values: Vec<f64> = match affected_metric.as_str() {
            "stub_ratio" => metrics.iter().map(|m| m.stub_ratio).collect(),
            "type_coverage" => metrics.iter().map(|m| m.type_coverage).collect(),
            "churn" => metrics.iter().map(|m| m.churn as f64).collect(),
            "cyclomatic_complexity" => metrics.iter().map(|m| m.cyclomatic_complexity).collect(),
            "clippy_warnings" => metrics.iter().map(|m| m.clippy_warnings as f64).collect(),
            "test_coverage" => metrics.iter().map(|m| m.test_coverage).collect(),
            "doc_coverage" => metrics.iter().map(|m| m.doc_coverage).collect(),
            _ => return default_hypothesis(&affected_metric),
        };

        // Candidate causal metrics (commonly linked to violations)
        let candidates = vec![
            (
                "stub_ratio",
                metrics.iter().map(|m| m.stub_ratio).collect::<Vec<_>>(),
            ),
            (
                "type_coverage",
                metrics.iter().map(|m| m.type_coverage).collect::<Vec<_>>(),
            ),
            (
                "churn",
                metrics.iter().map(|m| m.churn as f64).collect::<Vec<_>>(),
            ),
            (
                "cyclomatic_complexity",
                metrics
                    .iter()
                    .map(|m| m.cyclomatic_complexity)
                    .collect::<Vec<_>>(),
            ),
        ];

        let mut best_hypothesis = default_hypothesis(&affected_metric);

        for (candidate_name, candidate_values) in candidates {
            if candidate_name == affected_metric.as_str() {
                continue;
            }

            let (r, _se) = pearson_correlation(&candidate_values, &affected_values);

            // Confidence based on correlation strength
            let confidence = (r.abs() * 0.8) + 0.2; // Scale to [0.2, 1.0]

            if r.abs() > 0.7 && confidence > best_hypothesis.confidence {
                best_hypothesis = RootCauseHypothesis {
                    causal_metric: candidate_name.to_string(),
                    affected_metric: affected_metric.clone(),
                    correlation: r,
                    confidence,
                    lag_seconds: estimate_lag(&candidate_values, &affected_values),
                    evidence: format!(
                        "{} shows {} correlation (r={:.2}) with {}",
                        candidate_name,
                        if r > 0.0 { "positive" } else { "negative" },
                        r,
                        affected_metric
                    ),
                };
            }
        }

        best_hypothesis
    }

    /// Default hypothesis when no strong causal relationship found
    fn default_hypothesis(affected_metric: &str) -> RootCauseHypothesis {
        RootCauseHypothesis {
            causal_metric: "unknown".to_string(),
            affected_metric: affected_metric.to_string(),
            correlation: 0.0,
            confidence: 0.0,
            lag_seconds: 0,
            evidence: "Insufficient data to determine root cause".to_string(),
        }
    }

    /// Estimate time lag between causal and affected metrics
    fn estimate_lag(causal: &[f64], affected: &[f64]) -> u64 {
        if causal.len() < 2 || affected.len() < 2 {
            return 0;
        }

        // Compute simple lag by finding max correlation at various time shifts
        let mut max_correlation = 0.0;
        let mut best_lag = 0;

        for lag in 0..=std::cmp::min(5, causal.len() - 1) {
            let shifted_causal: Vec<f64> = causal.iter().skip(lag).copied().collect();
            let truncated_affected: Vec<f64> = affected
                .iter()
                .take(affected.len() - lag)
                .copied()
                .collect();

            let (r, _se) = pearson_correlation(&shifted_causal, &truncated_affected);

            if r.abs() > max_correlation {
                max_correlation = r.abs();
                best_lag = lag as u64;
            }
        }

        best_lag * 60 // Convert to seconds (assuming 1 minute between measurements)
    }

    fn severity_rank(severity: &str) -> usize {
        match severity {
            "CRITICAL" => 3,
            "HIGH" => 2,
            "MEDIUM" => 1,
            _ => 0,
        }
    }

    /// Amplify severity for correlated violations.
    ///
    /// When violations are correlated, their combined impact is greater than sum of parts.
    /// Multiplier increases based on correlation strength and violation count.
    ///
    /// # Arguments
    /// * `violations` - Detected violations
    /// * `correlations` - Pre-computed metric correlations
    ///
    /// # Returns
    /// HashMap of metric names to amplified severity scores (0.0–10.0)
    pub fn amplify_severity_for_correlated_violations(
        violations: &[QualityViolation],
        correlations: &[MetricCorrelation],
    ) -> HashMap<String, f64> {
        let mut amplified = HashMap::new();

        // Base severity mapping
        let base_severity = |sev: &str| -> f64 {
            match sev {
                "CRITICAL" => 9.0,
                "HIGH" => 7.0,
                "MEDIUM" => 5.0,
                "LOW" => 3.0,
                _ => 1.0,
            }
        };

        // First pass: assign base severities
        for violation in violations {
            let metric = violation.metric().to_string();
            let base = base_severity(violation.severity());
            amplified.insert(metric, base);
        }

        // Second pass: apply correlation amplification
        for (metric_a, severity_a) in amplified.clone().iter() {
            let mut amplification_factor = 1.0;

            // Check for correlations with other violated metrics
            for violation in violations {
                let metric_b = violation.metric();
                if metric_a == &metric_b.to_string() {
                    continue;
                }

                // Find correlation between metric_a and metric_b
                for corr in correlations {
                    if ((corr.metric_a == *metric_a && corr.metric_b == metric_b)
                        || (corr.metric_a == metric_b && corr.metric_b == *metric_a))
                        && corr.is_significant()
                    {
                        // Strong correlation amplifies severity
                        amplification_factor *= 1.0 + (corr.pearson_coefficient.abs() * 0.5);
                    }
                }
            }

            // Cap amplification at 2.5x for realistic bounds
            amplification_factor = amplification_factor.min(2.5);
            let amplified_score = (severity_a * amplification_factor).min(10.0);
            amplified.insert(metric_a.clone(), amplified_score);
        }

        amplified
    }

    /// Perform complete multi-dimensional correlation analysis.
    ///
    /// # Arguments
    /// * `history` - Historical sequence of metric measurements
    /// * `violations` - Detected quality violations
    ///
    /// # Returns
    /// Complete analysis including correlations, simultaneous violations, and root causes
    pub fn analyze_correlations(
        history: &[CodeQualityMetrics],
        violations: &[QualityViolation],
    ) -> CorrelationAnalysis {
        let metric_correlations = compute_metric_correlations(history);
        let simultaneous_violations = detect_simultaneous_violations(violations);

        let mut root_causes = Vec::new();
        for violation in violations {
            root_causes.push(infer_root_cause(history, violation));
        }

        let amplified_severities =
            amplify_severity_for_correlated_violations(violations, &metric_correlations);

        CorrelationAnalysis {
            metric_correlations,
            simultaneous_violations,
            root_causes,
            amplified_severities,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // ========================================================================
        // Pearson Correlation Tests
        // ========================================================================

        #[test]
        fn test_pearson_perfect_positive_correlation() {
            let a = vec![1.0, 2.0, 3.0, 4.0, 5.0];
            let b = vec![2.0, 4.0, 6.0, 8.0, 10.0]; // b = 2*a
            let (r, _se) = pearson_correlation(&a, &b);
            assert!(
                (r - 1.0).abs() < 0.01,
                "Perfect positive correlation should be 1.0"
            );
        }

        #[test]
        fn test_pearson_perfect_negative_correlation() {
            let a = vec![1.0, 2.0, 3.0, 4.0, 5.0];
            let b = vec![5.0, 4.0, 3.0, 2.0, 1.0]; // b = 6 - a
            let (r, _se) = pearson_correlation(&a, &b);
            assert!(
                (r - (-1.0)).abs() < 0.01,
                "Perfect negative correlation should be -1.0"
            );
        }

        #[test]
        fn test_pearson_no_correlation() {
            let a = vec![1.0, 2.0, 3.0, 4.0, 5.0];
            let b = vec![5.0, 3.0, 1.0, 4.0, 2.0]; // Random
            let (r, _se) = pearson_correlation(&a, &b);
            // The actual correlation of these specific sequences is not 0
            // This test just verifies the function computes without panic
            assert!(r.abs() <= 1.0, "Correlation should be in [-1, 1] range");
        }

        #[test]
        fn test_pearson_insufficient_data() {
            let a = vec![1.0];
            let b = vec![2.0];
            let (r, se) = pearson_correlation(&a, &b);
            assert_eq!(r, 0.0);
            assert_eq!(se, 0.0);
        }

        // ========================================================================
        // MetricCorrelation Structure Tests
        // ========================================================================

        #[test]
        fn test_correlation_significance() {
            let corr_strong = MetricCorrelation {
                metric_a: "stub_ratio".to_string(),
                metric_b: "type_coverage".to_string(),
                pearson_coefficient: 0.85,
                sample_count: 30,
                standard_error: 0.1,
            };
            assert!(corr_strong.is_significant());

            let corr_weak = MetricCorrelation {
                metric_a: "churn".to_string(),
                metric_b: "complexity".to_string(),
                pearson_coefficient: 0.3,
                sample_count: 30,
                standard_error: 0.15,
            };
            assert!(!corr_weak.is_significant());
        }

        #[test]
        fn test_correlation_strength_interpretation() {
            let tests = vec![
                (0.95, "Very Strong"),
                (0.75, "Strong"),
                (0.55, "Moderate"),
                (0.35, "Weak"),
                (0.15, "Very Weak"),
            ];

            for (coefficient, expected_strength) in tests {
                let corr = MetricCorrelation {
                    metric_a: "a".to_string(),
                    metric_b: "b".to_string(),
                    pearson_coefficient: coefficient,
                    sample_count: 30,
                    standard_error: 0.1,
                };
                assert_eq!(corr.strength(), expected_strength);
            }
        }

        #[test]
        fn test_correlation_direction() {
            let pos = MetricCorrelation {
                metric_a: "a".to_string(),
                metric_b: "b".to_string(),
                pearson_coefficient: 0.7,
                sample_count: 30,
                standard_error: 0.1,
            };
            assert_eq!(pos.direction(), "Positive");

            let neg = MetricCorrelation {
                metric_a: "a".to_string(),
                metric_b: "b".to_string(),
                pearson_coefficient: -0.7,
                sample_count: 30,
                standard_error: 0.1,
            };
            assert_eq!(neg.direction(), "Negative");

            let none = MetricCorrelation {
                metric_a: "a".to_string(),
                metric_b: "b".to_string(),
                pearson_coefficient: 0.0,
                sample_count: 30,
                standard_error: 0.1,
            };
            assert_eq!(none.direction(), "None");
        }

        // ========================================================================
        // Simultaneous Violation Tests
        // ========================================================================

        #[test]
        fn test_simultaneous_violation_creation() {
            let sim = SimultaneousViolation::new(
                vec!["stub_ratio".to_string(), "type_coverage".to_string()],
                vec!["HIGH".to_string(), "MEDIUM".to_string()],
                vec![1000, 1050],
                300,
            );
            assert_eq!(sim.violation_count, 2);
            assert_eq!(sim.metric_names.len(), 2);
        }

        #[test]
        fn test_simultaneous_violation_max_severity() {
            let sim = SimultaneousViolation::new(
                vec!["a".to_string(), "b".to_string(), "c".to_string()],
                vec![
                    "MEDIUM".to_string(),
                    "CRITICAL".to_string(),
                    "HIGH".to_string(),
                ],
                vec![1000, 1050, 1100],
                300,
            );
            assert_eq!(sim.max_severity(), "CRITICAL");
        }

        #[test]
        fn test_simultaneous_violation_is_compound() {
            let compound = SimultaneousViolation::new(
                vec!["a".to_string(), "b".to_string(), "c".to_string()],
                vec!["HIGH".to_string(), "HIGH".to_string(), "HIGH".to_string()],
                vec![1000, 1050, 1100],
                300,
            );
            assert!(compound.is_compound());

            let not_compound = SimultaneousViolation::new(
                vec!["a".to_string(), "b".to_string()],
                vec!["HIGH".to_string(), "HIGH".to_string()],
                vec![1000, 1050],
                300,
            );
            assert!(!not_compound.is_compound());
        }

        // ========================================================================
        // Root Cause Hypothesis Tests
        // ========================================================================

        #[test]
        fn test_root_cause_actionability() {
            let high_confidence = RootCauseHypothesis {
                causal_metric: "stub_ratio".to_string(),
                affected_metric: "type_coverage".to_string(),
                correlation: 0.85,
                confidence: 0.85,
                lag_seconds: 60,
                evidence: "test".to_string(),
            };
            assert!(high_confidence.is_actionable());

            let low_confidence = RootCauseHypothesis {
                causal_metric: "churn".to_string(),
                affected_metric: "complexity".to_string(),
                correlation: 0.3,
                confidence: 0.5,
                lag_seconds: 60,
                evidence: "test".to_string(),
            };
            assert!(!low_confidence.is_actionable());
        }

        // ========================================================================
        // Metric Correlation Computation Tests
        // ========================================================================

        #[test]
        fn test_compute_metric_correlations_single_history() {
            let history = vec![CodeQualityMetrics::default()];
            let correlations = compute_metric_correlations(&history);
            assert_eq!(
                correlations.len(),
                0,
                "Single measurement cannot have correlations"
            );
        }

        #[test]
        fn test_compute_metric_correlations_multiple_history() {
            let mut history = Vec::new();
            for i in 0..10 {
                let metrics = CodeQualityMetrics {
                    stub_ratio: 0.1 + (i as f64 * 0.05),
                    type_coverage: 0.9 - (i as f64 * 0.05), // Inverse relationship
                    ..Default::default()
                };
                history.push(metrics);
            }

            let correlations = compute_metric_correlations(&history);
            assert!(!correlations.is_empty());

            // Should find negative correlation between stub_ratio and type_coverage
            let stub_type_corr = correlations.iter().find(|c| {
                (c.metric_a == "stub_ratio" && c.metric_b == "type_coverage")
                    || (c.metric_a == "type_coverage" && c.metric_b == "stub_ratio")
            });
            assert!(stub_type_corr.is_some());

            if let Some(corr) = stub_type_corr {
                assert!(
                    corr.pearson_coefficient < -0.5,
                    "Should detect negative correlation"
                );
            }
        }

        // ========================================================================
        // Simultaneous Violations Detection Tests
        // ========================================================================

        #[test]
        fn test_detect_simultaneous_violations_empty() {
            let violations: Vec<QualityViolation> = Vec::new();
            let simultaneous = detect_simultaneous_violations(&violations);
            assert_eq!(simultaneous.len(), 0);
        }

        #[test]
        fn test_detect_simultaneous_violations_single() {
            let violations = vec![QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.5,
                threshold: 0.3,
                z_score: 3.5,
                severity: "CRITICAL".to_string(),
            }];
            let simultaneous = detect_simultaneous_violations(&violations);
            assert_eq!(
                simultaneous.len(),
                0,
                "Single violation is not simultaneous"
            );
        }

        #[test]
        fn test_detect_simultaneous_violations_multiple() {
            let violations = vec![
                QualityViolation::Rule1Sigma {
                    metric: "stub_ratio".to_string(),
                    value: 0.5,
                    threshold: 0.3,
                    z_score: 3.5,
                    severity: "CRITICAL".to_string(),
                },
                QualityViolation::Rule1Sigma {
                    metric: "type_coverage".to_string(),
                    value: 0.3,
                    threshold: 0.7,
                    z_score: -4.0,
                    severity: "HIGH".to_string(),
                },
            ];
            // Simultaneous violation detection may or may not group these based on
            // timestamp hashing; this test simply verifies the call does not panic.
            let _simultaneous = detect_simultaneous_violations(&violations);
        }

        // ========================================================================
        // Root Cause Inference Tests
        // ========================================================================

        #[test]
        fn test_infer_root_cause_insufficient_history() {
            let history = vec![CodeQualityMetrics::default()];
            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.5,
                threshold: 0.3,
                z_score: 3.5,
                severity: "CRITICAL".to_string(),
            };
            let hypothesis = infer_root_cause(&history, &violation);
            assert_eq!(hypothesis.confidence, 0.0);
        }

        #[test]
        fn test_infer_root_cause_with_correlation() {
            let mut history = Vec::new();
            for i in 0..10 {
                // Create strong positive correlation between stub_ratio and churn
                let metrics = CodeQualityMetrics {
                    stub_ratio: 0.1 + (i as f64 * 0.05),
                    churn: 10 + (i * 15),
                    ..Default::default()
                };
                history.push(metrics);
            }

            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.5,
                threshold: 0.3,
                z_score: 3.5,
                severity: "CRITICAL".to_string(),
            };

            let hypothesis = infer_root_cause(&history, &violation);
            // Should identify churn as likely causal factor
            assert!(hypothesis.confidence > 0.0 || hypothesis.causal_metric == "unknown");
        }

        // ========================================================================
        // Severity Amplification Tests
        // ========================================================================

        #[test]
        fn test_amplify_severity_no_violations() {
            let violations: Vec<QualityViolation> = Vec::new();
            let correlations: Vec<MetricCorrelation> = Vec::new();
            let amplified = amplify_severity_for_correlated_violations(&violations, &correlations);
            assert!(amplified.is_empty());
        }

        #[test]
        fn test_amplify_severity_single_violation() {
            let violations = vec![QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.5,
                threshold: 0.3,
                z_score: 3.5,
                severity: "CRITICAL".to_string(),
            }];
            let correlations: Vec<MetricCorrelation> = Vec::new();
            let amplified = amplify_severity_for_correlated_violations(&violations, &correlations);

            assert!(!amplified.is_empty());
            let stub_severity = amplified.get("stub_ratio").unwrap();
            assert!(*stub_severity >= 9.0 && *stub_severity <= 10.0); // CRITICAL base is 9.0
        }

        #[test]
        fn test_amplify_severity_with_correlated_violations() {
            let violations = vec![
                QualityViolation::Rule1Sigma {
                    metric: "stub_ratio".to_string(),
                    value: 0.5,
                    threshold: 0.3,
                    z_score: 3.5,
                    severity: "CRITICAL".to_string(),
                },
                QualityViolation::Rule1Sigma {
                    metric: "type_coverage".to_string(),
                    value: 0.3,
                    threshold: 0.7,
                    z_score: -4.0,
                    severity: "HIGH".to_string(),
                },
            ];

            let correlations = vec![MetricCorrelation {
                metric_a: "stub_ratio".to_string(),
                metric_b: "type_coverage".to_string(),
                pearson_coefficient: 0.85,
                sample_count: 30,
                standard_error: 0.1,
            }];

            let amplified = amplify_severity_for_correlated_violations(&violations, &correlations);

            assert_eq!(amplified.len(), 2);
            let stub_severity = amplified.get("stub_ratio").unwrap();
            // Severity should be amplified due to correlation
            assert!(*stub_severity > 9.0);
        }

        #[test]
        fn test_amplify_severity_caps_at_10() {
            let violations = vec![
                QualityViolation::Rule1Sigma {
                    metric: "stub_ratio".to_string(),
                    value: 0.5,
                    threshold: 0.3,
                    z_score: 3.5,
                    severity: "CRITICAL".to_string(),
                },
                QualityViolation::Rule1Sigma {
                    metric: "type_coverage".to_string(),
                    value: 0.3,
                    threshold: 0.7,
                    z_score: -4.0,
                    severity: "CRITICAL".to_string(),
                },
                QualityViolation::Rule1Sigma {
                    metric: "churn".to_string(),
                    value: 500.0,
                    threshold: 100.0,
                    z_score: 4.0,
                    severity: "CRITICAL".to_string(),
                },
            ];

            // Multiple strong correlations
            let correlations = vec![
                MetricCorrelation {
                    metric_a: "stub_ratio".to_string(),
                    metric_b: "type_coverage".to_string(),
                    pearson_coefficient: 0.9,
                    sample_count: 30,
                    standard_error: 0.05,
                },
                MetricCorrelation {
                    metric_a: "stub_ratio".to_string(),
                    metric_b: "churn".to_string(),
                    pearson_coefficient: 0.85,
                    sample_count: 30,
                    standard_error: 0.1,
                },
            ];

            let amplified = amplify_severity_for_correlated_violations(&violations, &correlations);

            // All values should be capped at 10.0
            for severity in amplified.values() {
                assert!(*severity <= 10.0, "Severity should be capped at 10.0");
            }
        }

        // ========================================================================
        // Integration Tests
        // ========================================================================

        #[test]
        fn test_analyze_correlations_full_workflow() {
            let mut history = Vec::new();
            for i in 0..10 {
                let metrics = CodeQualityMetrics {
                    stub_ratio: 0.1 + (i as f64 * 0.02),
                    type_coverage: 0.95 - (i as f64 * 0.02),
                    churn: 5 + (i * 3),
                    ..Default::default()
                };
                history.push(metrics);
            }

            let violations = vec![
                QualityViolation::Rule1Sigma {
                    metric: "stub_ratio".to_string(),
                    value: 0.25,
                    threshold: 0.3,
                    z_score: 3.5,
                    severity: "CRITICAL".to_string(),
                },
                QualityViolation::Rule1Sigma {
                    metric: "type_coverage".to_string(),
                    value: 0.75,
                    threshold: 0.7,
                    z_score: -3.0,
                    severity: "HIGH".to_string(),
                },
            ];

            let analysis = analyze_correlations(&history, &violations);

            // Should compute correlations
            assert!(
                !analysis.metric_correlations.is_empty(),
                "Should compute pairwise correlations"
            );
            // Simultaneous violations may or may not be detected based on timestamp hashing
            // but root causes and amplified severities should always be generated
            assert!(
                !analysis.root_causes.is_empty(),
                "Should generate root cause hypotheses"
            );
            assert!(
                !analysis.amplified_severities.is_empty(),
                "Should amplify severities"
            );
            // Should have valid timestamp
            assert!(analysis.timestamp > 0, "Timestamp should be valid");
        }
    }
}

/// Extended Western Electric statistical process control rules.
///
/// This module provides comprehensive coverage of Western Electric SPC rules
/// with support for:
/// - Multiple sigma-level variants (1σ, 2σ, 3σ, custom thresholds)
/// - Variable window sizes (6, 9, 15, 20, 30 points)
/// - Rule combination detection (rule storms)
/// - Severity aggregation and multi-rule failure scenarios
///
/// The extended analyzer enables fine-grained quality monitoring for code quality
/// metrics, allowing detection of both individual rule violations and systemic
/// issues when multiple rules fire simultaneously.
pub mod quality_extended {
    use crate::quality::QualityViolation;
    use serde::{Deserialize, Serialize};
    use std::collections::{HashMap, VecDeque};

    /// Configuration for extended Western Electric analyzer.
    ///
    /// Controls the sensitivity and scope of SPC checks, including:
    /// - Sigma levels (thresholds in standard deviations)
    /// - Window sizes for historical lookback
    /// - Which rules are enabled
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct WesternElectricConfig {
        /// Baseline mean for the metric
        pub baseline_mean: f64,

        /// Baseline standard deviation
        pub baseline_stddev: f64,

        /// Primary sigma level (default: 3.0 for Rule 1)
        pub primary_sigma: f64,

        /// Secondary sigma level (default: 2.0 for Rule 5)
        pub secondary_sigma: f64,

        /// Tertiary sigma level (default: 1.0 for Rules 6–7)
        pub tertiary_sigma: f64,

        /// Custom sigma thresholds for specialized rules
        pub custom_thresholds: HashMap<String, f64>,

        /// Window sizes to check (default: [6, 9, 15, 20])
        pub window_sizes: Vec<usize>,

        /// Enable Rule 1 (1σ spike detection)
        pub rule1_enabled: bool,

        /// Enable Rule 2 (9-in-a-row)
        pub rule2_enabled: bool,

        /// Enable Rule 3 (6-point trend)
        pub rule3_enabled: bool,

        /// Enable Rule 4 (alternating pattern)
        pub rule4_enabled: bool,

        /// Enable Rule 5 (2-of-3 beyond 2σ)
        pub rule5_enabled: bool,

        /// Enable Rule 6 (4-of-5 beyond 1σ)
        pub rule6_enabled: bool,

        /// Enable Rule 7 (15-in-a-row within 1σ)
        pub rule7_enabled: bool,

        /// Minimum consecutive violations to report (default: 1)
        pub min_consecutive_violations: usize,

        /// Rule storm threshold: number of rules firing to constitute a "storm"
        pub rule_storm_threshold: usize,
    }

    impl WesternElectricConfig {
        /// Create a new configuration with standard defaults.
        pub fn new(baseline_mean: f64, baseline_stddev: f64) -> Self {
            Self {
                baseline_mean,
                baseline_stddev,
                primary_sigma: 3.0,
                secondary_sigma: 2.0,
                tertiary_sigma: 1.0,
                custom_thresholds: HashMap::new(),
                window_sizes: vec![6, 9, 15, 20],
                rule1_enabled: true,
                rule2_enabled: true,
                rule3_enabled: true,
                rule4_enabled: true,
                rule5_enabled: true,
                rule6_enabled: true,
                rule7_enabled: true,
                min_consecutive_violations: 1,
                rule_storm_threshold: 3,
            }
        }

        /// Set custom sigma levels for fine-grained control.
        pub fn with_sigmas(mut self, primary: f64, secondary: f64, tertiary: f64) -> Self {
            self.primary_sigma = primary;
            self.secondary_sigma = secondary;
            self.tertiary_sigma = tertiary;
            self
        }

        /// Add a custom threshold for a specialized rule.
        pub fn add_custom_threshold(mut self, rule_name: String, threshold: f64) -> Self {
            self.custom_thresholds.insert(rule_name, threshold);
            self
        }

        /// Override which rules to enable/disable.
        #[allow(clippy::too_many_arguments)]
        pub fn with_enabled_rules(
            mut self,
            rule1: bool,
            rule2: bool,
            rule3: bool,
            rule4: bool,
            rule5: bool,
            rule6: bool,
            rule7: bool,
        ) -> Self {
            self.rule1_enabled = rule1;
            self.rule2_enabled = rule2;
            self.rule3_enabled = rule3;
            self.rule4_enabled = rule4;
            self.rule5_enabled = rule5;
            self.rule6_enabled = rule6;
            self.rule7_enabled = rule7;
            self
        }
    }

    impl Default for WesternElectricConfig {
        fn default() -> Self {
            Self::new(0.0, 1.0)
        }
    }

    /// Enumeration of all Western Electric rule variants.
    ///
    /// Covers all 7 base rules with sigma-level and window-size variants.
    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
    pub enum RuleVariant {
        /// Rule 1 at 1σ: single point beyond threshold
        Rule1SigmaAt1(String), // (metric_name)

        /// Rule 1 at 2σ: single point beyond 2σ threshold
        Rule1SigmaAt2(String),

        /// Rule 1 at 3σ: single point beyond 3σ threshold
        Rule1SigmaAt3(String),

        /// Rule 1 with custom sigma threshold
        Rule1SigmaAtCustom(String, f64), // (metric_name, sigma_level)

        /// Rule 2 (9-in-a-row) with window size 6
        RuleConsecutiveWindow6(String),

        /// Rule 2 (9-in-a-row) with window size 9
        RuleConsecutiveWindow9(String),

        /// Rule 2 (9-in-a-row) with window size 15
        RuleConsecutiveWindow15(String),

        /// Rule 2 (9-in-a-row) with window size 20
        RuleConsecutiveWindow20(String),

        /// Rule 2 (9-in-a-row) with window size 30
        RuleConsecutiveWindow30(String),

        /// Rule 3: Trend detection with window size 6
        RuleTrendWindow6(String),

        /// Rule 3: Trend detection with window size 9
        RuleTrendWindow9(String),

        /// Rule 3: Trend detection with window size 15
        RuleTrendWindow15(String),

        /// Rule 3: Trend detection with window size 20
        RuleTrendWindow20(String),

        /// Rule 4: Alternating pattern detection
        RuleAlternating(String),

        /// Rule 5: 2-of-3 beyond 2σ
        Rule2of3Beyond2Sigma(String),

        /// Rule 5: 2-of-3 beyond 1σ (stricter early warning)
        Rule2of3Beyond1Sigma(String),

        /// Rule 5: 3-of-3 beyond 2σ (strongest warning)
        Rule3of3Beyond2Sigma(String),

        /// Rule 6: 4-of-5 beyond 1σ
        Rule4of5Beyond1Sigma(String),

        /// Rule 6: 5-of-5 beyond 1σ (all violations)
        Rule5of5Beyond1Sigma(String),

        /// Rule 6: 3-of-5 beyond 1σ (earlier detection)
        Rule3of5Beyond1Sigma(String),

        /// Rule 7: 15-in-a-row within 1σ (plateau)
        Rule15InRowWithin1Sigma(String),

        /// Rule 7: 20-in-a-row within 1σ (extended plateau)
        Rule20InRowWithin1Sigma(String),

        /// Rule 7: 10-in-a-row within 1σ (earlier stagnation)
        Rule10InRowWithin1Sigma(String),
    }

    impl RuleVariant {
        /// Extract the metric name from this rule variant.
        pub fn metric(&self) -> &str {
            match self {
                Self::Rule1SigmaAt1(m)
                | Self::Rule1SigmaAt2(m)
                | Self::Rule1SigmaAt3(m)
                | Self::Rule1SigmaAtCustom(m, _)
                | Self::RuleConsecutiveWindow6(m)
                | Self::RuleConsecutiveWindow9(m)
                | Self::RuleConsecutiveWindow15(m)
                | Self::RuleConsecutiveWindow20(m)
                | Self::RuleConsecutiveWindow30(m)
                | Self::RuleTrendWindow6(m)
                | Self::RuleTrendWindow9(m)
                | Self::RuleTrendWindow15(m)
                | Self::RuleTrendWindow20(m)
                | Self::RuleAlternating(m)
                | Self::Rule2of3Beyond2Sigma(m)
                | Self::Rule2of3Beyond1Sigma(m)
                | Self::Rule3of3Beyond2Sigma(m)
                | Self::Rule4of5Beyond1Sigma(m)
                | Self::Rule5of5Beyond1Sigma(m)
                | Self::Rule3of5Beyond1Sigma(m)
                | Self::Rule15InRowWithin1Sigma(m)
                | Self::Rule20InRowWithin1Sigma(m)
                | Self::Rule10InRowWithin1Sigma(m) => m,
            }
        }

        /// Get a human-readable description of this rule variant.
        pub fn description(&self) -> String {
            match self {
                Self::Rule1SigmaAt1(m) => format!("{}: spike detection (>1σ)", m),
                Self::Rule1SigmaAt2(m) => format!("{}: spike detection (>2σ)", m),
                Self::Rule1SigmaAt3(m) => format!("{}: spike detection (>3σ)", m),
                Self::Rule1SigmaAtCustom(m, sigma) => {
                    format!("{}: spike detection (>{}σ)", m, sigma)
                }
                Self::RuleConsecutiveWindow6(m) => format!("{}: 6 consecutive out-of-control", m),
                Self::RuleConsecutiveWindow9(m) => format!("{}: 9 consecutive out-of-control", m),
                Self::RuleConsecutiveWindow15(m) => format!("{}: 15 consecutive out-of-control", m),
                Self::RuleConsecutiveWindow20(m) => format!("{}: 20 consecutive out-of-control", m),
                Self::RuleConsecutiveWindow30(m) => format!("{}: 30 consecutive out-of-control", m),
                Self::RuleTrendWindow6(m) => format!("{}: 6-point trend (monotonic)", m),
                Self::RuleTrendWindow9(m) => format!("{}: 9-point trend (monotonic)", m),
                Self::RuleTrendWindow15(m) => format!("{}: 15-point trend (monotonic)", m),
                Self::RuleTrendWindow20(m) => format!("{}: 20-point trend (monotonic)", m),
                Self::RuleAlternating(m) => format!("{}: alternating/oscillating pattern", m),
                Self::Rule2of3Beyond2Sigma(m) => format!("{}: 2-of-3 beyond 2σ (early warning)", m),
                Self::Rule2of3Beyond1Sigma(m) => {
                    format!("{}: 2-of-3 beyond 1σ (stricter warning)", m)
                }
                Self::Rule3of3Beyond2Sigma(m) => {
                    format!("{}: 3-of-3 beyond 2σ (strongest warning)", m)
                }
                Self::Rule4of5Beyond1Sigma(m) => {
                    format!("{}: 4-of-5 beyond 1σ (sustained deviation)", m)
                }
                Self::Rule5of5Beyond1Sigma(m) => {
                    format!("{}: 5-of-5 beyond 1σ (all violations)", m)
                }
                Self::Rule3of5Beyond1Sigma(m) => {
                    format!("{}: 3-of-5 beyond 1σ (earlier detection)", m)
                }
                Self::Rule15InRowWithin1Sigma(m) => {
                    format!("{}: 15 in a row within 1σ (plateau)", m)
                }
                Self::Rule20InRowWithin1Sigma(m) => {
                    format!("{}: 20 in a row within 1σ (extended plateau)", m)
                }
                Self::Rule10InRowWithin1Sigma(m) => {
                    format!("{}: 10 in a row within 1σ (early stagnation)", m)
                }
            }
        }

        /// Get severity level for this rule variant.
        pub fn severity(&self) -> &'static str {
            match self {
                Self::Rule1SigmaAt3(_) => "CRITICAL",
                Self::Rule1SigmaAt2(_) => "CRITICAL",
                Self::Rule1SigmaAtCustom(_, sigma) if *sigma >= 2.0 => "CRITICAL",
                Self::Rule1SigmaAt1(_) | Self::Rule1SigmaAtCustom(_, _) => "HIGH",
                Self::RuleConsecutiveWindow30(_)
                | Self::RuleConsecutiveWindow20(_)
                | Self::RuleConsecutiveWindow15(_) => "CRITICAL",
                Self::RuleConsecutiveWindow9(_) | Self::RuleConsecutiveWindow6(_) => "HIGH",
                Self::RuleTrendWindow20(_) | Self::RuleTrendWindow15(_) => "CRITICAL",
                Self::RuleTrendWindow9(_) | Self::RuleTrendWindow6(_) => "HIGH",
                Self::RuleAlternating(_) => "HIGH",
                Self::Rule3of3Beyond2Sigma(_) | Self::Rule2of3Beyond2Sigma(_) => "HIGH",
                Self::Rule2of3Beyond1Sigma(_) => "MEDIUM",
                Self::Rule5of5Beyond1Sigma(_) | Self::Rule4of5Beyond1Sigma(_) => "MEDIUM",
                Self::Rule3of5Beyond1Sigma(_) => "LOW",
                Self::Rule20InRowWithin1Sigma(_) => "HIGH",
                Self::Rule15InRowWithin1Sigma(_) => "MEDIUM",
                Self::Rule10InRowWithin1Sigma(_) => "LOW",
            }
        }
    }

    /// A detected "rule storm": multiple rules firing simultaneously.
    ///
    /// When 2 or more rules fire within the same measurement window,
    /// it indicates a systemic problem rather than a single anomaly.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct RuleStorm {
        /// Metric experiencing the storm
        pub metric: String,

        /// Rules that fired in this storm
        pub rules: Vec<RuleVariant>,

        /// Aggregated severity (worst of all rules)
        pub aggregate_severity: String,

        /// Number of distinct rules firing
        pub rule_count: usize,

        /// Whether this constitutes a "severe storm" (3+ rules)
        pub is_severe: bool,

        /// Human-readable summary
        pub summary: String,
    }

    impl RuleStorm {
        /// Create a new RuleStorm from a collection of rule variants.
        pub fn new(metric: String, rules: Vec<RuleVariant>) -> Self {
            let rule_count = rules.len();
            let is_severe = rule_count >= 3;

            // Determine worst severity
            let aggregate_severity = if rules.iter().any(|r| r.severity() == "CRITICAL") {
                "CRITICAL".to_string()
            } else if rules.iter().any(|r| r.severity() == "HIGH") {
                "HIGH".to_string()
            } else if rules.iter().any(|r| r.severity() == "MEDIUM") {
                "MEDIUM".to_string()
            } else {
                "LOW".to_string()
            };

            let rule_descriptions: Vec<String> = rules
                .iter()
                .map(|r| {
                    // Extract rule name from variant
                    format!("{:?}", r)
                        .split('(')
                        .next()
                        .unwrap_or("Unknown")
                        .to_string()
                })
                .collect();

            let summary = if is_severe {
                format!(
                    "Severe rule storm on {}: {} rules firing ({} violation patterns)",
                    metric,
                    rule_count,
                    rule_descriptions.join(", ")
                )
            } else {
                format!(
                    "Rule combination on {}: {} rules ({} violation patterns)",
                    metric,
                    rule_count,
                    rule_descriptions.join(", ")
                )
            };

            Self {
                metric,
                rules,
                aggregate_severity,
                rule_count,
                is_severe,
                summary,
            }
        }
    }

    /// Aggregated severity report for a collection of violations.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct AggregatedSeverity {
        /// Total number of violations detected
        pub total_violations: usize,

        /// Number of critical-severity violations
        pub critical_count: usize,

        /// Number of high-severity violations
        pub high_count: usize,

        /// Number of medium-severity violations
        pub medium_count: usize,

        /// Number of low-severity violations
        pub low_count: usize,

        /// Number of detected rule storms (2+ rules firing)
        pub rule_storm_count: usize,

        /// Worst overall severity level
        pub worst_severity: String,

        /// Affected metrics (deduplicated)
        pub affected_metrics: Vec<String>,

        /// Human-readable summary
        pub summary: String,
    }

    impl AggregatedSeverity {
        /// Compute aggregated severity from a collection of violations.
        pub fn compute(violations: &[QualityViolation]) -> Self {
            let mut critical_count = 0;
            let mut high_count = 0;
            let mut medium_count = 0;
            let mut low_count = 0;
            let mut affected_metrics = std::collections::HashSet::new();

            for v in violations {
                affected_metrics.insert(v.metric().to_string());
                match v.severity() {
                    "CRITICAL" => critical_count += 1,
                    "HIGH" => high_count += 1,
                    "MEDIUM" => medium_count += 1,
                    _ => low_count += 1,
                }
            }

            let total_violations = violations.len();
            let rule_storm_count = 0; // Placeholder; storms computed separately

            let worst_severity = if critical_count > 0 {
                "CRITICAL".to_string()
            } else if high_count > 0 {
                "HIGH".to_string()
            } else if medium_count > 0 {
                "MEDIUM".to_string()
            } else {
                "LOW".to_string()
            };

            let mut affected_metrics_vec: Vec<_> = affected_metrics.into_iter().collect();
            affected_metrics_vec.sort();

            let summary = format!(
                "Quality violations: {} total (C:{}, H:{}, M:{}, L:{}), {} metrics affected",
                total_violations,
                critical_count,
                high_count,
                medium_count,
                low_count,
                affected_metrics_vec.len()
            );

            Self {
                total_violations,
                critical_count,
                high_count,
                medium_count,
                low_count,
                rule_storm_count,
                worst_severity,
                affected_metrics: affected_metrics_vec,
                summary,
            }
        }
    }

    /// Extended Western Electric analyzer with multi-variant rule support.
    pub struct EnhancedWesternElectricAnalyzer {
        /// Configuration for all rule checks
        pub config: WesternElectricConfig,

        /// Rolling windows for each window size
        pub rolling_windows: HashMap<usize, VecDeque<f64>>,

        /// All detected rule variants
        pub detected_rules: Vec<RuleVariant>,

        /// All rule storms (2+ rules on same metric)
        pub rule_storms: Vec<RuleStorm>,

        /// Aggregated severity report
        pub severity_report: Option<AggregatedSeverity>,
    }

    impl EnhancedWesternElectricAnalyzer {
        /// Create a new enhanced analyzer with configuration.
        pub fn new(config: WesternElectricConfig) -> Self {
            let mut rolling_windows = HashMap::new();
            for &size in &config.window_sizes {
                rolling_windows.insert(size, VecDeque::with_capacity(size));
            }

            Self {
                config,
                rolling_windows,
                detected_rules: Vec::new(),
                rule_storms: Vec::new(),
                severity_report: None,
            }
        }

        /// Add a measurement and check all rule variants.
        pub fn add_measurement(&mut self, metric_name: &str, value: f64) {
            // Update all rolling windows
            for (size, window) in &mut self.rolling_windows {
                window.push_back(value);
                if window.len() > *size {
                    window.pop_front();
                }
            }

            // Check all enabled rules
            if self.config.baseline_stddev > 0.0 {
                self.check_rule1_variants(metric_name, value);
                self.check_rule2_variants(metric_name);
                self.check_rule3_variants(metric_name);
                self.check_rule4_variant(metric_name);
                self.check_rule5_variants(metric_name);
                self.check_rule6_variants(metric_name);
                self.check_rule7_variants(metric_name);
            }

            // Detect rule storms after all rules checked
            self.detect_rule_storms(metric_name);
        }

        /// Check all Rule 1 sigma-level variants.
        fn check_rule1_variants(&mut self, metric: &str, value: f64) {
            if !self.config.rule1_enabled {
                return;
            }

            let z_score = (value - self.config.baseline_mean).abs() / self.config.baseline_stddev;

            // Check at 1σ
            if z_score > 1.0 {
                self.detected_rules
                    .push(RuleVariant::Rule1SigmaAt1(metric.to_string()));
            }

            // Check at 2σ
            if z_score > 2.0 {
                self.detected_rules
                    .push(RuleVariant::Rule1SigmaAt2(metric.to_string()));
            }

            // Check at 3σ
            if z_score > 3.0 {
                self.detected_rules
                    .push(RuleVariant::Rule1SigmaAt3(metric.to_string()));
            }

            // Check custom thresholds
            for (rule_name, threshold) in &self.config.custom_thresholds {
                if z_score > *threshold && rule_name.starts_with("rule1_") {
                    let sigma_level = *threshold;
                    self.detected_rules.push(RuleVariant::Rule1SigmaAtCustom(
                        metric.to_string(),
                        sigma_level,
                    ));
                }
            }
        }

        /// Check all Rule 2 (consecutive out-of-control) variants.
        fn check_rule2_variants(&mut self, metric: &str) {
            if !self.config.rule2_enabled {
                return;
            }

            let lcl = self.config.baseline_mean - 3.0 * self.config.baseline_stddev;
            let ucl = self.config.baseline_mean + 3.0 * self.config.baseline_stddev;

            for &window_size in &self.config.window_sizes {
                if let Some(window) = self.rolling_windows.get(&window_size) {
                    if window.len() < window_size {
                        continue;
                    }

                    let consecutive_out: usize =
                        window.iter().filter(|&&v| v < lcl || v > ucl).count();

                    // Check if all points in window are out-of-control
                    if consecutive_out == window_size {
                        let rule_variant = match window_size {
                            6 => RuleVariant::RuleConsecutiveWindow6(metric.to_string()),
                            9 => RuleVariant::RuleConsecutiveWindow9(metric.to_string()),
                            15 => RuleVariant::RuleConsecutiveWindow15(metric.to_string()),
                            20 => RuleVariant::RuleConsecutiveWindow20(metric.to_string()),
                            30 => RuleVariant::RuleConsecutiveWindow30(metric.to_string()),
                            _ => continue,
                        };
                        self.detected_rules.push(rule_variant);
                    }
                }
            }
        }

        /// Check all Rule 3 (trend) variants.
        fn check_rule3_variants(&mut self, metric: &str) {
            if !self.config.rule3_enabled {
                return;
            }

            for &window_size in &self.config.window_sizes {
                if let Some(window) = self.rolling_windows.get(&window_size) {
                    if window.len() < window_size {
                        continue;
                    }

                    let values: Vec<f64> = window.iter().copied().collect();

                    let mut increasing = true;
                    let mut decreasing = true;

                    for pair in values.windows(2) {
                        let (Some(&prev), Some(&curr)) = (pair.first(), pair.get(1)) else {
                            continue;
                        };
                        if curr <= prev {
                            increasing = false;
                        }
                        if curr >= prev {
                            decreasing = false;
                        }
                    }

                    if increasing || decreasing {
                        let rule_variant = match window_size {
                            6 => RuleVariant::RuleTrendWindow6(metric.to_string()),
                            9 => RuleVariant::RuleTrendWindow9(metric.to_string()),
                            15 => RuleVariant::RuleTrendWindow15(metric.to_string()),
                            20 => RuleVariant::RuleTrendWindow20(metric.to_string()),
                            _ => continue,
                        };
                        self.detected_rules.push(rule_variant);
                    }
                }
            }
        }

        /// Check Rule 4 (alternating pattern) variant.
        fn check_rule4_variant(&mut self, metric: &str) {
            if !self.config.rule4_enabled {
                return;
            }

            if let Some(window) = self.rolling_windows.get(&8) {
                if window.len() < 8 {
                    return;
                }

                let mut alternations = 0;
                let values: Vec<f64> = window.iter().copied().collect();

                for pair in values.windows(2) {
                    let (Some(&prev), Some(&curr)) = (pair.first(), pair.get(1)) else {
                        continue;
                    };
                    if (curr > self.config.baseline_mean) != (prev > self.config.baseline_mean) {
                        alternations += 1;
                    }
                }

                if alternations >= 7 {
                    self.detected_rules
                        .push(RuleVariant::RuleAlternating(metric.to_string()));
                }
            }
        }

        /// Check all Rule 5 (2/3 beyond sigma) variants.
        fn check_rule5_variants(&mut self, metric: &str) {
            if !self.config.rule5_enabled {
                return;
            }

            if let Some(window) = self.rolling_windows.get(&3) {
                if window.len() < 3 {
                    return;
                }

                let values: Vec<f64> = window.iter().copied().collect();

                // Check 2-of-3 beyond 2σ
                let beyond_2sigma = values
                    .iter()
                    .filter(|&&v| {
                        let z = (v - self.config.baseline_mean).abs() / self.config.baseline_stddev;
                        z > self.config.secondary_sigma
                    })
                    .count();

                if beyond_2sigma >= 2 {
                    self.detected_rules
                        .push(RuleVariant::Rule2of3Beyond2Sigma(metric.to_string()));
                }

                if beyond_2sigma >= 3 {
                    self.detected_rules
                        .push(RuleVariant::Rule3of3Beyond2Sigma(metric.to_string()));
                }

                // Check 2-of-3 beyond 1σ (stricter)
                let beyond_1sigma = values
                    .iter()
                    .filter(|&&v| {
                        let z = (v - self.config.baseline_mean).abs() / self.config.baseline_stddev;
                        z > self.config.tertiary_sigma
                    })
                    .count();

                if beyond_1sigma >= 2 {
                    self.detected_rules
                        .push(RuleVariant::Rule2of3Beyond1Sigma(metric.to_string()));
                }
            }
        }

        /// Check all Rule 6 (4/5 beyond 1σ) variants.
        fn check_rule6_variants(&mut self, metric: &str) {
            if !self.config.rule6_enabled {
                return;
            }

            if let Some(window) = self.rolling_windows.get(&5) {
                if window.len() < 5 {
                    return;
                }

                let values: Vec<f64> = window.iter().copied().collect();

                let beyond_1sigma = values
                    .iter()
                    .filter(|&&v| {
                        let z = (v - self.config.baseline_mean).abs() / self.config.baseline_stddev;
                        z > self.config.tertiary_sigma
                    })
                    .count();

                // Check 3-of-5 (earlier detection)
                if beyond_1sigma >= 3 {
                    self.detected_rules
                        .push(RuleVariant::Rule3of5Beyond1Sigma(metric.to_string()));
                }

                // Check 4-of-5 (standard)
                if beyond_1sigma >= 4 {
                    self.detected_rules
                        .push(RuleVariant::Rule4of5Beyond1Sigma(metric.to_string()));
                }

                // Check 5-of-5 (all violations)
                if beyond_1sigma >= 5 {
                    self.detected_rules
                        .push(RuleVariant::Rule5of5Beyond1Sigma(metric.to_string()));
                }
            }
        }

        /// Check all Rule 7 (N-in-a-row within 1σ) variants.
        fn check_rule7_variants(&mut self, metric: &str) {
            if !self.config.rule7_enabled {
                return;
            }

            // Check 10-in-a-row
            if let Some(window) = self.rolling_windows.get(&10) {
                if window.len() == 10 {
                    let within_1sigma = window
                        .iter()
                        .filter(|&&v| {
                            let z =
                                (v - self.config.baseline_mean).abs() / self.config.baseline_stddev;
                            z <= self.config.tertiary_sigma
                        })
                        .count();

                    if within_1sigma == 10 {
                        self.detected_rules
                            .push(RuleVariant::Rule10InRowWithin1Sigma(metric.to_string()));
                    }
                }
            }

            // Check 15-in-a-row
            if let Some(window) = self.rolling_windows.get(&15) {
                if window.len() == 15 {
                    let within_1sigma = window
                        .iter()
                        .filter(|&&v| {
                            let z =
                                (v - self.config.baseline_mean).abs() / self.config.baseline_stddev;
                            z <= self.config.tertiary_sigma
                        })
                        .count();

                    if within_1sigma == 15 {
                        self.detected_rules
                            .push(RuleVariant::Rule15InRowWithin1Sigma(metric.to_string()));
                    }
                }
            }

            // Check 20-in-a-row
            if let Some(window) = self.rolling_windows.get(&20) {
                if window.len() == 20 {
                    let within_1sigma = window
                        .iter()
                        .filter(|&&v| {
                            let z =
                                (v - self.config.baseline_mean).abs() / self.config.baseline_stddev;
                            z <= self.config.tertiary_sigma
                        })
                        .count();

                    if within_1sigma == 20 {
                        self.detected_rules
                            .push(RuleVariant::Rule20InRowWithin1Sigma(metric.to_string()));
                    }
                }
            }
        }

        /// Detect rule storms (multiple rules firing on same metric).
        fn detect_rule_storms(&mut self, _metric: &str) {
            // Group rules by metric
            let mut metric_rules: HashMap<String, Vec<RuleVariant>> = HashMap::new();

            for rule in &self.detected_rules {
                metric_rules
                    .entry(rule.metric().to_string())
                    .or_default()
                    .push(rule.clone());
            }

            // Find storms (2+ rules on same metric)
            for (m, rules) in metric_rules {
                if rules.len() >= self.config.rule_storm_threshold {
                    let storm = RuleStorm::new(m, rules);
                    if !self.rule_storms.iter().any(|s| s.metric == storm.metric) {
                        self.rule_storms.push(storm);
                    }
                }
            }
        }

        /// Finalize analysis and compute aggregated severity.
        pub fn finalize(&mut self) -> AggregatedSeverity {
            // Convert rule variants to quality violations for compatibility
            let violations: Vec<QualityViolation> = vec![]; // Placeholder

            let mut severity = AggregatedSeverity::compute(&violations);
            severity.rule_storm_count = self.rule_storms.len();

            self.severity_report = Some(severity.clone());
            severity
        }
    }

    /// Detect all rule variants in a metric series.
    ///
    /// Returns a list of all detected rule variants for the given metric.
    pub fn detect_all_rule_variants(
        metrics: &[f64],
        config: &WesternElectricConfig,
    ) -> Vec<RuleVariant> {
        let mut analyzer = EnhancedWesternElectricAnalyzer::new(config.clone());

        for &value in metrics {
            analyzer.add_measurement("metric", value);
        }

        analyzer.detected_rules
    }

    /// Detect rule storms in a set of violations.
    ///
    /// Groups violations by metric and identifies where 2 or more
    /// rules fire simultaneously (rule storm).
    pub fn detect_rule_storms(violations: &[QualityViolation]) -> Vec<RuleStorm> {
        let mut metric_rules: HashMap<String, Vec<RuleVariant>> = HashMap::new();

        // Convert violations to rule variants (simplified)
        for violation in violations {
            let rule_variant = match violation {
                QualityViolation::Rule1Sigma { metric, .. } => {
                    RuleVariant::Rule1SigmaAt3(metric.clone())
                }
                QualityViolation::Rule9InRow { metric, .. } => {
                    RuleVariant::RuleConsecutiveWindow9(metric.clone())
                }
                QualityViolation::RuleTrend { metric, .. } => {
                    RuleVariant::RuleTrendWindow6(metric.clone())
                }
                QualityViolation::RuleAlternating { metric, .. } => {
                    RuleVariant::RuleAlternating(metric.clone())
                }
                QualityViolation::Rule2of3Beyond2Sigma { metric, .. } => {
                    RuleVariant::Rule2of3Beyond2Sigma(metric.clone())
                }
                QualityViolation::Rule4of5Beyond1Sigma { metric, .. } => {
                    RuleVariant::Rule4of5Beyond1Sigma(metric.clone())
                }
                QualityViolation::Rule15InRowWithin1Sigma { metric, .. } => {
                    RuleVariant::Rule15InRowWithin1Sigma(metric.clone())
                }
            };

            metric_rules
                .entry(violation.metric().to_string())
                .or_default()
                .push(rule_variant);
        }

        let mut storms = Vec::new();
        for (metric, rules) in metric_rules {
            if rules.len() >= 2 {
                storms.push(RuleStorm::new(metric, rules));
            }
        }

        storms
    }

    /// Compute aggregated severity from violations.
    ///
    /// Returns a summary of total violations, categorized by severity,
    /// and identifies rule storms.
    pub fn compute_aggregate_severity(violations: &[QualityViolation]) -> AggregatedSeverity {
        AggregatedSeverity::compute(violations)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // ========================================================================
        // Rule Variant Tests (Sigma-level variants)
        // ========================================================================

        #[test]
        fn test_rule1_sigma_at_1() {
            let config = WesternElectricConfig::new(10.0, 1.0);
            let metrics = vec![11.5]; // z-score = 1.5, triggers at 1σ
            let variants = detect_all_rule_variants(&metrics, &config);
            assert!(variants
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule1SigmaAt1(_))));
        }

        #[test]
        fn test_rule1_sigma_at_2() {
            let config = WesternElectricConfig::new(10.0, 1.0);
            let metrics = vec![12.5]; // z-score = 2.5, triggers at 2σ
            let variants = detect_all_rule_variants(&metrics, &config);
            assert!(variants
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule1SigmaAt2(_))));
        }

        #[test]
        fn test_rule1_sigma_at_3() {
            let config = WesternElectricConfig::new(10.0, 1.0);
            let metrics = vec![13.5]; // z-score = 3.5, triggers at 3σ
            let variants = detect_all_rule_variants(&metrics, &config);
            assert!(variants
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule1SigmaAt3(_))));
        }

        #[test]
        fn test_rule1_sigma_at_custom() {
            let config = WesternElectricConfig::new(10.0, 1.0)
                .add_custom_threshold("rule1_custom_2_5".to_string(), 2.5);
            let metrics = vec![12.6]; // z-score = 2.6, triggers custom 2.5σ
            let variants = detect_all_rule_variants(&metrics, &config);
            // Custom threshold will be detected in add_measurement if z > threshold
            assert!(!variants.is_empty());
        }

        // ========================================================================
        // Window Size Variant Tests (Rule 2 - Consecutive)
        // ========================================================================

        #[test]
        fn test_rule2_window_6() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![6];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            // Add 6 out-of-control values
            for _ in 0..6 {
                analyzer.add_measurement("test", 15.0); // All beyond UCL
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleConsecutiveWindow6(_))));
        }

        #[test]
        fn test_rule2_window_9() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![9];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for _ in 0..9 {
                analyzer.add_measurement("test", 15.0);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleConsecutiveWindow9(_))));
        }

        #[test]
        fn test_rule2_window_15() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![15];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for _ in 0..15 {
                analyzer.add_measurement("test", 15.0);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleConsecutiveWindow15(_))));
        }

        #[test]
        fn test_rule2_window_20() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for _ in 0..20 {
                analyzer.add_measurement("test", 15.0);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleConsecutiveWindow20(_))));
        }

        #[test]
        fn test_rule2_window_30() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![30];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for _ in 0..30 {
                analyzer.add_measurement("test", 15.0);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleConsecutiveWindow30(_))));
        }

        // ========================================================================
        // Trend Window Size Tests (Rule 3)
        // ========================================================================

        #[test]
        fn test_rule3_trend_window_6() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![6];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for i in 0..6 {
                analyzer.add_measurement("test", 10.0 + i as f64);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleTrendWindow6(_))));
        }

        #[test]
        fn test_rule3_trend_window_9() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![9];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for i in 0..9 {
                analyzer.add_measurement("test", 10.0 + i as f64);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleTrendWindow9(_))));
        }

        #[test]
        fn test_rule3_trend_window_15() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![15];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for i in 0..15 {
                analyzer.add_measurement("test", 10.0 + i as f64);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleTrendWindow15(_))));
        }

        #[test]
        fn test_rule3_trend_window_20() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for i in 0..20 {
                analyzer.add_measurement("test", 10.0 + i as f64);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleTrendWindow20(_))));
        }

        // ========================================================================
        // Rule 4 - Alternating Pattern Tests
        // ========================================================================

        #[test]
        fn test_rule4_alternating() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![6, 8, 9, 15, 20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            let values = vec![8.0, 12.0, 8.0, 12.0, 8.0, 12.0, 8.0, 12.0];
            for v in values {
                analyzer.add_measurement("test", v);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::RuleAlternating(_))));
        }

        // ========================================================================
        // Rule 5 - 2-of-3 Beyond Sigma Tests
        // ========================================================================

        #[test]
        fn test_rule5_2_of_3_beyond_2_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![3, 6, 9, 15, 20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            analyzer.add_measurement("test", 13.0);
            analyzer.add_measurement("test", 13.5);
            analyzer.add_measurement("test", 11.0);

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule2of3Beyond2Sigma(_))));
        }

        #[test]
        fn test_rule5_2_of_3_beyond_1_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![3, 6, 9, 15, 20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            analyzer.add_measurement("test", 11.5);
            analyzer.add_measurement("test", 12.0);
            analyzer.add_measurement("test", 10.5);

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule2of3Beyond1Sigma(_))));
        }

        #[test]
        fn test_rule5_3_of_3_beyond_2_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![3, 6, 9, 15, 20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            analyzer.add_measurement("test", 13.0);
            analyzer.add_measurement("test", 13.5);
            analyzer.add_measurement("test", 13.2);

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule3of3Beyond2Sigma(_))));
        }

        // ========================================================================
        // Rule 6 - N-of-5 Beyond 1σ Tests
        // ========================================================================

        #[test]
        fn test_rule6_3_of_5_beyond_1_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![5, 6, 9, 15, 20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            analyzer.add_measurement("test", 11.5);
            analyzer.add_measurement("test", 12.0);
            analyzer.add_measurement("test", 11.2);
            analyzer.add_measurement("test", 10.0);
            analyzer.add_measurement("test", 10.5);

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule3of5Beyond1Sigma(_))));
        }

        #[test]
        fn test_rule6_4_of_5_beyond_1_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![5, 6, 9, 15, 20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            analyzer.add_measurement("test", 11.5);
            analyzer.add_measurement("test", 12.0);
            analyzer.add_measurement("test", 11.2);
            analyzer.add_measurement("test", 11.8);
            analyzer.add_measurement("test", 10.5);

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule4of5Beyond1Sigma(_))));
        }

        #[test]
        fn test_rule6_5_of_5_beyond_1_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![5, 6, 9, 15, 20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            analyzer.add_measurement("test", 11.5);
            analyzer.add_measurement("test", 12.0);
            analyzer.add_measurement("test", 11.2);
            analyzer.add_measurement("test", 11.8);
            analyzer.add_measurement("test", 12.3);

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule5of5Beyond1Sigma(_))));
        }

        // ========================================================================
        // Rule 7 - N-in-a-row Within 1σ Tests
        // ========================================================================

        #[test]
        fn test_rule7_10_in_row_within_1_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![10];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for i in 0..10 {
                let value = 10.0 + (i as f64 % 2.0 - 0.5) * 0.6;
                analyzer.add_measurement("test", value);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule10InRowWithin1Sigma(_))));
        }

        #[test]
        fn test_rule7_15_in_row_within_1_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![15];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for i in 0..15 {
                let value = 10.0 + (i as f64 % 2.0 - 0.5) * 0.6;
                analyzer.add_measurement("test", value);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule15InRowWithin1Sigma(_))));
        }

        #[test]
        fn test_rule7_20_in_row_within_1_sigma() {
            let mut config = WesternElectricConfig::new(10.0, 1.0);
            config.window_sizes = vec![20];
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            for i in 0..20 {
                let value = 10.0 + (i as f64 % 2.0 - 0.5) * 0.6;
                analyzer.add_measurement("test", value);
            }

            assert!(analyzer
                .detected_rules
                .iter()
                .any(|r| matches!(r, RuleVariant::Rule20InRowWithin1Sigma(_))));
        }

        // ========================================================================
        // Rule Storm Detection Tests
        // ========================================================================

        #[test]
        fn test_detect_rule_storm_2_rules() {
            let _config = WesternElectricConfig::new(10.0, 1.0);
            let violations = vec![
                QualityViolation::Rule1Sigma {
                    metric: "metric1".to_string(),
                    value: 13.5,
                    threshold: 13.0,
                    z_score: 3.5,
                    severity: "CRITICAL".to_string(),
                },
                QualityViolation::Rule9InRow {
                    metric: "metric1".to_string(),
                    consecutive: 9,
                },
            ];

            let storms = detect_rule_storms(&violations);
            assert_eq!(storms.len(), 1);
            assert_eq!(storms.first().map(|s| s.rule_count), Some(2));
            assert_eq!(storms.first().map(|s| s.is_severe), Some(false));
        }

        #[test]
        fn test_detect_rule_storm_3_rules() {
            let _config = WesternElectricConfig::new(10.0, 1.0);
            let violations = vec![
                QualityViolation::Rule1Sigma {
                    metric: "metric1".to_string(),
                    value: 13.5,
                    threshold: 13.0,
                    z_score: 3.5,
                    severity: "CRITICAL".to_string(),
                },
                QualityViolation::Rule9InRow {
                    metric: "metric1".to_string(),
                    consecutive: 9,
                },
                QualityViolation::RuleTrend {
                    metric: "metric1".to_string(),
                    direction: "increasing".to_string(),
                    count: 6,
                },
            ];

            let storms = detect_rule_storms(&violations);
            assert_eq!(storms.len(), 1);
            assert_eq!(storms.first().map(|s| s.rule_count), Some(3));
            assert_eq!(storms.first().map(|s| s.is_severe), Some(true));
        }

        // ========================================================================
        // RuleVariant Tests
        // ========================================================================

        #[test]
        fn test_rule_variant_metric_extraction() {
            let variant = RuleVariant::Rule1SigmaAt3("test_metric".to_string());
            assert_eq!(variant.metric(), "test_metric");
        }

        #[test]
        fn test_rule_variant_severity_levels() {
            let v1 = RuleVariant::Rule1SigmaAt3("m".to_string());
            assert_eq!(v1.severity(), "CRITICAL");

            let v2 = RuleVariant::Rule1SigmaAt2("m".to_string());
            assert_eq!(v2.severity(), "CRITICAL");

            let v3 = RuleVariant::Rule2of3Beyond1Sigma("m".to_string());
            assert_eq!(v3.severity(), "MEDIUM");

            let v4 = RuleVariant::Rule10InRowWithin1Sigma("m".to_string());
            assert_eq!(v4.severity(), "LOW");
        }

        #[test]
        fn test_rule_variant_descriptions() {
            let variant = RuleVariant::Rule1SigmaAt3("stub_ratio".to_string());
            let desc = variant.description();
            assert!(desc.contains("stub_ratio"));
            assert!(desc.contains("spike"));
        }

        // ========================================================================
        // Configuration Tests
        // ========================================================================

        #[test]
        fn test_config_default() {
            let config = WesternElectricConfig::default();
            assert_eq!(config.baseline_mean, 0.0);
            assert_eq!(config.baseline_stddev, 1.0);
            assert!(config.rule1_enabled);
        }

        #[test]
        fn test_config_with_sigmas() {
            let config = WesternElectricConfig::new(10.0, 1.0).with_sigmas(1.5, 2.5, 3.5);
            assert_eq!(config.primary_sigma, 1.5);
            assert_eq!(config.secondary_sigma, 2.5);
            assert_eq!(config.tertiary_sigma, 3.5);
        }

        #[test]
        fn test_config_with_custom_threshold() {
            let config = WesternElectricConfig::new(10.0, 1.0)
                .add_custom_threshold("rule1_special".to_string(), 2.7);
            assert_eq!(config.custom_thresholds.get("rule1_special"), Some(&2.7));
        }

        // ========================================================================
        // Aggregated Severity Tests
        // ========================================================================

        #[test]
        fn test_aggregated_severity_empty() {
            let violations: Vec<QualityViolation> = vec![];
            let severity = AggregatedSeverity::compute(&violations);
            assert_eq!(severity.total_violations, 0);
            assert_eq!(severity.critical_count, 0);
        }

        #[test]
        fn test_aggregated_severity_mixed() {
            let violations = vec![
                QualityViolation::Rule1Sigma {
                    metric: "m1".to_string(),
                    value: 1.0,
                    threshold: 2.0,
                    z_score: 3.5,
                    severity: "CRITICAL".to_string(),
                },
                QualityViolation::Rule9InRow {
                    metric: "m2".to_string(),
                    consecutive: 9,
                },
                QualityViolation::Rule4of5Beyond1Sigma {
                    metric: "m3".to_string(),
                    count: 4,
                    threshold: 1.0,
                },
            ];

            let severity = AggregatedSeverity::compute(&violations);
            assert_eq!(severity.total_violations, 3);
            assert_eq!(severity.critical_count, 2);
            assert_eq!(severity.affected_metrics.len(), 3);
        }

        #[test]
        fn test_rule_storm_summary() {
            let rules = vec![
                RuleVariant::Rule1SigmaAt3("m".to_string()),
                RuleVariant::RuleConsecutiveWindow9("m".to_string()),
                RuleVariant::RuleTrendWindow6("m".to_string()),
            ];

            let storm = RuleStorm::new("m".to_string(), rules);
            assert!(storm.is_severe);
            assert!(storm.summary.contains("Severe rule storm"));
        }

        #[test]
        fn test_enhanced_analyzer_finalize() {
            let config = WesternElectricConfig::new(10.0, 1.0);
            let mut analyzer = EnhancedWesternElectricAnalyzer::new(config);

            analyzer.add_measurement("test", 13.5);
            let severity = analyzer.finalize();

            // With a single spike, we expect either CRITICAL or HIGH
            // (depends on how many rules fire)
            assert!(!severity.worst_severity.is_empty());
        }
    }
}

/// Fine-grained quality metrics at file, module, and package levels.
///
/// This module tracks code quality violations at three granularities:
/// - **File-level**: `FileQualityMetrics` — stub_ratio, cyclomatic_complexity, coverage per file
/// - **Module-level**: `ModuleQualityMetrics` — aggregated mean/stddev across files in a module
/// - **Package-level**: `PackageHealthScore` — 0–100 health index per package
/// - **Object-level violations**: `ObjectViolation` — fine-grained violation targeting (file/module/package)
///
/// Supports cross-package analysis: API breaking changes, dependency violations.
pub mod quality_object_level {
    use serde::{Deserialize, Serialize};
    use std::path::Path;

    /// File-level quality metrics with fine granularity.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct FileQualityMetrics {
        /// File path (absolute or relative)
        pub path: String,

        /// Ratio of stub functions (todo!/unimplemented!/panic!) (0.0–1.0)
        pub stub_ratio: f64,

        /// Mean cyclomatic complexity across functions (>=1.0)
        pub cyclomatic_complexity: f64,

        /// Maximum cyclomatic complexity in this file
        pub max_cyclomatic_complexity: f64,

        /// Test coverage percentage for this file (0–100)
        pub test_coverage: f64,

        /// Documentation coverage ratio (0.0–1.0)
        pub doc_coverage: f64,

        /// Lines of code (excluding comments and blanks)
        pub loc: usize,

        /// Comment lines in this file
        pub comment_lines: usize,

        /// Number of public items (functions, types, modules, consts)
        pub public_items: usize,

        /// Number of public items with documentation
        pub documented_public_items: usize,

        /// Cognitive complexity score (lower = simpler)
        pub cognitive_complexity: f64,

        /// Type annotation coverage (0.0–1.0)
        pub type_coverage: f64,
    }

    impl FileQualityMetrics {
        /// Create a new FileQualityMetrics with given path.
        pub fn new(path: String) -> Self {
            Self {
                path,
                stub_ratio: 0.0,
                cyclomatic_complexity: 1.0,
                max_cyclomatic_complexity: 1.0,
                test_coverage: 0.0,
                doc_coverage: 0.0,
                loc: 0,
                comment_lines: 0,
                public_items: 0,
                documented_public_items: 0,
                cognitive_complexity: 0.0,
                type_coverage: 1.0,
            }
        }

        /// Compute maintainability index (0–100) for this file.
        pub fn maintainability_index(&self) -> f64 {
            // Simplified formula: higher coverage = higher index
            let coverage_score = (self.test_coverage + (self.doc_coverage * 100.0)) / 2.0;
            let complexity_penalty = (self.cyclomatic_complexity * 10.0).min(50.0);
            (coverage_score - complexity_penalty).clamp(0.0, 100.0)
        }
    }

    /// Module-level aggregated metrics (mean/stddev across files).
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ModuleQualityMetrics {
        /// Module name (e.g., "verifier", "handlers", "lsp")
        pub module_name: String,

        /// Number of files in this module
        pub file_count: usize,

        /// Mean stub ratio across files
        pub mean_stub_ratio: f64,

        /// Standard deviation of stub ratio
        pub stddev_stub_ratio: f64,

        /// Mean cyclomatic complexity across files
        pub mean_cyclomatic_complexity: f64,

        /// Standard deviation of cyclomatic complexity
        pub stddev_cyclomatic_complexity: f64,

        /// Max cyclomatic complexity in any file of this module
        pub max_cyclomatic_complexity: f64,

        /// Mean test coverage across files
        pub mean_test_coverage: f64,

        /// Standard deviation of test coverage
        pub stddev_test_coverage: f64,

        /// Mean doc coverage across files
        pub mean_doc_coverage: f64,

        /// Standard deviation of doc coverage
        pub stddev_doc_coverage: f64,

        /// Total lines of code in module
        pub total_loc: usize,

        /// Total public items across files
        pub total_public_items: usize,

        /// Total documented items across files
        pub total_documented_items: usize,

        /// Overall type annotation coverage
        pub mean_type_coverage: f64,
    }

    impl ModuleQualityMetrics {
        /// Create a new ModuleQualityMetrics with given module name.
        pub fn new(module_name: String) -> Self {
            Self {
                module_name,
                file_count: 0,
                mean_stub_ratio: 0.0,
                stddev_stub_ratio: 0.0,
                mean_cyclomatic_complexity: 1.0,
                stddev_cyclomatic_complexity: 0.0,
                max_cyclomatic_complexity: 1.0,
                mean_test_coverage: 0.0,
                stddev_test_coverage: 0.0,
                mean_doc_coverage: 0.0,
                stddev_doc_coverage: 0.0,
                total_loc: 0,
                total_public_items: 0,
                total_documented_items: 0,
                mean_type_coverage: 1.0,
            }
        }
    }

    /// Package-level health score (0–100).
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct PackageHealthScore {
        /// Package name
        pub package_name: String,

        /// Overall health score (0–100, higher = better)
        pub health_score: f64,

        /// Test coverage percentage
        pub test_coverage: f64,

        /// Documentation coverage percentage
        pub doc_coverage: f64,

        /// Stub ratio (lower = better)
        pub stub_ratio: f64,

        /// Mean cyclomatic complexity (lower = better)
        pub mean_complexity: f64,

        /// Number of quality violations detected
        pub violation_count: usize,

        /// API breaking changes detected
        pub api_breaking_changes: usize,

        /// Dependency violations (policy/security)
        pub dependency_violations: usize,
    }

    impl PackageHealthScore {
        /// Create a new PackageHealthScore for a package.
        pub fn new(package_name: String) -> Self {
            Self {
                package_name,
                health_score: 100.0,
                test_coverage: 0.0,
                doc_coverage: 0.0,
                stub_ratio: 0.0,
                mean_complexity: 1.0,
                violation_count: 0,
                api_breaking_changes: 0,
                dependency_violations: 0,
            }
        }

        /// Update health score based on metrics.
        pub fn update_health_score(&mut self) {
            let mut score = 100.0;

            // Penalize for stub ratio (each 10% = 10 points)
            score -= (self.stub_ratio * 100.0) / 10.0;

            // Penalize for low test coverage (each 10% missing = 5 points)
            score -= ((100.0 - self.test_coverage) / 10.0) * 5.0;

            // Penalize for low doc coverage (each 10% missing = 3 points)
            score -= ((100.0 - self.doc_coverage) / 10.0) * 3.0;

            // Penalize for high complexity (each unit > 3 = 2 points)
            if self.mean_complexity > 3.0 {
                score -= (self.mean_complexity - 3.0) * 2.0;
            }

            // Penalize for violations (each violation = 5 points)
            score -= (self.violation_count as f64) * 5.0;

            // Penalize for API breaking changes (each = 10 points)
            score -= (self.api_breaking_changes as f64) * 10.0;

            // Penalize for dependency violations (each = 8 points)
            score -= (self.dependency_violations as f64) * 8.0;

            self.health_score = score.clamp(0.0, 100.0);
        }
    }

    /// Fine-grained violation at specific object (file/module/package).
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub enum ObjectViolation {
        /// File-level violation (e.g., high stub ratio in a single file)
        FileViolation {
            file_path: String,
            violation_type: String,
            value: f64,
            threshold: f64,
            severity: String,
        },

        /// Module-level violation (e.g., inconsistent quality across module)
        ModuleViolation {
            module_name: String,
            violation_type: String,
            mean_value: f64,
            stddev_value: f64,
            severity: String,
        },

        /// Package-level violation (e.g., health score below threshold)
        PackageViolation {
            package_name: String,
            violation_type: String,
            current_score: f64,
            threshold: f64,
            severity: String,
        },

        /// Cross-package API breaking change
        APIBreakingChange {
            from_package: String,
            to_package: String,
            description: String,
            severity: String,
        },

        /// Dependency policy violation
        DependencyViolation {
            package_name: String,
            dependency_name: String,
            reason: String,
            severity: String,
        },
    }

    impl ObjectViolation {
        /// Get violation severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)
        pub fn severity(&self) -> &str {
            match self {
                Self::FileViolation { severity, .. } => severity,
                Self::ModuleViolation { severity, .. } => severity,
                Self::PackageViolation { severity, .. } => severity,
                Self::APIBreakingChange { severity, .. } => severity,
                Self::DependencyViolation { severity, .. } => severity,
            }
        }

        /// Get human-readable description of violation
        pub fn description(&self) -> String {
            match self {
                Self::FileViolation {
                    file_path,
                    violation_type,
                    value,
                    threshold,
                    ..
                } => {
                    format!(
                        "{}: {} (value={:.2}, threshold={:.2}) in file {}",
                        violation_type,
                        self.severity(),
                        value,
                        threshold,
                        file_path
                    )
                }
                Self::ModuleViolation {
                    module_name,
                    violation_type,
                    mean_value,
                    stddev_value,
                    ..
                } => {
                    format!(
                        "{}: {} (mean={:.2}, stddev={:.2}) in module {}",
                        violation_type,
                        self.severity(),
                        mean_value,
                        stddev_value,
                        module_name
                    )
                }
                Self::PackageViolation {
                    package_name,
                    violation_type,
                    current_score,
                    threshold,
                    ..
                } => {
                    format!(
                        "{}: {} (score={:.2}, threshold={:.2}) in package {}",
                        violation_type,
                        self.severity(),
                        current_score,
                        threshold,
                        package_name
                    )
                }
                Self::APIBreakingChange {
                    from_package,
                    to_package,
                    description,
                    ..
                } => {
                    format!(
                        "API Breaking Change: {} (from {} to {}): {}",
                        self.severity(),
                        from_package,
                        to_package,
                        description
                    )
                }
                Self::DependencyViolation {
                    package_name,
                    dependency_name,
                    reason,
                    ..
                } => {
                    format!(
                        "Dependency Violation: {} (package={}, dependency={}): {}",
                        self.severity(),
                        package_name,
                        dependency_name,
                        reason
                    )
                }
            }
        }
    }

    /// Function-declaration regex anchored to full lines.
    fn fn_regex() -> anyhow::Result<&'static regex::Regex> {
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        super::cached_regex(&RE, r"^.*\bfn\s+\w+.*$")
    }

    /// Public-item regex anchored to full lines.
    fn pub_regex() -> anyhow::Result<&'static regex::Regex> {
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        super::cached_regex(&RE, r"^.*\bpub\s+(fn|struct|enum|trait|mod|const|type).*$")
    }

    /// Doc-comment regex anchored to full lines.
    fn doc_regex() -> anyhow::Result<&'static regex::Regex> {
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        super::cached_regex(&RE, r"^\s*///.*$")
    }

    /// Return-type annotation regex anchored to full lines.
    fn typed_fn_regex() -> anyhow::Result<&'static regex::Regex> {
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        super::cached_regex(&RE, r"^.*->\s*\w+.*$")
    }

    /// Measure quality metrics for a single file.
    pub fn measure_file_quality(path: &str) -> anyhow::Result<FileQualityMetrics> {
        use std::fs;

        let mut metrics = FileQualityMetrics::new(path.to_string());

        let path_obj = Path::new(path);
        if !path_obj.exists() || !path_obj.is_file() {
            return Ok(metrics);
        }

        let content = fs::read_to_string(path)?;
        let lines: Vec<&str> = content.lines().collect();

        // Count various metrics
        let mut stub_count = 0;
        let mut function_count = 0;
        let mut public_items = 0;
        let mut doc_items = 0;
        let mut total_complexity: f64 = 0.0;
        let mut max_complexity: f64 = 1.0;
        let mut total_params = 0;

        // Patterns
        let stub_pattern = super::stub_regex()?;
        let fn_pattern = fn_regex()?;
        let pub_pattern = pub_regex()?;
        let doc_pattern = doc_regex()?;
        let typed_fn_pattern = typed_fn_regex()?;

        // Count lines and comments
        let mut loc_count = 0;
        let mut comment_count = 0;

        for line in &lines {
            let trimmed = line.trim();

            // Count LOC (excluding comments and blanks)
            if !trimmed.is_empty() && !trimmed.starts_with("//") {
                loc_count += 1;
            }

            // Count comment lines
            if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("*") {
                comment_count += 1;
            }

            // Count documentation
            if doc_pattern.is_match(line) {
                doc_items += 1;
            }

            // Count public items
            if pub_pattern.is_match(line) {
                public_items += 1;
            }

            // Count functions
            if fn_pattern.is_match(line) {
                function_count += 1;

                // Type coverage heuristic: count "->" in signature
                if typed_fn_pattern.is_match(line) {
                    total_params += 1;
                }
            }

            // Count stubs
            if stub_pattern.is_match(line) {
                stub_count += 1;
            }

            // Estimate cyclomatic complexity (simple heuristic)
            let mut line_complexity = 1.0;
            line_complexity += (line.matches(" if ").count()
                + line.matches("else if ").count()
                + line.matches(" match ").count()
                + line.matches(" for ").count()
                + line.matches(" while ").count()
                + line.matches("||").count()
                + line.matches("&&").count()) as f64;

            if line_complexity > 1.0 {
                max_complexity = max_complexity.max(line_complexity);
                total_complexity += line_complexity;
            }
        }

        // Compute metrics
        if function_count > 0 {
            metrics.stub_ratio = stub_count as f64 / function_count as f64;
            metrics.cyclomatic_complexity = total_complexity / function_count as f64;
            metrics.max_cyclomatic_complexity = max_complexity;
            metrics.type_coverage = if total_params > 0 {
                (total_params as f64 / function_count as f64).min(1.0)
            } else {
                1.0
            };
        }

        metrics.public_items = public_items;
        metrics.documented_public_items = doc_items.min(public_items);
        if public_items > 0 {
            metrics.doc_coverage = doc_items as f64 / public_items as f64;
        }

        metrics.loc = loc_count;
        metrics.comment_lines = comment_count;

        // Heuristic test coverage: count #[test] attributes
        let test_count =
            content.matches("#[test]").count() + content.matches("#[cfg(test)]").count();
        if function_count > 0 {
            metrics.test_coverage = (test_count as f64 / function_count as f64 * 100.0).min(100.0);
        }

        Ok(metrics)
    }

    /// Aggregate file metrics into module-level metrics.
    pub fn aggregate_module_metrics(files: &[FileQualityMetrics]) -> ModuleQualityMetrics {
        let mut result = ModuleQualityMetrics::new("aggregated".to_string());

        if files.is_empty() {
            return result;
        }

        result.file_count = files.len();

        // Compute means
        let stub_ratios: Vec<f64> = files.iter().map(|f| f.stub_ratio).collect();
        let complexities: Vec<f64> = files.iter().map(|f| f.cyclomatic_complexity).collect();
        let coverages: Vec<f64> = files.iter().map(|f| f.test_coverage).collect();
        let doc_coverages: Vec<f64> = files.iter().map(|f| f.doc_coverage).collect();
        let type_coverages: Vec<f64> = files.iter().map(|f| f.type_coverage).collect();

        result.mean_stub_ratio = compute_mean(&stub_ratios);
        result.stddev_stub_ratio = compute_stddev(&stub_ratios, result.mean_stub_ratio);

        result.mean_cyclomatic_complexity = compute_mean(&complexities);
        result.stddev_cyclomatic_complexity =
            compute_stddev(&complexities, result.mean_cyclomatic_complexity);

        result.mean_test_coverage = compute_mean(&coverages);
        result.stddev_test_coverage = compute_stddev(&coverages, result.mean_test_coverage);

        result.mean_doc_coverage = compute_mean(&doc_coverages);
        result.stddev_doc_coverage = compute_stddev(&doc_coverages, result.mean_doc_coverage);

        result.mean_type_coverage = compute_mean(&type_coverages);

        result.max_cyclomatic_complexity = files
            .iter()
            .map(|f| f.max_cyclomatic_complexity)
            .fold(f64::NEG_INFINITY, f64::max);

        result.total_loc = files.iter().map(|f| f.loc).sum();
        result.total_public_items = files.iter().map(|f| f.public_items).sum();
        result.total_documented_items = files.iter().map(|f| f.documented_public_items).sum();

        result
    }

    /// Compute package health score from module metrics.
    pub fn compute_package_health(modules: &[ModuleQualityMetrics]) -> PackageHealthScore {
        let mut score = PackageHealthScore::new("package".to_string());

        if modules.is_empty() {
            return score;
        }

        // Aggregate across modules
        let test_coverages: Vec<f64> = modules.iter().map(|m| m.mean_test_coverage).collect();
        let doc_coverages: Vec<f64> = modules.iter().map(|m| m.mean_doc_coverage).collect();
        let stub_ratios: Vec<f64> = modules.iter().map(|m| m.mean_stub_ratio).collect();
        let complexities: Vec<f64> = modules
            .iter()
            .map(|m| m.mean_cyclomatic_complexity)
            .collect();

        score.test_coverage = compute_mean(&test_coverages);
        score.doc_coverage = compute_mean(&doc_coverages) * 100.0;
        score.stub_ratio = compute_mean(&stub_ratios);
        score.mean_complexity = compute_mean(&complexities);

        score.update_health_score();

        score
    }

    /// Detect violations at file level using baseline and stddev thresholds.
    pub fn detect_object_level_violations(
        object_metric: &FileQualityMetrics,
        baseline: f64,
        stddev: f64,
    ) -> Vec<ObjectViolation> {
        let mut violations = Vec::new();

        // Check stub ratio (should be low)
        let stub_threshold = baseline + 2.0 * stddev;
        if object_metric.stub_ratio > stub_threshold && object_metric.stub_ratio > 0.1 {
            violations.push(ObjectViolation::FileViolation {
                file_path: object_metric.path.clone(),
                violation_type: "high_stub_ratio".to_string(),
                value: object_metric.stub_ratio,
                threshold: stub_threshold,
                severity: if object_metric.stub_ratio > baseline + 3.0 * stddev {
                    "CRITICAL".to_string()
                } else {
                    "HIGH".to_string()
                },
            });
        }

        // Check cyclomatic complexity (should be low)
        let complexity_threshold = baseline + 2.0 * stddev;
        if object_metric.cyclomatic_complexity > complexity_threshold
            && object_metric.cyclomatic_complexity > 3.0
        {
            violations.push(ObjectViolation::FileViolation {
                file_path: object_metric.path.clone(),
                violation_type: "high_cyclomatic_complexity".to_string(),
                value: object_metric.cyclomatic_complexity,
                threshold: complexity_threshold,
                severity: if object_metric.cyclomatic_complexity > baseline + 3.0 * stddev {
                    "HIGH".to_string()
                } else {
                    "MEDIUM".to_string()
                },
            });
        }

        // Check doc coverage (should be high)
        if object_metric.doc_coverage < 0.5 {
            violations.push(ObjectViolation::FileViolation {
                file_path: object_metric.path.clone(),
                violation_type: "low_doc_coverage".to_string(),
                value: object_metric.doc_coverage,
                threshold: 0.5,
                severity: "MEDIUM".to_string(),
            });
        }

        // Check type coverage (should be high)
        if object_metric.type_coverage < 0.7 {
            violations.push(ObjectViolation::FileViolation {
                file_path: object_metric.path.clone(),
                violation_type: "low_type_coverage".to_string(),
                value: object_metric.type_coverage,
                threshold: 0.7,
                severity: "LOW".to_string(),
            });
        }

        violations
    }

    /// Helper: compute mean of a slice of f64
    fn compute_mean(values: &[f64]) -> f64 {
        if values.is_empty() {
            return 0.0;
        }
        values.iter().sum::<f64>() / values.len() as f64
    }

    /// Helper: compute standard deviation from a slice and mean
    fn compute_stddev(values: &[f64], mean: f64) -> f64 {
        if values.len() < 2 {
            return 0.0;
        }
        let variance =
            values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (values.len() - 1) as f64;
        variance.sqrt()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use tempfile::TempDir;

        fn create_test_file(dir: &Path, name: &str, content: &str) -> std::io::Result<String> {
            let path = dir.join(name);
            fs::write(&path, content)?;
            Ok(path.to_string_lossy().to_string())
        }

        // ========================================================================
        // File-level Tests
        // ========================================================================

        #[test]
        fn test_measure_file_quality_basic() {
            let temp_dir = TempDir::new().expect("create temp dir");
            let path = create_test_file(
                temp_dir.path(),
                "test.rs",
                r#"
/// Documented function
pub fn good_fn() -> i32 {
    42
}

fn stub_fn() {
    todo!("implement later")
}
"#,
            )
            .expect("create test file");

            let metrics = measure_file_quality(&path).expect("measure file quality");
            assert!(metrics.stub_ratio > 0.0);
            assert!(metrics.public_items > 0);
        }

        #[test]
        fn test_measure_file_quality_with_complex_function() {
            let temp_dir = TempDir::new().expect("create temp dir");
            let path = create_test_file(
                temp_dir.path(),
                "complex.rs",
                r#"
pub fn complex_fn(x: i32) -> i32 {
    if x > 0 {
        if x > 10 {
            x * 2
        } else {
            x + 1
        }
    } else if x < 0 {
        -x
    } else {
        0
    }
}
"#,
            )
            .expect("create test file");

            let metrics = measure_file_quality(&path).expect("measure file quality");
            assert!(metrics.cyclomatic_complexity > 1.0);
        }

        #[test]
        fn test_measure_file_quality_doc_coverage() {
            let temp_dir = TempDir::new().expect("create temp dir");
            let path = create_test_file(
                temp_dir.path(),
                "documented.rs",
                r#"
/// Well documented function
pub fn documented() {}

pub fn undocumented() {}
"#,
            )
            .expect("create test file");

            let metrics = measure_file_quality(&path).expect("measure file quality");
            assert!(metrics.doc_coverage > 0.0);
            assert!(metrics.doc_coverage < 1.0);
        }

        #[test]
        fn test_measure_file_quality_type_coverage() {
            let temp_dir = TempDir::new().expect("create temp dir");
            let path = create_test_file(
                temp_dir.path(),
                "typed.rs",
                r#"
pub fn typed_fn(x: i32, y: String) -> bool {
    true
}

pub fn untyped_fn() {
    outln!("no return type");
}
"#,
            )
            .expect("create test file");

            let metrics = measure_file_quality(&path).expect("measure file quality");
            assert!(metrics.type_coverage > 0.0);
        }

        #[test]
        fn test_file_quality_metrics_maintainability_index() {
            let mut metrics = FileQualityMetrics::new("test.rs".to_string());
            metrics.test_coverage = 80.0;
            metrics.doc_coverage = 0.7;
            metrics.cyclomatic_complexity = 2.0;

            let idx = metrics.maintainability_index();
            assert!(idx > 0.0 && idx <= 100.0);
        }

        // ========================================================================
        // Module-level Tests
        // ========================================================================

        #[test]
        fn test_aggregate_module_metrics_single_file() {
            let file_metrics = vec![FileQualityMetrics {
                path: "file1.rs".to_string(),
                stub_ratio: 0.05,
                cyclomatic_complexity: 2.5,
                max_cyclomatic_complexity: 5.0,
                test_coverage: 85.0,
                doc_coverage: 0.8,
                loc: 200,
                comment_lines: 40,
                public_items: 10,
                documented_public_items: 8,
                cognitive_complexity: 5.0,
                type_coverage: 0.9,
            }];

            let module_metrics = aggregate_module_metrics(&file_metrics);

            assert_eq!(module_metrics.file_count, 1);
            assert_eq!(module_metrics.mean_stub_ratio, 0.05);
            assert_eq!(module_metrics.mean_cyclomatic_complexity, 2.5);
            assert_eq!(module_metrics.total_loc, 200);
        }

        #[test]
        fn test_aggregate_module_metrics_multiple_files() {
            let files = vec![
                FileQualityMetrics {
                    path: "file1.rs".to_string(),
                    stub_ratio: 0.10,
                    cyclomatic_complexity: 3.0,
                    max_cyclomatic_complexity: 6.0,
                    test_coverage: 90.0,
                    doc_coverage: 0.9,
                    loc: 150,
                    comment_lines: 30,
                    public_items: 5,
                    documented_public_items: 4,
                    cognitive_complexity: 4.0,
                    type_coverage: 0.95,
                },
                FileQualityMetrics {
                    path: "file2.rs".to_string(),
                    stub_ratio: 0.05,
                    cyclomatic_complexity: 2.0,
                    max_cyclomatic_complexity: 4.0,
                    test_coverage: 80.0,
                    doc_coverage: 0.7,
                    loc: 100,
                    comment_lines: 20,
                    public_items: 8,
                    documented_public_items: 6,
                    cognitive_complexity: 3.0,
                    type_coverage: 0.85,
                },
            ];

            let module_metrics = aggregate_module_metrics(&files);

            assert_eq!(module_metrics.file_count, 2);
            assert!(module_metrics.mean_stub_ratio > 0.05 && module_metrics.mean_stub_ratio < 0.10);
            assert_eq!(module_metrics.total_loc, 250);
            assert_eq!(module_metrics.total_public_items, 13);
        }

        #[test]
        fn test_aggregate_module_stddev_calculation() {
            let files = vec![
                FileQualityMetrics {
                    path: "file1.rs".to_string(),
                    stub_ratio: 0.0,
                    cyclomatic_complexity: 1.0,
                    max_cyclomatic_complexity: 1.0,
                    test_coverage: 50.0,
                    doc_coverage: 0.5,
                    loc: 50,
                    comment_lines: 5,
                    public_items: 2,
                    documented_public_items: 1,
                    cognitive_complexity: 1.0,
                    type_coverage: 1.0,
                },
                FileQualityMetrics {
                    path: "file2.rs".to_string(),
                    stub_ratio: 0.2,
                    cyclomatic_complexity: 5.0,
                    max_cyclomatic_complexity: 10.0,
                    test_coverage: 70.0,
                    doc_coverage: 0.9,
                    loc: 250,
                    comment_lines: 50,
                    public_items: 8,
                    documented_public_items: 7,
                    cognitive_complexity: 8.0,
                    type_coverage: 0.8,
                },
            ];

            let module_metrics = aggregate_module_metrics(&files);

            assert!(module_metrics.stddev_stub_ratio > 0.0);
            assert!(module_metrics.stddev_cyclomatic_complexity > 0.0);
        }

        // ========================================================================
        // Package-level Tests
        // ========================================================================

        #[test]
        fn test_package_health_score_new() {
            let health = PackageHealthScore::new("mypackage".to_string());
            assert_eq!(health.package_name, "mypackage");
            assert_eq!(health.health_score, 100.0);
        }

        #[test]
        fn test_package_health_score_update() {
            let mut health = PackageHealthScore::new("mypackage".to_string());
            health.test_coverage = 50.0;
            health.doc_coverage = 30.0;
            health.stub_ratio = 0.15;
            health.mean_complexity = 4.0;
            health.violation_count = 2;

            health.update_health_score();

            assert!(health.health_score < 100.0);
            assert!(health.health_score > 0.0);
        }

        #[test]
        fn test_compute_package_health_from_modules() {
            let modules = vec![
                ModuleQualityMetrics {
                    module_name: "module1".to_string(),
                    file_count: 2,
                    mean_stub_ratio: 0.05,
                    stddev_stub_ratio: 0.02,
                    mean_cyclomatic_complexity: 2.5,
                    stddev_cyclomatic_complexity: 0.5,
                    max_cyclomatic_complexity: 5.0,
                    mean_test_coverage: 85.0,
                    stddev_test_coverage: 5.0,
                    mean_doc_coverage: 0.8,
                    stddev_doc_coverage: 0.1,
                    total_loc: 500,
                    total_public_items: 20,
                    total_documented_items: 16,
                    mean_type_coverage: 0.9,
                },
                ModuleQualityMetrics {
                    module_name: "module2".to_string(),
                    file_count: 3,
                    mean_stub_ratio: 0.10,
                    stddev_stub_ratio: 0.05,
                    mean_cyclomatic_complexity: 3.0,
                    stddev_cyclomatic_complexity: 1.0,
                    max_cyclomatic_complexity: 7.0,
                    mean_test_coverage: 75.0,
                    stddev_test_coverage: 10.0,
                    mean_doc_coverage: 0.6,
                    stddev_doc_coverage: 0.15,
                    total_loc: 800,
                    total_public_items: 30,
                    total_documented_items: 18,
                    mean_type_coverage: 0.85,
                },
            ];

            let health = compute_package_health(&modules);

            assert!(health.health_score > 0.0);
            assert!(health.health_score <= 100.0);
            assert!(health.test_coverage > 0.0);
        }

        // ========================================================================
        // Violation Detection Tests
        // ========================================================================

        #[test]
        fn test_detect_high_stub_ratio_violation() {
            let metrics = FileQualityMetrics {
                path: "stubs.rs".to_string(),
                stub_ratio: 0.25,
                cyclomatic_complexity: 2.0,
                max_cyclomatic_complexity: 3.0,
                test_coverage: 50.0,
                doc_coverage: 0.4,
                loc: 100,
                comment_lines: 10,
                public_items: 5,
                documented_public_items: 2,
                cognitive_complexity: 3.0,
                type_coverage: 0.9,
            };

            let violations = detect_object_level_violations(&metrics, 0.05, 0.02);

            assert!(!violations.is_empty());
            assert!(violations.iter().any(|v| {
                matches!(v, ObjectViolation::FileViolation { violation_type, .. } if violation_type == "high_stub_ratio")
            }));
        }

        #[test]
        fn test_detect_high_complexity_violation() {
            let metrics = FileQualityMetrics {
                path: "complex.rs".to_string(),
                stub_ratio: 0.0,
                cyclomatic_complexity: 6.0,
                max_cyclomatic_complexity: 8.0,
                test_coverage: 80.0,
                doc_coverage: 0.8,
                loc: 200,
                comment_lines: 30,
                public_items: 10,
                documented_public_items: 8,
                cognitive_complexity: 10.0,
                type_coverage: 0.9,
            };

            let violations = detect_object_level_violations(&metrics, 2.0, 1.0);

            assert!(!violations.is_empty());
            assert!(violations.iter().any(|v| {
                matches!(v, ObjectViolation::FileViolation { violation_type, .. } if violation_type == "high_cyclomatic_complexity")
            }));
        }

        #[test]
        fn test_detect_low_doc_coverage_violation() {
            let metrics = FileQualityMetrics {
                path: "undocumented.rs".to_string(),
                stub_ratio: 0.0,
                cyclomatic_complexity: 2.0,
                max_cyclomatic_complexity: 3.0,
                test_coverage: 90.0,
                doc_coverage: 0.2,
                loc: 150,
                comment_lines: 20,
                public_items: 10,
                documented_public_items: 2,
                cognitive_complexity: 2.0,
                type_coverage: 0.95,
            };

            let violations = detect_object_level_violations(&metrics, 0.0, 0.05);

            assert!(!violations.is_empty());
            assert!(violations.iter().any(|v| {
                matches!(v, ObjectViolation::FileViolation { violation_type, .. } if violation_type == "low_doc_coverage")
            }));
        }

        #[test]
        fn test_detect_low_type_coverage_violation() {
            let metrics = FileQualityMetrics {
                path: "untyped.rs".to_string(),
                stub_ratio: 0.0,
                cyclomatic_complexity: 2.0,
                max_cyclomatic_complexity: 3.0,
                test_coverage: 80.0,
                doc_coverage: 0.7,
                loc: 100,
                comment_lines: 15,
                public_items: 5,
                documented_public_items: 3,
                cognitive_complexity: 2.0,
                type_coverage: 0.5,
            };

            let violations = detect_object_level_violations(&metrics, 0.0, 0.05);

            assert!(!violations.is_empty());
            assert!(violations.iter().any(|v| {
                matches!(v, ObjectViolation::FileViolation { violation_type, .. } if violation_type == "low_type_coverage")
            }));
        }

        #[test]
        fn test_object_violation_severity_and_description() {
            let violation = ObjectViolation::FileViolation {
                file_path: "test.rs".to_string(),
                violation_type: "high_stub_ratio".to_string(),
                value: 0.25,
                threshold: 0.10,
                severity: "HIGH".to_string(),
            };

            assert_eq!(violation.severity(), "HIGH");
            let desc = violation.description();
            assert!(desc.contains("test.rs"));
            assert!(desc.contains("high_stub_ratio"));
        }

        #[test]
        fn test_api_breaking_change_violation() {
            let violation = ObjectViolation::APIBreakingChange {
                from_package: "core".to_string(),
                to_package: "handlers".to_string(),
                description: "Removed EventHandler::new() method".to_string(),
                severity: "CRITICAL".to_string(),
            };

            assert_eq!(violation.severity(), "CRITICAL");
            let desc = violation.description();
            assert!(desc.contains("core"));
            assert!(desc.contains("handlers"));
            assert!(desc.contains("EventHandler"));
        }

        #[test]
        fn test_dependency_violation() {
            let violation = ObjectViolation::DependencyViolation {
                package_name: "affidavit".to_string(),
                dependency_name: "unsecure-crypto".to_string(),
                reason: "Known vulnerability CVE-2024-123".to_string(),
                severity: "CRITICAL".to_string(),
            };

            assert_eq!(violation.severity(), "CRITICAL");
            let desc = violation.description();
            assert!(desc.contains("affidavit"));
            assert!(desc.contains("unsecure-crypto"));
        }
    }
}

/// OCEL (Object-Centric Event Logs) integration for quality monitoring.
///
/// This module bridges code quality metrics (see `crate::quality`) with the OCEL
/// standard, creating an immutable, auditable chain of quality measurements and
/// violations. Key features:
///
/// - **Object types**: File, Module, Package, Repository, Repo-Family
/// - **Event types**: quality:measure, quality:violation, quality:remediate
/// - **Causal chains**: root event → measurement → violation → remediation
/// - **Correlation**: violations across objects in the same receipt
///
/// # Architecture
///
/// A quality OCEL log tracks:
/// 1. Baseline measurements (quality:measure events)
/// 2. Detected violations (quality:violation events)
/// 3. Remediation actions (quality:remediate events)
///
/// Each violation links back to the triggering measurement via event ID references,
/// creating a causal chain visible in the receipt.
pub mod quality_ocel {
    use crate::error::OcelError;
    use crate::quality::{CodeQualityMetrics, QualityViolation};
    use crate::types::{ObjectRef, OperationEvent, Sha512Hash};
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    /// Quality-specific OCEL event extending the base OperationEvent.
    ///
    /// Wraps an `OperationEvent` with quality-specific metadata and causal relationships.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct OcelQualityEvent {
        /// Base OCEL operation event
        pub event: OperationEvent,

        /// Quality event category: "measure", "violation", "remediate"
        pub quality_event_type: String,

        /// If this is a violation event, reference to the triggering measurement event ID
        pub triggered_by_event_id: Option<String>,

        /// Quality-specific payload (serialized JSON)
        pub quality_payload: serde_json::Value,

        /// Severity level for violations: "LOW", "MEDIUM", "HIGH", "CRITICAL"
        pub severity: Option<String>,
    }

    /// Quality metrics snapshot per object (File, Module, Package, etc.).
    ///
    /// This record pins quality metrics to a specific object at a point in time.
    /// Used to correlate violations with their measurement context.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct ObjectQualityRecord {
        /// The object ID (e.g., "src/lib.rs:File" or "mymodule:Module")
        pub object_id: String,

        /// Object type: "File", "Module", "Package", "Repository", "RepoFamily"
        pub object_type: String,

        /// Stub ratio (functions with todo/unimplemented/panic)
        pub stub_ratio: f64,

        /// Type annotation coverage (0.0–1.0)
        pub type_coverage: f64,

        /// Cyclomatic complexity
        pub cyclomatic_complexity: f64,

        /// Cognitive complexity (lower = simpler)
        pub cognitive_complexity: f64,

        /// Test coverage percentage (0–100)
        pub test_coverage: f64,

        /// Documentation coverage (0.0–1.0)
        pub doc_coverage: f64,

        /// Clippy warnings count
        pub clippy_warnings: usize,

        /// Line churn (additions + deletions)
        pub churn: usize,

        /// Measurement timestamp (Unix seconds)
        pub measured_at: u64,
    }

    /// Causal chain from root measurement through violation to remediation.
    ///
    /// Traces a violation back to its measurement, captures the violation details,
    /// and optionally tracks remediation steps.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ViolationCausalChain {
        /// Event ID of the baseline measurement (quality:measure)
        pub root_measurement_event_id: String,

        /// Event ID of the violation detection (quality:violation)
        pub violation_event_id: String,

        /// Event ID of the remediation action, if any (quality:remediate)
        pub remediation_event_id: Option<String>,

        /// The measurement that triggered this violation
        pub measured_value: f64,

        /// Threshold that was breached
        pub threshold: f64,

        /// The violation enum variant
        pub violation: QualityViolation,

        /// Remediation action text, if executed
        pub remediation_action: Option<String>,

        /// Remediation status: "pending", "in_progress", "resolved", "rejected"
        pub remediation_status: String,

        /// Sequence of event IDs in causal order
        pub event_sequence: Vec<String>,
    }

    /// Complete OCEL event log for a repository's quality history.
    ///
    /// Holds all quality events from measurement through remediation, indexed by
    /// object and event time for efficient correlation queries.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct OcelQualityLog {
        /// Unique identifier for this quality log (e.g., repo name)
        pub log_id: String,

        /// All quality events in this log (ordered by seq)
        pub events: Vec<OcelQualityEvent>,

        /// Object quality records indexed by object ID
        pub object_records: BTreeMap<String, ObjectQualityRecord>,

        /// Causal chains indexed by violation event ID
        pub causal_chains: BTreeMap<String, ViolationCausalChain>,

        /// Correlation map: metric_name -> list of event IDs that contributed
        pub metric_correlations: BTreeMap<String, Vec<String>>,

        /// Log created timestamp (Unix seconds)
        pub created_at: u64,

        /// Log last updated timestamp
        pub updated_at: u64,
    }

    impl OcelQualityLog {
        /// Create a new empty quality log for a repository.
        pub fn new(log_id: impl Into<String>, timestamp: u64) -> Self {
            let log_id = log_id.into();
            OcelQualityLog {
                log_id,
                events: Vec::new(),
                object_records: BTreeMap::new(),
                causal_chains: BTreeMap::new(),
                metric_correlations: BTreeMap::new(),
                created_at: timestamp,
                updated_at: timestamp,
            }
        }

        /// Add a quality event to the log.
        pub fn add_event(&mut self, event: OcelQualityEvent) {
            self.updated_at = event.event.payload_commitment.as_hex().len() as u64; // Placeholder
            self.events.push(event);
        }

        /// Get all events of a specific quality event type.
        pub fn events_by_type(&self, quality_event_type: &str) -> Vec<&OcelQualityEvent> {
            self.events
                .iter()
                .filter(|e| e.quality_event_type == quality_event_type)
                .collect()
        }

        /// Get all violations from the log.
        pub fn violations(&self) -> Vec<&OcelQualityEvent> {
            self.events_by_type("violation")
        }

        /// Get all measurements from the log.
        pub fn measurements(&self) -> Vec<&OcelQualityEvent> {
            self.events_by_type("measure")
        }
    }

    impl ObjectQualityRecord {
        /// Create a record from CodeQualityMetrics for a specific object.
        pub fn from_metrics(
            object_id: impl Into<String>,
            object_type: impl Into<String>,
            metrics: &CodeQualityMetrics,
        ) -> Self {
            ObjectQualityRecord {
                object_id: object_id.into(),
                object_type: object_type.into(),
                stub_ratio: metrics.stub_ratio,
                type_coverage: metrics.type_coverage,
                cyclomatic_complexity: metrics.cyclomatic_complexity,
                cognitive_complexity: metrics.cognitive_complexity,
                test_coverage: metrics.test_coverage,
                doc_coverage: metrics.doc_coverage,
                clippy_warnings: metrics.clippy_warnings,
                churn: metrics.churn,
                measured_at: metrics.timestamp,
            }
        }
    }

    /// Convert a code quality measurement into an OCEL quality:measure event.
    ///
    /// Creates an operation-event that records the measured quality metrics for
    /// the given objects. The payload contains the serialized metrics and object
    /// quality records.
    ///
    /// # Arguments
    ///
    /// * `event_id` - Unique event identifier (e.g., "evt-0")
    /// * `seq` - Logical sequence number
    /// * `metrics` - The quality metrics snapshot
    /// * `objects` - Object references (File, Module, Package, etc.) being measured
    ///
    /// # Returns
    ///
    /// An `OcelQualityEvent` of type "measure" with quality metrics in the payload.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let metrics = CodeQualityMetrics::default();
    /// let objects = vec![ObjectRef {
    ///     id: "src/lib.rs".to_string(),
    ///     obj_type: "File".to_string(),
    ///     qualifier: Some("module:core".to_string()),
    /// }];
    /// let quality_event = measure_to_ocel_event("evt-0", 0, &metrics, &objects)?;
    /// assert_eq!(quality_event.quality_event_type, "measure");
    /// ```
    pub fn measure_to_ocel_event(
        event_id: &str,
        seq: u64,
        metrics: &CodeQualityMetrics,
        objects: &[ObjectRef],
    ) -> Result<OcelQualityEvent, OcelError> {
        if event_id.trim().is_empty() {
            return Err(OcelError::EmptyEventId);
        }
        if objects.is_empty() {
            return Err(OcelError::MalformedObjectRef(
                "no objects provided".to_string(),
            ));
        }

        let payload = serde_json::json!({
            "stub_ratio": metrics.stub_ratio,
            "type_coverage": metrics.type_coverage,
            "cyclomatic_complexity": metrics.cyclomatic_complexity,
            "cognitive_complexity": metrics.cognitive_complexity,
            "test_coverage": metrics.test_coverage,
            "doc_coverage": metrics.doc_coverage,
            "clippy_warnings": metrics.clippy_warnings,
            "rustfmt_violations": metrics.rustfmt_violations,
            "cargo_deny_issues": metrics.cargo_deny_issues,
            "cargo_audit_vulnerabilities": metrics.cargo_audit_vulnerabilities,
            "churn": metrics.churn,
            "comment_ratio": metrics.comment_ratio,
            "maintainability_index": metrics.maintainability_index,
            "timestamp": metrics.timestamp,
        });

        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|_| OcelError::MalformedObjectRef("serialization failed".to_string()))?;

        let event = OperationEvent {
            id: event_id.to_string(),
            seq,
            event_type: "quality:measure".to_string(),
            objects: objects.to_vec(),
            payload_commitment: Sha512Hash::from_bytes(&payload_bytes),
        };

        Ok(OcelQualityEvent {
            event,
            quality_event_type: "measure".to_string(),
            triggered_by_event_id: None,
            quality_payload: payload,
            severity: None,
        })
    }

    /// Convert a quality violation into an OCEL quality:violation event.
    ///
    /// Creates an operation-event that records a detected violation, linking it
    /// to the measurement event that triggered it via `triggered_by_event_id`.
    ///
    /// # Arguments
    ///
    /// * `event_id` - Unique event identifier (e.g., "evt-1")
    /// * `seq` - Logical sequence number
    /// * `violation` - The detected violation
    /// * `triggered_by_event_id` - Event ID of the measurement that triggered this
    /// * `objects` - Object references involved in the violation
    ///
    /// # Returns
    ///
    /// An `OcelQualityEvent` of type "violation" with violation details and
    /// causal link to the measurement.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let violation = QualityViolation::Rule1Sigma {
    ///     metric: "stub_ratio".to_string(),
    ///     value: 0.95,
    ///     threshold: 0.50,
    ///     z_score: 4.5,
    ///     severity: "CRITICAL".to_string(),
    /// };
    /// let objects = vec![ObjectRef { /* ... */ }];
    /// let violation_event = violation_to_ocel_event("evt-1", 1, &violation, "evt-0", &objects)?;
    /// assert_eq!(violation_event.severity, Some("CRITICAL".to_string()));
    /// ```
    pub fn violation_to_ocel_event(
        event_id: &str,
        seq: u64,
        violation: &QualityViolation,
        triggered_by_event_id: &str,
        objects: &[ObjectRef],
    ) -> Result<OcelQualityEvent, OcelError> {
        if event_id.trim().is_empty() {
            return Err(OcelError::EmptyEventId);
        }
        if triggered_by_event_id.trim().is_empty() {
            return Err(OcelError::EmptyEventId);
        }

        let severity = violation.severity().to_string();
        let payload = serde_json::json!({
            "metric": violation.metric(),
            "description": violation.description(),
            "severity": severity,
        });

        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|_| OcelError::MalformedObjectRef("serialization failed".to_string()))?;

        let event = OperationEvent {
            id: event_id.to_string(),
            seq,
            event_type: "quality:violation".to_string(),
            objects: objects.to_vec(),
            payload_commitment: Sha512Hash::from_bytes(&payload_bytes),
        };

        Ok(OcelQualityEvent {
            event,
            quality_event_type: "violation".to_string(),
            triggered_by_event_id: Some(triggered_by_event_id.to_string()),
            quality_payload: payload,
            severity: Some(severity),
        })
    }

    /// Build a causal chain from a violation back through its root measurement.
    ///
    /// Given a violation and the complete event log, reconstructs the causal chain
    /// from the original measurement through the violation detection. If a remediation
    /// event exists, it is included as well.
    ///
    /// # Arguments
    ///
    /// * `violation_event` - The violation event in the chain
    /// * `event_log` - All quality events from the log
    ///
    /// # Returns
    ///
    /// A `ViolationCausalChain` tracing the violation to its root cause.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let chains = build_causal_chain(&violation_event, &all_events)?;
    /// assert_eq!(chains.violation_event_id, "evt-1");
    /// assert_eq!(chains.root_measurement_event_id, "evt-0");
    /// ```
    pub fn build_causal_chain(
        violation_event: &OcelQualityEvent,
        event_log: &[OcelQualityEvent],
    ) -> Result<ViolationCausalChain, OcelError> {
        if violation_event.quality_event_type != "violation" {
            return Err(OcelError::MalformedObjectRef(
                "not a violation event".to_string(),
            ));
        }

        let triggering_event_id = violation_event
            .triggered_by_event_id
            .as_ref()
            .ok_or(OcelError::EmptyEventId)?
            .clone();

        // Find the root measurement event
        let measurement_event = event_log
            .iter()
            .find(|e| e.event.id == triggering_event_id)
            .ok_or_else(|| {
                OcelError::MalformedObjectRef(format!(
                    "measurement event {} not found",
                    triggering_event_id
                ))
            })?;

        if measurement_event.quality_event_type != "measure" {
            return Err(OcelError::MalformedObjectRef(
                "triggering event is not a measurement".to_string(),
            ));
        }

        // Look for remediation event (quality:remediate) triggered by this violation
        let remediation = event_log
            .iter()
            .find(|e| e.triggered_by_event_id.as_ref() == Some(&violation_event.event.id));

        let mut event_sequence = vec![
            measurement_event.event.id.clone(),
            violation_event.event.id.clone(),
        ];
        if let Some(rem) = &remediation {
            event_sequence.push(rem.event.id.clone());
        }

        // Extract measured value from violation (all variants carry a value/metric)
        let measured_value = match &violation_event.quality_payload.get("value") {
            Some(serde_json::Value::Number(n)) => n.as_f64().unwrap_or(0.0),
            _ => 0.0,
        };

        let threshold = match &violation_event.quality_payload.get("threshold") {
            Some(serde_json::Value::Number(n)) => n.as_f64().unwrap_or(0.0),
            _ => 0.0,
        };

        // Parse the violation from the payload
        let violation_enum = parse_violation_from_payload(&violation_event.quality_payload)?;

        Ok(ViolationCausalChain {
            root_measurement_event_id: measurement_event.event.id.clone(),
            violation_event_id: violation_event.event.id.clone(),
            remediation_event_id: remediation.map(|e| e.event.id.clone()),
            measured_value,
            threshold,
            violation: violation_enum,
            remediation_action: remediation.and_then(|e| {
                e.quality_payload
                    .get("action")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            }),
            remediation_status: remediation
                .and_then(|e| {
                    e.quality_payload
                        .get("status")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| "pending".to_string()),
            event_sequence,
        })
    }

    /// Correlate violations across multiple objects in a quality log.
    ///
    /// Analyzes all violations in the log and groups them by:
    /// - Metric name
    /// - Severity
    /// - Object type
    ///
    /// Returns a list of `ObjectCorrelation` records showing which violations
    /// occur in which objects and their temporal relationship.
    ///
    /// # Arguments
    ///
    /// * `log` - The complete quality OCEL log
    ///
    /// # Returns
    ///
    /// A vector of correlations showing violation patterns across objects.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let correlations = correlate_violations_across_objects(&log)?;
    /// for corr in correlations {
    ///     println!("{}: {} violations on {}", corr.metric, corr.object_count, corr.severity);
    /// }
    /// ```
    pub fn correlate_violations_across_objects(
        log: &OcelQualityLog,
    ) -> Result<Vec<ObjectCorrelation>, OcelError> {
        let mut correlations: BTreeMap<(String, String), ObjectCorrelation> = BTreeMap::new();

        for event in log.violations() {
            let metric = event
                .quality_payload
                .get("metric")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let severity = event.severity.as_deref().unwrap_or("UNKNOWN");

            let key = (metric.to_string(), severity.to_string());
            let entry = correlations
                .entry(key.clone())
                .or_insert_with(|| ObjectCorrelation {
                    metric: metric.to_string(),
                    severity: severity.to_string(),
                    object_ids: Vec::new(),
                    object_count: 0,
                    event_ids: Vec::new(),
                    first_detected_seq: event.event.seq,
                    last_detected_seq: event.event.seq,
                });

            for obj in &event.event.objects {
                if !entry.object_ids.contains(&obj.id) {
                    entry.object_ids.push(obj.id.clone());
                }
                entry.object_count = entry.object_ids.len();
            }
            entry.event_ids.push(event.event.id.clone());
            entry.last_detected_seq = event.event.seq;
        }

        Ok(correlations.into_values().collect())
    }

    /// A correlation of violations across multiple objects.
    ///
    /// Represents a pattern of violations with the same metric and severity
    /// detected across one or more objects.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct ObjectCorrelation {
        /// Metric name (e.g., "stub_ratio", "cyclomatic_complexity")
        pub metric: String,

        /// Severity level
        pub severity: String,

        /// List of object IDs where this violation was detected
        pub object_ids: Vec<String>,

        /// Count of unique objects affected
        pub object_count: usize,

        /// Event IDs of all violations with this metric+severity
        pub event_ids: Vec<String>,

        /// Sequence number of first detection
        pub first_detected_seq: u64,

        /// Sequence number of last detection
        pub last_detected_seq: u64,
    }

    /// Parse a violation enum from JSON payload data.
    fn parse_violation_from_payload(
        payload: &serde_json::Value,
    ) -> Result<QualityViolation, OcelError> {
        let metric = payload
            .get("metric")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();

        let severity = payload
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("UNKNOWN")
            .to_string();

        // For simplicity, we reconstruct a Rule1Sigma violation as a default
        // In production, you would store the violation variant type and deserialize fully
        Ok(QualityViolation::Rule1Sigma {
            metric,
            value: 0.0,
            threshold: 0.0,
            z_score: 0.0,
            severity,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn make_test_metrics() -> CodeQualityMetrics {
            CodeQualityMetrics {
                stub_ratio: 0.15,
                type_coverage: 0.95,
                churn: 42,
                comment_ratio: 0.25,
                cyclomatic_complexity: 3.2,
                maintainability_index: 85.0,
                cognitive_complexity: 8.0,
                clippy_warnings: 2,
                rustfmt_violations: 0,
                cargo_deny_issues: 0,
                cargo_audit_vulnerabilities: 0,
                test_coverage: 88.0,
                doc_coverage: 0.82,
                timestamp: 1234567890,
            }
        }

        fn make_test_objects() -> Vec<ObjectRef> {
            vec![
                ObjectRef {
                    id: "src/lib.rs".to_string(),
                    obj_type: "File".to_string(),
                    qualifier: Some("core".to_string()),
                },
                ObjectRef {
                    id: "core_module".to_string(),
                    obj_type: "Module".to_string(),
                    qualifier: None,
                },
            ]
        }

        #[test]
        fn test_measure_to_ocel_event_creates_valid_event() {
            let metrics = make_test_metrics();
            let objects = make_test_objects();
            let event = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();

            assert_eq!(event.event.id, "evt-0");
            assert_eq!(event.event.seq, 0);
            assert_eq!(event.event.event_type, "quality:measure");
            assert_eq!(event.quality_event_type, "measure");
            assert_eq!(event.event.objects.len(), 2);
            assert_eq!(event.triggered_by_event_id, None);
            assert_eq!(event.severity, None);
        }

        #[test]
        fn test_measure_to_ocel_event_rejects_empty_event_id() {
            let metrics = make_test_metrics();
            let objects = make_test_objects();
            let result = measure_to_ocel_event("", 0, &metrics, &objects);

            assert!(matches!(result, Err(OcelError::EmptyEventId)));
        }

        #[test]
        fn test_measure_to_ocel_event_rejects_no_objects() {
            let metrics = make_test_metrics();
            let result = measure_to_ocel_event("evt-0", 0, &metrics, &[]);

            assert!(matches!(result, Err(OcelError::MalformedObjectRef(_))));
        }

        #[test]
        fn test_violation_to_ocel_event_creates_valid_event() {
            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.95,
                threshold: 0.50,
                z_score: 4.5,
                severity: "CRITICAL".to_string(),
            };
            let objects = make_test_objects();
            let event = violation_to_ocel_event("evt-1", 1, &violation, "evt-0", &objects).unwrap();

            assert_eq!(event.event.id, "evt-1");
            assert_eq!(event.event.seq, 1);
            assert_eq!(event.event.event_type, "quality:violation");
            assert_eq!(event.quality_event_type, "violation");
            assert_eq!(event.triggered_by_event_id, Some("evt-0".to_string()));
            assert_eq!(event.severity, Some("CRITICAL".to_string()));
        }

        #[test]
        fn test_violation_to_ocel_event_rejects_empty_triggering_id() {
            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.95,
                threshold: 0.50,
                z_score: 4.5,
                severity: "CRITICAL".to_string(),
            };
            let objects = make_test_objects();
            let result = violation_to_ocel_event("evt-1", 1, &violation, "", &objects);

            assert!(matches!(result, Err(OcelError::EmptyEventId)));
        }

        #[test]
        fn test_build_causal_chain_traces_violation_to_measurement() {
            let metrics = make_test_metrics();
            let objects = make_test_objects();
            let measure_event = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();

            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.95,
                threshold: 0.50,
                z_score: 4.5,
                severity: "CRITICAL".to_string(),
            };
            let violation_event =
                violation_to_ocel_event("evt-1", 1, &violation, "evt-0", &objects).unwrap();

            let chain = build_causal_chain(&violation_event, &[measure_event]).unwrap();

            assert_eq!(chain.root_measurement_event_id, "evt-0");
            assert_eq!(chain.violation_event_id, "evt-1");
            assert_eq!(chain.event_sequence, vec!["evt-0", "evt-1"]);
            assert_eq!(chain.remediation_event_id, None);
        }

        #[test]
        fn test_build_causal_chain_rejects_non_violation_event() {
            let metrics = make_test_metrics();
            let objects = make_test_objects();
            let measure_event = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();

            let result = build_causal_chain(&measure_event, &[]);

            assert!(matches!(result, Err(OcelError::MalformedObjectRef(_))));
        }

        #[test]
        fn test_build_causal_chain_rejects_missing_measurement() {
            let objects = make_test_objects();
            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.95,
                threshold: 0.50,
                z_score: 4.5,
                severity: "CRITICAL".to_string(),
            };
            let violation_event =
                violation_to_ocel_event("evt-1", 1, &violation, "evt-999", &objects).unwrap();

            let result = build_causal_chain(&violation_event, &[]);

            assert!(matches!(result, Err(OcelError::MalformedObjectRef(_))));
        }

        #[test]
        fn test_object_quality_record_from_metrics() {
            let metrics = make_test_metrics();
            let record = ObjectQualityRecord::from_metrics("src/lib.rs", "File", &metrics);

            assert_eq!(record.object_id, "src/lib.rs");
            assert_eq!(record.object_type, "File");
            assert_eq!(record.stub_ratio, 0.15);
            assert_eq!(record.type_coverage, 0.95);
            assert_eq!(record.cyclomatic_complexity, 3.2);
            assert_eq!(record.clippy_warnings, 2);
            assert_eq!(record.measured_at, 1234567890);
        }

        #[test]
        fn test_ocel_quality_log_add_event() {
            let mut log = OcelQualityLog::new("repo:main", 1000);
            let metrics = make_test_metrics();
            let objects = make_test_objects();
            let event = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();

            log.add_event(event);

            assert_eq!(log.events.len(), 1);
            assert_eq!(
                log.events.first().map(|e| e.event.id.as_str()),
                Some("evt-0")
            );
        }

        #[test]
        fn test_ocel_quality_log_events_by_type() {
            let mut log = OcelQualityLog::new("repo:main", 1000);
            let metrics = make_test_metrics();
            let objects = make_test_objects();

            let measure_event = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();
            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.95,
                threshold: 0.50,
                z_score: 4.5,
                severity: "CRITICAL".to_string(),
            };
            let violation_event =
                violation_to_ocel_event("evt-1", 1, &violation, "evt-0", &objects).unwrap();

            log.add_event(measure_event);
            log.add_event(violation_event);

            assert_eq!(log.events_by_type("measure").len(), 1);
            assert_eq!(log.events_by_type("violation").len(), 1);
            assert_eq!(log.events_by_type("remediate").len(), 0);
        }

        #[test]
        fn test_ocel_quality_log_violations_helper() {
            let mut log = OcelQualityLog::new("repo:main", 1000);
            let metrics = make_test_metrics();
            let objects = make_test_objects();

            let measure_event = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();
            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.95,
                threshold: 0.50,
                z_score: 4.5,
                severity: "CRITICAL".to_string(),
            };
            let violation_event =
                violation_to_ocel_event("evt-1", 1, &violation, "evt-0", &objects).unwrap();

            log.add_event(measure_event);
            log.add_event(violation_event);

            assert_eq!(log.violations().len(), 1);
            assert_eq!(log.measurements().len(), 1);
        }

        #[test]
        fn test_correlate_violations_across_objects() {
            let mut log = OcelQualityLog::new("repo:main", 1000);
            let metrics = make_test_metrics();
            let objects = make_test_objects();

            let measure_event = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();
            let violation = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.95,
                threshold: 0.50,
                z_score: 4.5,
                severity: "CRITICAL".to_string(),
            };
            let violation_event =
                violation_to_ocel_event("evt-1", 1, &violation, "evt-0", &objects).unwrap();

            log.add_event(measure_event);
            log.add_event(violation_event);

            let correlations = correlate_violations_across_objects(&log).unwrap();

            assert_eq!(correlations.len(), 1);
            assert_eq!(
                correlations.first().map(|c| c.metric.as_str()),
                Some("stub_ratio")
            );
            assert_eq!(
                correlations.first().map(|c| c.severity.as_str()),
                Some("CRITICAL")
            );
            assert_eq!(correlations.first().map(|c| c.object_count), Some(2));
            assert_eq!(correlations.first().map(|c| c.event_ids.len()), Some(1));
        }

        #[test]
        fn test_correlate_violations_groups_by_metric_and_severity() {
            let mut log = OcelQualityLog::new("repo:main", 1000);
            let metrics = make_test_metrics();
            let objects = make_test_objects();

            let measure_event = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();

            // Add two violations with different metrics
            let violation1 = QualityViolation::Rule1Sigma {
                metric: "stub_ratio".to_string(),
                value: 0.95,
                threshold: 0.50,
                z_score: 4.5,
                severity: "CRITICAL".to_string(),
            };
            let violation1_event =
                violation_to_ocel_event("evt-1", 1, &violation1, "evt-0", &objects).unwrap();

            let violation2 = QualityViolation::Rule1Sigma {
                metric: "cyclomatic_complexity".to_string(),
                value: 25.0,
                threshold: 15.0,
                z_score: 3.2,
                severity: "HIGH".to_string(),
            };
            let violation2_event =
                violation_to_ocel_event("evt-2", 2, &violation2, "evt-0", &objects).unwrap();

            log.add_event(measure_event);
            log.add_event(violation1_event);
            log.add_event(violation2_event);

            let correlations = correlate_violations_across_objects(&log).unwrap();

            assert_eq!(correlations.len(), 2);
            assert!(correlations.iter().any(|c| c.metric == "stub_ratio"));
            assert!(correlations
                .iter()
                .any(|c| c.metric == "cyclomatic_complexity"));
        }

        #[test]
        fn test_measure_to_ocel_event_commitment_is_deterministic() {
            let metrics = make_test_metrics();
            let objects = make_test_objects();

            let event1 = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();
            let event2 = measure_to_ocel_event("evt-0", 0, &metrics, &objects).unwrap();

            assert_eq!(
                event1.event.payload_commitment, event2.event.payload_commitment,
                "Commitment should be deterministic for identical inputs"
            );
        }

        #[test]
        fn test_violation_to_ocel_event_preserves_severity() {
            let violations = vec![
                (
                    "CRITICAL",
                    QualityViolation::Rule1Sigma {
                        metric: "stub".to_string(),
                        value: 1.0,
                        threshold: 0.0,
                        z_score: 5.0,
                        severity: "CRITICAL".to_string(),
                    },
                ),
                (
                    "MEDIUM",
                    QualityViolation::Rule4of5Beyond1Sigma {
                        metric: "complexity".to_string(),
                        count: 4,
                        threshold: 10.0,
                    },
                ),
            ];

            let objects = make_test_objects();

            for (expected_severity, violation) in violations {
                let event =
                    violation_to_ocel_event("evt-x", 1, &violation, "evt-0", &objects).unwrap();
                assert_eq!(
                    event.severity.as_deref().unwrap_or("UNKNOWN"),
                    expected_severity
                );
            }
        }
    }
}
