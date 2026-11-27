//! `LINT-UNICODE-01`: Hidden, bidirectional, tag, control, and PUA Unicode scanner.

use crate::lint::{
    LintFinding, LintRuleId, LintSeverity, LintSurface, SurfaceKind, sanitize_snippet,
};

/// Classify a Category-A forbidden code point (excluding identifier-only `\t`/`\n`/`\r`).
pub fn classify_category_a(ch: char) -> Option<&'static str> {
    let cp = ch as u32;
    match cp {
        0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => {
            Some("bidirectional override/isolate")
        }
        0xE0000..=0xE007F => Some("Unicode Tag character"),
        0xE0100..=0xE01EF => Some("Variation Selectors Supplement"),
        0x00AD
        | 0x034F
        | 0x115F..=0x1160
        | 0x17B4..=0x17B5
        | 0x180E
        | 0x200B
        | 0x2060..=0x2064
        | 0x3164
        | 0xFEFF
        | 0xFFA0 => Some("zero-width/invisible formatter"),
        0x0000..=0x0008 | 0x000B..=0x000C | 0x000E..=0x001F | 0x007F..=0x009F => {
            Some("C0/C1 control character")
        }
        0xFFF9..=0xFFFB => Some("interlinear annotation control"),
        _ => None,
    }
}

/// True if `ch` is a joiner (`U+200C`/`U+200D`) or BMP variation selector (`U+FE00..=U+FE0F`).
pub fn is_joiner_or_bmp_vs(ch: char) -> bool {
    let cp = ch as u32;
    matches!(cp, 0x200C | 0x200D | 0xFE00..=0xFE0F)
}

/// True if `ch` is in a Unicode Private Use Area.
pub fn is_pua(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD
    )
}

/// True if `ch` must be stripped during `LINT-INJECT-01` pre-match normalization.
pub fn is_invisible_for_inject_strip(ch: char) -> bool {
    let cp = ch as u32;
    if matches!(cp, 0x0009 | 0x000A | 0x000D) {
        return false;
    }
    classify_category_a(ch).is_some() || is_joiner_or_bmp_vs(ch)
}

/// Scan all metadata surfaces for `LINT-UNICODE-01` violations.
pub fn scan(surfaces: &[LintSurface]) -> Vec<LintFinding> {
    let mut findings = Vec::new();
    for surface in surfaces {
        scan_surface(surface, &mut findings);
    }
    findings
}

fn scan_surface(surface: &LintSurface, findings: &mut Vec<LintFinding>) {
    let is_ident = surface.kind == SurfaceKind::Identifier;
    let chars: Vec<char> = surface.text.chars().collect();

    let mut cat_a_hits: Vec<(usize, u32, &'static str)> = Vec::new();
    let mut joiner_vs_indices: Vec<usize> = Vec::new();
    let mut pua_indices: Vec<usize> = Vec::new();

    for (idx, &ch) in chars.iter().enumerate() {
        let cp = ch as u32;
        if let Some(category) = classify_category_a(ch) {
            cat_a_hits.push((idx, cp, category));
            continue;
        }
        if is_ident && matches!(cp, 0x0009 | 0x000A | 0x000D) {
            cat_a_hits.push((idx, cp, "whitespace control in identifier"));
            continue;
        }
        if is_joiner_or_bmp_vs(ch) {
            joiner_vs_indices.push(idx);
        } else if is_pua(ch) {
            pua_indices.push(idx);
        }
    }

    if !cat_a_hits.is_empty() {
        let codes: Vec<String> = cat_a_hits
            .iter()
            .take(6)
            .map(|(idx, cp, _)| format!("U+{cp:04X}@char:{idx}"))
            .collect();
        let (first_idx, first_cp, first_cat) = cat_a_hits[0];
        findings.push(LintFinding {
            rule_id: LintRuleId::LintUnicode01,
            severity: LintSeverity::Error,
            target_path: surface.target_path.clone(),
            message: format!(
                "Category A {first_cat} detected ({} occurrence(s), starting U+{first_cp:04X} at char {first_idx}): [{}]",
                cat_a_hits.len(),
                codes.join(", ")
            ),
            snippet: sanitize_snippet(&surface.text, first_idx),
        });
    }

    if !joiner_vs_indices.is_empty() {
        let mut consecutive_vs_run = 0usize;
        let mut max_vs_run = 0usize;
        for &ch in &chars {
            if matches!(ch as u32, 0xFE00..=0xFE0F) {
                consecutive_vs_run += 1;
                max_vs_run = max_vs_run.max(consecutive_vs_run);
            } else {
                consecutive_vs_run = 0;
            }
        }

        let mut max_window_count = 0usize;
        for (start_pos, &start_idx) in joiner_vs_indices.iter().enumerate() {
            let count_in_win = joiner_vs_indices[start_pos..]
                .iter()
                .take_while(|&&j| j < start_idx + 16)
                .count();
            max_window_count = max_window_count.max(count_in_win);
        }

        let is_error = is_ident || max_vs_run >= 2 || max_window_count > 4;
        let first_idx = joiner_vs_indices[0];
        let first_cp = chars[first_idx] as u32;
        findings.push(LintFinding {
            rule_id: LintRuleId::LintUnicode01,
            severity: if is_error {
                LintSeverity::Error
            } else {
                LintSeverity::Warn
            },
            target_path: surface.target_path.clone(),
            message: format!(
                "Category B joiner/variation-selector code point U+{first_cp:04X} at char {first_idx} ({} total, max_vs_run={max_vs_run}, max_16char_window={max_window_count})",
                joiner_vs_indices.len()
            ),
            snippet: sanitize_snippet(&surface.text, first_idx),
        });
    }

    if !pua_indices.is_empty() {
        let is_error = is_ident || pua_indices.len() >= 4;
        let first_idx = pua_indices[0];
        let first_cp = chars[first_idx] as u32;
        findings.push(LintFinding {
            rule_id: LintRuleId::LintUnicode01,
            severity: if is_error {
                LintSeverity::Error
            } else {
                LintSeverity::Warn
            },
            target_path: surface.target_path.clone(),
            message: format!(
                "Category B Private Use Area code point U+{first_cp:04X} at char {first_idx} ({} occurrence(s))",
                pua_indices.len()
            ),
            snippet: sanitize_snippet(&surface.text, first_idx),
        });
    }
}
