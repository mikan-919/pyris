//! JSX/HTML inlined body optimizations: `__pyris_hmap` loop unrolling and CSE hoisting.

use std::collections::BTreeMap;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

/// Round 10: Inline top-level `__pyris_hmap(...)` calls into zero-closure `for` loops
/// and hoist repeated `__pyris_hesc_dec(__sN)` / inline-decoded param expressions via CSE.
pub(super) fn optimize_inlined_body(body_expr: &mut String, preamble: &mut Vec<String>) {
    // Pass A: Inline unconditional `__pyris_hmap(ARR, (p0[, p1]) => BODY)` in `+`-concat chains
    if body_expr.contains("__pyris_hmap(") {
        inline_top_level_hmap_loops(body_expr, preamble);
    }

    // Pass B: CSE hoist repeated `__pyris_hesc_dec(__sN)` (2+ occurrences)
    if body_expr.contains("__pyris_hesc_dec(__s") {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let bytes = body_expr.as_bytes();
        let needle = b"__pyris_hesc_dec(__s";
        let mut pos = 0;
        while let Some(rel) = body_expr[pos..].find("__pyris_hesc_dec(__s") {
            let start = pos + rel;
            let num_start = start + needle.len();
            let mut end = num_start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > num_start && end < bytes.len() && bytes[end] == b')' {
                let var_num = &body_expr[num_start..end];
                *counts.entry(var_num.to_string()).or_insert(0) += 1;
                pos = end + 1;
            } else {
                pos = start + needle.len();
            }
        }
        for (var_num, cnt) in counts {
            if cnt >= 2 {
                let call = format!("__pyris_hesc_dec(__s{var_num})");
                let hoisted = format!("__hd{var_num}");
                preamble.push(format!("const {hoisted} = {call};"));
                *body_expr = body_expr.replace(&call, &hoisted);
            }
        }
    }

    // Pass C: CSE hoist repeated `(__sN.indexOf("%") === -1 ? __sN : __pyris_decode(__sN))` (2+ occurrences)
    if body_expr.contains(".indexOf(\"%\") === -1 ? __s") {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let bytes = body_expr.as_bytes();
        let mut pos = 0;
        while let Some(rel) = body_expr[pos..].find("(__s") {
            let start = pos + rel;
            let num_start = start + 4;
            let mut end = num_start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > num_start {
                let var_num = &body_expr[num_start..end];
                let full = format!(
                    "(__s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num}))"
                );
                if body_expr[start..].starts_with(&full) {
                    *counts.entry(var_num.to_string()).or_insert(0) += 1;
                    pos = start + full.len();
                    continue;
                }
            }
            pos = start + 4;
        }
        for (var_num, cnt) in counts {
            if cnt >= 2 {
                let full = format!(
                    "(__s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num}))"
                );
                let hoisted = format!("__dp{var_num}");
                preamble.push(format!(
                    "const {hoisted} = __s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num});"
                ));
                *body_expr = body_expr.replace(&full, &hoisted);
            }
        }
    }
}

fn inline_top_level_hmap_loops(body_expr: &mut String, preamble: &mut Vec<String>) {
    use oxc_ast::ast::{ArrowFunctionBody, BinaryOperator, BindingPattern, Expression, Statement};
    use oxc_span::GetSpan;

    let wrapped = format!("({body_expr});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return;
    };

    fn collect_hmap_in_add<'a>(
        expr: &'a Expression<'a>,
        wrapped: &str,
        out: &mut Vec<(usize, usize, String, Vec<String>, String, Option<(String, String)>)>,
    ) {
        match expr {
            Expression::ParenthesizedExpression(p) => collect_hmap_in_add(&p.expression, wrapped, out),
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                collect_hmap_in_add(&b.left, wrapped, out);
                collect_hmap_in_add(&b.right, wrapped, out);
            }
            Expression::CallExpression(call) => {
                if !matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "__pyris_hmap")
                    || call.arguments.len() != 2
                {
                    return;
                }
                let Some(arr_expr) = call.arguments[0].as_expression() else {
                    return;
                };
                let Some(cb_expr) = call.arguments[1].as_expression() else {
                    return;
                };
                let mut cb = cb_expr;
                while let Expression::ParenthesizedExpression(p) = cb {
                    cb = &p.expression;
                }
                let Expression::ArrowFunctionExpression(arrow) = cb else {
                    return;
                };
                if arrow.r#async || arrow.params.rest.is_some() || arrow.params.items.len() > 2 {
                    return;
                }
                let mut pnames = Vec::with_capacity(arrow.params.items.len());
                for item in &arrow.params.items {
                    let BindingPattern::BindingIdentifier(id) = &item.pattern else {
                        return;
                    };
                    pnames.push(id.name.as_str().to_string());
                }
                let body_node = match &arrow.body {
                    ArrowFunctionBody::FunctionBody(fb) => {
                        if fb.statements.len() != 1 {
                            return;
                        }
                        let Statement::ReturnStatement(r) = &fb.statements[0] else {
                            return;
                        };
                        let Some(arg) = r.argument.as_ref() else {
                            return;
                        };
                        arg
                    }
                    other => {
                        let Some(e) = other.as_expression() else {
                            return;
                        };
                        e
                    }
                };
                let cspan = call.span();
                let aspan = arr_expr.span();
                let mut unwrapped_body = body_node;
                while let Expression::ParenthesizedExpression(p) = unwrapped_body {
                    unwrapped_body = &p.expression;
                }
                let guarded = if let Expression::ConditionalExpression(cond) = unwrapped_body {
                    let mut alt = &cond.alternate;
                    while let Expression::ParenthesizedExpression(p) = alt {
                        alt = &p.expression;
                    }
                    if matches!(alt, Expression::StringLiteral(s) if s.value.as_str() == Some("")) {
                        let mut test = &cond.test;
                        while let Expression::ParenthesizedExpression(p) = test {
                            test = &p.expression;
                        }
                        let mut cons = &cond.consequent;
                        while let Expression::ParenthesizedExpression(p) = cons {
                            cons = &p.expression;
                        }
                        let tspan = test.span();
                        let kspan = cons.span();
                        Some((
                            wrapped[tspan.start as usize..tspan.end as usize].to_string(),
                            wrapped[kspan.start as usize..kspan.end as usize].to_string(),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                let bspan = body_node.span();
                out.push((
                    cspan.start as usize,
                    cspan.end as usize,
                    wrapped[aspan.start as usize..aspan.end as usize].to_string(),
                    pnames,
                    wrapped[bspan.start as usize..bspan.end as usize].to_string(),
                    guarded,
                ));
            }
            _ => {}
        }
    }

    let mut found = Vec::new();
    collect_hmap_in_add(&stmt.expression, &wrapped, &mut found);
    if found.is_empty() {
        return;
    }

    found.sort_by_key(|f| f.0);
    let mut new_expr = String::with_capacity(body_expr.len());
    let mut cursor = 1usize; // skip leading '(' in `wrapped`
    let end_limit = wrapped.len() - 2; // exclude trailing `);`
    for (idx, (start, end, arr_src, pnames, loop_body, guarded)) in found.into_iter().enumerate() {
        if start < cursor || end > end_limit {
            return;
        }
        let m_var = format!("__m{idx}");
        let i_var = format!("__i{idx}");
        let a_var = format!("__a{idx}");
        let n_var = format!("__n{idx}");
        let bind_stmt = match pnames.len() {
            0 => String::new(),
            1 => format!("const {} = {a_var}[{i_var}]; ", pnames[0]),
            _ => format!("const {} = {a_var}[{i_var}], {} = {i_var}; ", pnames[0], pnames[1]),
        };
        // Round 11: Fuse a leading static string literal `"<ul ...>" + (__pyris_hmap(...))`
        // directly into `let __m0 = "<ul ...>";` to eliminate an extra rope concatenation.
        let seg = &wrapped[cursor..start];
        let mut init_val = "\"\"".to_string();
        let mut fused_prefix = false;
        if idx == 0 {
            let trimmed = seg.trim();
            if let Some(lit_part) = trimmed.strip_suffix("+ (").or_else(|| trimmed.strip_suffix('+'))
            {
                let lit_trim = lit_part.trim();
                if lit_trim.starts_with('"')
                    && lit_trim.ends_with('"')
                    && lit_trim.len() >= 2
                    && {
                        let b = lit_trim.as_bytes();
                        let mut i = 1;
                        let mut ok = true;
                        while i < b.len() - 1 {
                            if b[i] == b'\\' {
                                i += 2;
                                continue;
                            }
                            if b[i] == b'"' {
                                ok = false;
                                break;
                            }
                            i += 1;
                        }
                        ok
                    }
                {
                    // Also check if `(` was opened before `__pyris_hmap` and closed right after
                    let had_open_paren = trimmed.ends_with("+ (");
                    if !had_open_paren || wrapped[end..end_limit].starts_with(')') {
                        init_val = lit_trim.to_string();
                        fused_prefix = true;
                        new_expr.push_str(&m_var);
                        cursor = if had_open_paren { end + 1 } else { end };
                    }
                }
            }
        }
        let append_stmt = if let Some((cond_src, cons_src)) = guarded {
            format!("if ({cond_src}) {m_var} += {cons_src};")
        } else {
            format!("{m_var} += {loop_body};")
        };
        preamble.push(format!(
            "let {m_var} = {init_val}; for (let {i_var} = 0, {a_var} = {arr_src}, {n_var} = {a_var}.length; {i_var} < {n_var}; {i_var}++) {{ {bind_stmt}{append_stmt} }}"
        ));
        if !fused_prefix {
            if let Some(before_paren) = seg.strip_suffix('(') {
                if wrapped[end..end_limit].starts_with(')') {
                    new_expr.push_str(before_paren);
                    new_expr.push_str(&m_var);
                    cursor = end + 1;
                    continue;
                }
            }
            new_expr.push_str(seg);
            new_expr.push_str(&m_var);
            cursor = end;
        }
    }
    new_expr.push_str(&wrapped[cursor..end_limit]);
    *body_expr = new_expr;
}

#[cfg(test)]
mod tests {
    use super::optimize_inlined_body;

    #[test]
    fn optimize_inlined_body_handles_truncated_hesc_and_multi_stmt_hmap_safely() {
        let mut truncated = String::from("__pyris_hesc_dec(__s0");
        let mut preamble = Vec::new();
        optimize_inlined_body(&mut truncated, &mut preamble);
        assert_eq!(truncated, "__pyris_hesc_dec(__s0");
        assert!(preamble.is_empty());

        let mut multi_stmt = String::from("__pyris_hmap(a, (x) => x)); __pyris_hmap(b, (y) => y");
        let orig = multi_stmt.clone();
        optimize_inlined_body(&mut multi_stmt, &mut preamble);
        assert_eq!(multi_stmt, orig);
        assert!(preamble.is_empty());
    }
}
