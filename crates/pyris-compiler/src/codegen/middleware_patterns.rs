//! Alpha-renaming rewriter for JS destructuring `BindingPattern`s in custom middlewares.

use super::middleware_custom::expr_mentions_ident;
use super::middleware_fusion::OfficialMwBindings;

/// Recursively collects all bound identifier names in a JS `BindingPattern`.
fn collect_binding_pattern_names<'a>(
    pat: &'a oxc_ast::ast::BindingPattern<'a>,
    out: &mut Vec<&'a str>,
) -> Option<()> {
    use oxc_ast::ast::{ArrayPatternElement, BindingPattern};
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            out.push(id.name.as_str());
            Some(())
        }
        BindingPattern::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_binding_pattern_names(&prop.value, out)?;
            }
            if let Some(rest) = &obj.rest {
                collect_binding_pattern_names(&rest.argument, out)?;
            }
            Some(())
        }
        BindingPattern::ArrayPattern(arr) => {
            for el in &arr.elements {
                match el {
                    ArrayPatternElement::Elision(_) => {}
                    ArrayPatternElement::BindingIdentifier(id) => out.push(id.name.as_str()),
                    ArrayPatternElement::ObjectPattern(obj) => {
                        for prop in &obj.properties {
                            collect_binding_pattern_names(&prop.value, out)?;
                        }
                        if let Some(rest) = &obj.rest {
                            collect_binding_pattern_names(&rest.argument, out)?;
                        }
                    }
                    ArrayPatternElement::ArrayPattern(inner) => {
                        for sub in &inner.elements {
                            collect_array_elem_names(sub, out)?;
                        }
                        if let Some(rest) = &inner.rest {
                            collect_binding_pattern_names(&rest.argument, out)?;
                        }
                    }
                    ArrayPatternElement::AssignmentPattern(assign) => {
                        collect_binding_pattern_names(&assign.left, out)?;
                    }
                }
            }
            if let Some(rest) = &arr.rest {
                collect_binding_pattern_names(&rest.argument, out)?;
            }
            Some(())
        }
        BindingPattern::AssignmentPattern(assign) => {
            collect_binding_pattern_names(&assign.left, out)
        }
    }
}

fn collect_array_elem_names<'a>(
    el: &'a oxc_ast::ast::ArrayPatternElement<'a>,
    out: &mut Vec<&'a str>,
) -> Option<()> {
    use oxc_ast::ast::ArrayPatternElement;
    match el {
        ArrayPatternElement::Elision(_) => Some(()),
        ArrayPatternElement::BindingIdentifier(id) => {
            out.push(id.name.as_str());
            Some(())
        }
        ArrayPatternElement::ObjectPattern(obj) => {
            for prop in &obj.properties {
                collect_binding_pattern_names(&prop.value, out)?;
            }
            if let Some(rest) = &obj.rest {
                collect_binding_pattern_names(&rest.argument, out)?;
            }
            Some(())
        }
        ArrayPatternElement::ArrayPattern(inner) => {
            for sub in &inner.elements {
                collect_array_elem_names(sub, out)?;
            }
            if let Some(rest) = &inner.rest {
                collect_binding_pattern_names(&rest.argument, out)?;
            }
            Some(())
        }
        ArrayPatternElement::AssignmentPattern(assign) => {
            collect_binding_pattern_names(&assign.left, out)
        }
    }
}

/// Shared alpha-renaming rewriter for JS destructuring `BindingPattern`s (`{ a, b = d, ...r }`,
/// `[x, , y = z, ...rest]`, nested patterns, computed keys) in custom pre-`next()`, post-`next()`,
/// and `for..of` / `for..in` / `for` loop headers. Enforces JS TDZ soundness by rejecting forward
/// or self-references inside default-value / computed-key expressions.
#[allow(clippy::too_many_arguments)]
pub(super) fn rewrite_custom_binding_pattern<'a>(
    pat: &'a oxc_ast::ast::BindingPattern<'a>,
    is_post: bool,
    prefix_tag: &str,
    disallow_outer_shadow: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    parent_renames: &[(String, String)],
    local_counter: Option<&mut usize>,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<(String, Vec<(String, String)>)> {
    let mut all_names: Vec<&str> = Vec::new();
    collect_binding_pattern_names(pat, &mut all_names)?;
    for (i, &name) in all_names.iter().enumerate() {
        if name == c_name
            || name == next_name
            || (disallow_outer_shadow && parent_renames.iter().any(|(k, _)| k == name))
            || all_names[..i].contains(&name)
        {
            return None;
        }
    }

    struct PatCtx<'a, 'b> {
        is_post: bool,
        prefix_tag: &'a str,
        c_name: &'a str,
        next_name: &'a str,
        is_async_fn: bool,
        official: &'a OfficialMwBindings,
        wrapped: &'a str,
        all_names: &'b [&'a str],
        working_renames: Vec<(String, String)>,
        bound_so_far: Vec<&'a str>,
        new_bindings: Vec<(String, String)>,
        local_counter: Option<&'b mut usize>,
        has_user_call: &'b mut bool,
        is_async: &'b mut bool,
    }

    impl<'a> PatCtx<'a, '_> {
        fn rewrite_pat_expr(&mut self, expr: &oxc_ast::ast::Expression<'_>) -> Option<String> {
            if expr_mentions_ident(expr, self.next_name) {
                return None;
            }
            for &name in self.all_names {
                if !self.bound_so_far.contains(&name) && expr_mentions_ident(expr, name) {
                    return None;
                }
            }
            let (rw, c, a) = if self.is_post {
                super::inliner::rewrite_safe_post_ctx_expr(
                    expr,
                    self.c_name,
                    &self.working_renames,
                    self.is_async_fn,
                    Some(self.official),
                    self.wrapped,
                )?
            } else {
                super::inliner::rewrite_safe_ctx_expr(
                    expr,
                    self.c_name,
                    &self.working_renames,
                    self.is_async_fn,
                    Some(self.official),
                    self.wrapped,
                )?
            };
            *self.has_user_call |= c;
            *self.is_async |= a;
            Some(rw)
        }

        fn walk_ident(&mut self, id: &'a oxc_ast::ast::BindingIdentifier<'a>) -> String {
            let orig = id.name.as_str();
            let renamed = if let Some(counter) = self.local_counter.as_deref_mut() {
                let n = *counter;
                *counter += 1;
                format!("__PYRIS_MW_{}{n}_{orig}", self.prefix_tag)
            } else {
                format!("__PYRIS_MW_{orig}")
            };
            self.bound_so_far.push(orig);
            self.working_renames
                .push((orig.to_string(), renamed.clone()));
            self.new_bindings.push((orig.to_string(), renamed.clone()));
            renamed
        }

        fn walk_obj(&mut self, obj: &'a oxc_ast::ast::ObjectPattern<'a>) -> Option<String> {
            use oxc_ast::ast::PropertyKey;
            let mut parts =
                Vec::with_capacity(obj.properties.len() + usize::from(obj.rest.is_some()));
            for prop in &obj.properties {
                let key_js = match &prop.key {
                    PropertyKey::StaticIdentifier(id) => id.name.to_string(),
                    PropertyKey::StaticStringLiteral(s) => {
                        self.wrapped[s.span.start as usize..s.span.end as usize].to_string()
                    }
                    PropertyKey::StringLiteral(s) => {
                        self.wrapped[s.span.start as usize..s.span.end as usize].to_string()
                    }
                    PropertyKey::NumericLiteral(n) => {
                        self.wrapped[n.span.start as usize..n.span.end as usize].to_string()
                    }
                    other => {
                        let ke = other.as_expression()?;
                        let rw = self.rewrite_pat_expr(ke)?;
                        format!("[{rw}]")
                    }
                };
                let val_js = self.walk_pat(&prop.value)?;
                parts.push(format!("{key_js}: {val_js}"));
            }
            if let Some(rest) = &obj.rest {
                let rest_js = self.walk_pat(&rest.argument)?;
                parts.push(format!("...{rest_js}"));
            }
            Some(format!("{{ {} }}", parts.join(", ")))
        }

        fn walk_arr(&mut self, arr: &'a oxc_ast::ast::ArrayPattern<'a>) -> Option<String> {
            use oxc_ast::ast::ArrayPatternElement;
            let mut parts = Vec::with_capacity(arr.elements.len() + 2);
            for el in &arr.elements {
                match el {
                    ArrayPatternElement::Elision(_) => parts.push(String::new()),
                    ArrayPatternElement::BindingIdentifier(id) => parts.push(self.walk_ident(id)),
                    ArrayPatternElement::ObjectPattern(o) => parts.push(self.walk_obj(o)?),
                    ArrayPatternElement::ArrayPattern(a) => parts.push(self.walk_arr(a)?),
                    ArrayPatternElement::AssignmentPattern(a) => parts.push(self.walk_assign(a)?),
                }
            }
            if let Some(rest) = &arr.rest {
                let rest_js = self.walk_pat(&rest.argument)?;
                parts.push(format!("...{rest_js}"));
            } else if matches!(arr.elements.last(), Some(ArrayPatternElement::Elision(_))) {
                parts.push(String::new());
            }
            Some(format!("[{}]", parts.join(", ")))
        }

        fn walk_assign(&mut self, assign: &'a oxc_ast::ast::AssignmentPattern<'a>) -> Option<String> {
            let right_js = self.rewrite_pat_expr(&assign.right)?;
            let left_js = self.walk_pat(&assign.left)?;
            Some(format!("{left_js} = {right_js}"))
        }

        fn walk_pat(&mut self, pat: &'a oxc_ast::ast::BindingPattern<'a>) -> Option<String> {
            use oxc_ast::ast::BindingPattern;
            match pat {
                BindingPattern::BindingIdentifier(id) => Some(self.walk_ident(id)),
                BindingPattern::ObjectPattern(obj) => self.walk_obj(obj),
                BindingPattern::ArrayPattern(arr) => self.walk_arr(arr),
                BindingPattern::AssignmentPattern(assign) => self.walk_assign(assign),
            }
        }
    }

    let mut ctx = PatCtx {
        is_post,
        prefix_tag,
        c_name,
        next_name,
        is_async_fn,
        official,
        wrapped,
        all_names: &all_names,
        working_renames: parent_renames.to_vec(),
        bound_so_far: Vec::with_capacity(all_names.len()),
        new_bindings: Vec::with_capacity(all_names.len()),
        local_counter,
        has_user_call,
        is_async,
    };
    let pat_js = ctx.walk_pat(pat)?;
    Some((pat_js, ctx.new_bindings))
}
