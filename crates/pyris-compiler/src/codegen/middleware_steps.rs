//! Pre-`next()` and post-`next()` custom middleware step IR (`CustomMwStep` / `CustomPostStep`).

#[derive(Clone)]
pub(super) enum CustomMwStep {
    /// `const __PYRIS_MW_<name> = <expr>;` (alpha-renamed per middleware at emit time)
    LocalConst { ident: String, expr: String },
    /// Destructuring `const`/`let` declaration (`const { a } = expr;` / `let [x, y] = expr;`)
    DestructDecl {
        is_const: bool,
        pattern_js: String,
        expr: String,
        idents: Vec<String>,
    },
    /// Standalone expression statement (e.g. `await recordAudit(...)` or `executionCtx.waitUntil(...)`)
    Stmt(String),
    /// `c.set(key, expr)` -> promoted to `const __pyris_var_N = <expr>;`
    SetVar { key: String, expr: String },
    /// `if (<cond>) return/throw <res>` -> short-circuits with outer post-headers + pre-headers
    Guard {
        cond: String,
        res: super::inliner::InlineResponse,
        is_throw: bool,
    },
    /// Conditional pre-`next()` block (`if (<cond>) { ... } else { ... }`) with hoisted `SetVar`
    /// bindings (`(key, var_name, outer_init_expr)`) resolved during middleware chain preparation.
    If {
        cond: String,
        then_steps: Vec<CustomMwStep>,
        else_steps: Vec<CustomMwStep>,
        hoisted_vars: Vec<(String, String, Option<String>)>,
    },
    /// Pre-`next()` `try { ... } [catch [(param)] { ... }] [finally { ... }]` block with hoisted
    /// `SetVar` bindings resolved during middleware chain preparation.
    Try {
        try_steps: Vec<CustomMwStep>,
        catch_clause: Option<(Option<String>, Vec<CustomMwStep>)>,
        finally_steps: Vec<CustomMwStep>,
        hoisted_vars: Vec<(String, String, Option<String>)>,
    },
    /// Pre-`next()` `switch (<discriminant>) { case <test>: ... [break;] default: ... }` block
    /// with hoisted `SetVar` bindings resolved during middleware chain preparation.
    Switch {
        discriminant: String,
        /// `(test_expr_opt, steps, ends_with_break)` — `None` = `default:`
        cases: Vec<(Option<String>, Vec<CustomMwStep>, bool)>,
        hoisted_vars: Vec<(String, String, Option<String>)>,
    },
    /// Pre-`next()` loop (`for`, `for..of`, `for..in`, `while`, `do..while`) with hoisted `SetVar`
    /// bindings resolved during middleware chain preparation.
    Loop {
        header_prefix: String,
        body_steps: Vec<CustomMwStep>,
        footer_suffix: String,
        hoisted_vars: Vec<(String, String, Option<String>)>,
    },
}

impl CustomMwStep {
    pub(super) fn has_guard(&self, throw_only: bool) -> bool {
        match self {
            Self::Guard { is_throw, .. } => !throw_only || *is_throw,
            Self::If {
                then_steps,
                else_steps,
                ..
            } => then_steps
                .iter()
                .chain(else_steps.iter())
                .any(|s| s.has_guard(throw_only)),
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                try_steps.iter().any(|s| s.has_guard(throw_only))
                    || catch_clause
                        .as_ref()
                        .is_some_and(|(_, cs)| cs.iter().any(|s| s.has_guard(throw_only)))
                    || finally_steps.iter().any(|s| s.has_guard(throw_only))
            }
            Self::Switch { cases, .. } => cases
                .iter()
                .any(|(_, cs, _)| cs.iter().any(|s| s.has_guard(throw_only))),
            Self::Loop { body_steps, .. } => body_steps.iter().any(|s| s.has_guard(throw_only)),
            _ => false,
        }
    }

    pub(super) fn has_throw_guard(&self) -> bool {
        self.has_guard(true)
    }

    pub(super) fn push_all_exprs(&self, buf: &mut String) {
        match self {
            Self::LocalConst { expr, .. } | Self::SetVar { expr, .. } | Self::Stmt(expr) => {
                buf.push(' ');
                buf.push_str(expr);
            }
            Self::DestructDecl {
                pattern_js, expr, ..
            } => {
                buf.push(' ');
                buf.push_str(pattern_js);
                buf.push(' ');
                buf.push_str(expr);
            }
            Self::Guard { cond, res, .. } => {
                buf.push(' ');
                buf.push_str(cond);
                buf.push(' ');
                buf.push_str(&res.body_expr);
            }
            Self::If {
                cond,
                then_steps,
                else_steps,
                ..
            } => {
                buf.push(' ');
                buf.push_str(cond);
                for s in then_steps.iter().chain(else_steps.iter()) {
                    s.push_all_exprs(buf);
                }
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                for s in try_steps {
                    s.push_all_exprs(buf);
                }
                if let Some((_, csteps)) = catch_clause {
                    for s in csteps {
                        s.push_all_exprs(buf);
                    }
                }
                for s in finally_steps {
                    s.push_all_exprs(buf);
                }
            }
            Self::Switch {
                discriminant,
                cases,
                ..
            } => {
                buf.push(' ');
                buf.push_str(discriminant);
                for (test_opt, csteps, _) in cases {
                    if let Some(t) = test_opt {
                        buf.push(' ');
                        buf.push_str(t);
                    }
                    for s in csteps {
                        s.push_all_exprs(buf);
                    }
                }
            }
            Self::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
                ..
            } => {
                buf.push(' ');
                buf.push_str(header_prefix);
                for s in body_steps {
                    s.push_all_exprs(buf);
                }
                if !footer_suffix.is_empty() {
                    buf.push(' ');
                    buf.push_str(footer_suffix);
                }
            }
        }
    }

    pub(super) fn collect_set_var_keys(&self, out: &mut Vec<String>) {
        match self {
            Self::SetVar { key, .. } => {
                if !out.iter().any(|k| k == key) {
                    out.push(key.clone());
                }
            }
            Self::If {
                then_steps,
                else_steps,
                ..
            } => {
                for s in then_steps.iter().chain(else_steps.iter()) {
                    s.collect_set_var_keys(out);
                }
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                for s in try_steps {
                    s.collect_set_var_keys(out);
                }
                if let Some((_, csteps)) = catch_clause {
                    for s in csteps {
                        s.collect_set_var_keys(out);
                    }
                }
                for s in finally_steps {
                    s.collect_set_var_keys(out);
                }
            }
            Self::Switch { cases, .. } => {
                for (_, csteps, _) in cases {
                    for s in csteps {
                        s.collect_set_var_keys(out);
                    }
                }
            }
            Self::Loop { body_steps, .. } => {
                for s in body_steps {
                    s.collect_set_var_keys(out);
                }
            }
            _ => {}
        }
    }

    pub(super) fn has_var_placeholders(&self, check_setvar_get: bool) -> bool {
        let has_param_ph = |s: &str| {
            s.contains("__PYRIS_MW_PARAM_")
                || s.contains("__PYRIS_MW_ALL_PARAMS__")
                || super::inliner_placeholder::contains_unresolved_mw_route_placeholder(s)
        };
        let has_any_ph = |s: &str| s.contains("__PYRIS_MW_GET_") || has_param_ph(s);
        match self {
            Self::LocalConst { expr, .. } | Self::Stmt(expr) => has_any_ph(expr),
            Self::DestructDecl {
                pattern_js, expr, ..
            } => has_any_ph(pattern_js) || has_any_ph(expr),
            Self::SetVar { expr, .. } => {
                if check_setvar_get {
                    has_any_ph(expr)
                } else {
                    has_param_ph(expr)
                }
            }
            Self::Guard { cond, res, .. } => {
                has_any_ph(cond)
                    || super::inliner::inline_response_contains_token(res, "__PYRIS_MW_GET_")
                    || super::inliner::inline_response_contains_token(res, "__PYRIS_MW_PARAM_")
                    || super::inliner::inline_response_contains_token(
                        res,
                        "__PYRIS_MW_ALL_PARAMS__",
                    )
                    || super::inliner_placeholder::inline_response_has_unresolved_mw_route_placeholder(res)
            }
            Self::If {
                cond,
                then_steps,
                else_steps,
                ..
            } => {
                has_any_ph(cond)
                    || then_steps
                        .iter()
                        .chain(else_steps.iter())
                        .any(|s| s.has_var_placeholders(true))
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                try_steps.iter().any(|s| s.has_var_placeholders(true))
                    || catch_clause
                        .as_ref()
                        .is_some_and(|(_, cs)| cs.iter().any(|s| s.has_var_placeholders(true)))
                    || finally_steps.iter().any(|s| s.has_var_placeholders(true))
            }
            Self::Switch {
                discriminant,
                cases,
                ..
            } => {
                has_any_ph(discriminant)
                    || cases.iter().any(|(test_opt, csteps, _)| {
                        test_opt.as_deref().is_some_and(has_any_ph)
                            || csteps.iter().any(|s| s.has_var_placeholders(true))
                    })
            }
            Self::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
                ..
            } => {
                has_any_ph(header_prefix)
                    || has_any_ph(footer_suffix)
                    || body_steps.iter().any(|s| s.has_var_placeholders(true))
            }
        }
    }

    pub(super) fn has_unresolved_route_placeholders(&self) -> bool {
        use super::inliner_placeholder::{
            contains_unresolved_mw_route_placeholder as has_rp,
            inline_response_has_unresolved_mw_route_placeholder as res_has_rp,
        };
        match self {
            Self::LocalConst { expr, .. } | Self::Stmt(expr) | Self::SetVar { expr, .. } => {
                has_rp(expr)
            }
            Self::DestructDecl {
                pattern_js, expr, ..
            } => has_rp(pattern_js) || has_rp(expr),
            Self::Guard { cond, res, .. } => has_rp(cond) || res_has_rp(res),
            Self::If {
                cond,
                then_steps,
                else_steps,
                ..
            } => {
                has_rp(cond)
                    || then_steps
                        .iter()
                        .chain(else_steps.iter())
                        .any(Self::has_unresolved_route_placeholders)
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                try_steps.iter().any(Self::has_unresolved_route_placeholders)
                    || catch_clause.as_ref().is_some_and(|(_, cs)| {
                        cs.iter().any(Self::has_unresolved_route_placeholders)
                    })
                    || finally_steps
                        .iter()
                        .any(Self::has_unresolved_route_placeholders)
            }
            Self::Switch {
                discriminant,
                cases,
                ..
            } => {
                has_rp(discriminant)
                    || cases.iter().any(|(test_opt, csteps, _)| {
                        test_opt.as_deref().is_some_and(has_rp)
                            || csteps.iter().any(Self::has_unresolved_route_placeholders)
                    })
            }
            Self::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
                ..
            } => {
                has_rp(header_prefix)
                    || has_rp(footer_suffix)
                    || body_steps
                        .iter()
                        .any(Self::has_unresolved_route_placeholders)
            }
        }
    }

    pub(super) fn resolve_placeholders(
        &mut self,
        promoted_vars: &[(String, String)],
        params: &[crate::trie::TrieParam],
    ) {
        use super::inliner::{
            resolve_mw_var_placeholders, resolve_mw_var_placeholders_in_response,
        };
        match self {
            Self::LocalConst { expr, .. } | Self::SetVar { expr, .. } | Self::Stmt(expr) => {
                *expr = resolve_mw_var_placeholders(expr, promoted_vars, params);
            }
            Self::DestructDecl {
                pattern_js, expr, ..
            } => {
                *pattern_js = resolve_mw_var_placeholders(pattern_js, promoted_vars, params);
                *expr = resolve_mw_var_placeholders(expr, promoted_vars, params);
            }
            Self::Guard { cond, res, .. } => {
                *cond = resolve_mw_var_placeholders(cond, promoted_vars, params);
                resolve_mw_var_placeholders_in_response(res, promoted_vars, params);
            }
            Self::If {
                cond,
                then_steps,
                else_steps,
                ..
            } => {
                *cond = resolve_mw_var_placeholders(cond, promoted_vars, params);
                for s in then_steps.iter_mut().chain(else_steps.iter_mut()) {
                    s.resolve_placeholders(promoted_vars, params);
                }
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                for s in try_steps {
                    s.resolve_placeholders(promoted_vars, params);
                }
                if let Some((_, csteps)) = catch_clause {
                    for s in csteps {
                        s.resolve_placeholders(promoted_vars, params);
                    }
                }
                for s in finally_steps {
                    s.resolve_placeholders(promoted_vars, params);
                }
            }
            Self::Switch {
                discriminant,
                cases,
                ..
            } => {
                *discriminant = resolve_mw_var_placeholders(discriminant, promoted_vars, params);
                for (test_opt, csteps, _) in cases {
                    if let Some(t) = test_opt {
                        *t = resolve_mw_var_placeholders(t, promoted_vars, params);
                    }
                    for s in csteps {
                        s.resolve_placeholders(promoted_vars, params);
                    }
                }
            }
            Self::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
                ..
            } => {
                *header_prefix = resolve_mw_var_placeholders(header_prefix, promoted_vars, params);
                *footer_suffix = resolve_mw_var_placeholders(footer_suffix, promoted_vars, params);
                for s in body_steps {
                    s.resolve_placeholders(promoted_vars, params);
                }
            }
        }
    }

    pub(super) fn all_guards_simple(&self) -> bool {
        match self {
            Self::Guard { res, .. } => res.preamble.is_empty() && res.steps.is_empty(),
            Self::If {
                then_steps,
                else_steps,
                ..
            } => then_steps
                .iter()
                .chain(else_steps.iter())
                .all(Self::all_guards_simple),
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                try_steps.iter().all(Self::all_guards_simple)
                    && catch_clause
                        .as_ref()
                        .is_none_or(|(_, cs)| cs.iter().all(Self::all_guards_simple))
                    && finally_steps.iter().all(Self::all_guards_simple)
            }
            Self::Switch { cases, .. } => cases
                .iter()
                .all(|(_, cs, _)| cs.iter().all(Self::all_guards_simple)),
            Self::Loop { body_steps, .. } => body_steps.iter().all(Self::all_guards_simple),
            _ => true,
        }
    }

    pub(super) fn check_guard_consts(
        &self,
        mw_idx: usize,
        needs_json_const: &mut bool,
        needs_html_const: &mut bool,
    ) {
        match self {
            Self::Guard { res, .. } => {
                if mw_idx == 0 && res.status == 200 && res.extra_headers.is_empty() {
                    match res.kind {
                        super::inliner::InlineKind::Json => *needs_json_const = true,
                        super::inliner::InlineKind::Html => *needs_html_const = true,
                        _ => {}
                    }
                }
            }
            Self::If {
                then_steps,
                else_steps,
                ..
            } => {
                for s in then_steps.iter().chain(else_steps.iter()) {
                    s.check_guard_consts(mw_idx, needs_json_const, needs_html_const);
                }
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                for s in try_steps {
                    s.check_guard_consts(mw_idx, needs_json_const, needs_html_const);
                }
                if let Some((_, csteps)) = catch_clause {
                    for s in csteps {
                        s.check_guard_consts(mw_idx, needs_json_const, needs_html_const);
                    }
                }
                for s in finally_steps {
                    s.check_guard_consts(mw_idx, needs_json_const, needs_html_const);
                }
            }
            Self::Switch { cases, .. } => {
                for (_, csteps, _) in cases {
                    for s in csteps {
                        s.check_guard_consts(mw_idx, needs_json_const, needs_html_const);
                    }
                }
            }
            Self::Loop { body_steps, .. } => {
                for s in body_steps {
                    s.check_guard_consts(mw_idx, needs_json_const, needs_html_const);
                }
            }
            _ => {}
        }
    }

    pub(super) fn check_404_guard_helpers(
        &self,
        needs_jstr: &mut bool,
        needs_jnum: &mut bool,
        needs_jkv: &mut bool,
    ) {
        match self {
            Self::Guard { res, .. } => {
                if res.body_expr.contains("__pyris_jstr(") {
                    *needs_jstr = true;
                }
                if res.body_expr.contains("__pyris_jnum(") {
                    *needs_jnum = true;
                }
                if res.body_expr.contains("__pyris_jkv(") {
                    *needs_jkv = true;
                    *needs_jstr = true;
                }
            }
            Self::If {
                then_steps,
                else_steps,
                ..
            } => {
                for s in then_steps.iter().chain(else_steps.iter()) {
                    s.check_404_guard_helpers(needs_jstr, needs_jnum, needs_jkv);
                }
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
                ..
            } => {
                for s in try_steps {
                    s.check_404_guard_helpers(needs_jstr, needs_jnum, needs_jkv);
                }
                if let Some((_, csteps)) = catch_clause {
                    for s in csteps {
                        s.check_404_guard_helpers(needs_jstr, needs_jnum, needs_jkv);
                    }
                }
                for s in finally_steps {
                    s.check_404_guard_helpers(needs_jstr, needs_jnum, needs_jkv);
                }
            }
            Self::Switch { cases, .. } => {
                for (_, csteps, _) in cases {
                    for s in csteps {
                        s.check_404_guard_helpers(needs_jstr, needs_jnum, needs_jkv);
                    }
                }
            }
            Self::Loop { body_steps, .. } => {
                for s in body_steps {
                    s.check_404_guard_helpers(needs_jstr, needs_jnum, needs_jkv);
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone)]
pub(super) enum CustomPostStep {
    /// `const __PYRIS_MW_<name> = <expr>;` after `await next()`
    LocalConst { ident: String, expr: String },
    /// `c.header(key_expr, val_expr, { append }?)` after `await next()`
    SetHeader {
        key_expr: String,
        val_expr: String,
        append: bool,
    },
    /// Standalone sync/async expression statement after `await next()`
    Stmt(String),
    /// `if (<cond>) { ... } else { ... }` after `await next()`
    If {
        cond: String,
        then_steps: Vec<CustomPostStep>,
        else_steps: Vec<CustomPostStep>,
    },
    /// `try { ... } [catch [(param)] { ... }] [finally { ... }]` after `await next()`
    Try {
        try_steps: Vec<CustomPostStep>,
        /// `None` = no `catch`; `Some((None, steps))` = bare `catch {}`;
        /// `Some((Some(ident), steps))` = `catch (ident) {}` (alpha-renamed with `__PYRIS_MW_`)
        catch_clause: Option<(Option<String>, Vec<CustomPostStep>)>,
        finally_steps: Vec<CustomPostStep>,
    },
    /// `switch (<discriminant>) { case <test>: ... [break;] default: ... }` after `await next()`
    Switch {
        discriminant: String,
        cases: Vec<(Option<String>, Vec<CustomPostStep>, bool)>,
    },
    /// Loop (`for`, `for..of`, `for..in`, `while`, `do..while`) after `await next()`
    Loop {
        header_prefix: String,
        body_steps: Vec<CustomPostStep>,
        footer_suffix: String,
    },
}

impl CustomPostStep {
    pub(super) fn push_all_exprs(&self, buf: &mut String) {
        match self {
            Self::LocalConst { expr, .. } | Self::Stmt(expr) => {
                buf.push(' ');
                buf.push_str(expr);
            }
            Self::SetHeader {
                key_expr, val_expr, ..
            } => {
                buf.push(' ');
                buf.push_str(key_expr);
                buf.push(' ');
                buf.push_str(val_expr);
            }
            Self::If {
                cond,
                then_steps,
                else_steps,
            } => {
                buf.push(' ');
                buf.push_str(cond);
                for s in then_steps {
                    s.push_all_exprs(buf);
                }
                for s in else_steps {
                    s.push_all_exprs(buf);
                }
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
            } => {
                for s in try_steps {
                    s.push_all_exprs(buf);
                }
                if let Some((_, csteps)) = catch_clause {
                    for s in csteps {
                        s.push_all_exprs(buf);
                    }
                }
                for s in finally_steps {
                    s.push_all_exprs(buf);
                }
            }
            Self::Switch {
                discriminant,
                cases,
            } => {
                buf.push(' ');
                buf.push_str(discriminant);
                for (test_opt, csteps, _) in cases {
                    if let Some(t) = test_opt {
                        buf.push(' ');
                        buf.push_str(t);
                    }
                    for s in csteps {
                        s.push_all_exprs(buf);
                    }
                }
            }
            Self::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
            } => {
                buf.push(' ');
                buf.push_str(header_prefix);
                for s in body_steps {
                    s.push_all_exprs(buf);
                }
                if !footer_suffix.is_empty() {
                    buf.push(' ');
                    buf.push_str(footer_suffix);
                }
            }
        }
    }

    pub(super) fn has_unresolved_route_placeholders(&self) -> bool {
        use super::inliner_placeholder::contains_unresolved_mw_route_placeholder as has_rp;
        match self {
            Self::LocalConst { expr, .. } | Self::Stmt(expr) => has_rp(expr),
            Self::SetHeader {
                key_expr, val_expr, ..
            } => has_rp(key_expr) || has_rp(val_expr),
            Self::If {
                cond,
                then_steps,
                else_steps,
            } => {
                has_rp(cond)
                    || then_steps
                        .iter()
                        .chain(else_steps.iter())
                        .any(Self::has_unresolved_route_placeholders)
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
            } => {
                try_steps.iter().any(Self::has_unresolved_route_placeholders)
                    || catch_clause.as_ref().is_some_and(|(_, cs)| {
                        cs.iter().any(Self::has_unresolved_route_placeholders)
                    })
                    || finally_steps
                        .iter()
                        .any(Self::has_unresolved_route_placeholders)
            }
            Self::Switch {
                discriminant,
                cases,
            } => {
                has_rp(discriminant)
                    || cases.iter().any(|(test_opt, csteps, _)| {
                        test_opt.as_deref().is_some_and(has_rp)
                            || csteps.iter().any(Self::has_unresolved_route_placeholders)
                    })
            }
            Self::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
            } => {
                has_rp(header_prefix)
                    || has_rp(footer_suffix)
                    || body_steps
                        .iter()
                        .any(Self::has_unresolved_route_placeholders)
            }
        }
    }

    pub(super) fn resolve_placeholders(
        &mut self,
        promoted_vars: &[(String, String)],
        params: &[crate::trie::TrieParam],
    ) {
        match self {
            Self::LocalConst { expr, .. } | Self::Stmt(expr) => {
                *expr = super::inliner::resolve_mw_var_placeholders(expr, promoted_vars, params);
            }
            Self::SetHeader {
                key_expr, val_expr, ..
            } => {
                *key_expr =
                    super::inliner::resolve_mw_var_placeholders(key_expr, promoted_vars, params);
                *val_expr =
                    super::inliner::resolve_mw_var_placeholders(val_expr, promoted_vars, params);
            }
            Self::If {
                cond,
                then_steps,
                else_steps,
            } => {
                *cond = super::inliner::resolve_mw_var_placeholders(cond, promoted_vars, params);
                for s in then_steps {
                    s.resolve_placeholders(promoted_vars, params);
                }
                for s in else_steps {
                    s.resolve_placeholders(promoted_vars, params);
                }
            }
            Self::Try {
                try_steps,
                catch_clause,
                finally_steps,
            } => {
                for s in try_steps {
                    s.resolve_placeholders(promoted_vars, params);
                }
                if let Some((_, csteps)) = catch_clause {
                    for s in csteps {
                        s.resolve_placeholders(promoted_vars, params);
                    }
                }
                for s in finally_steps {
                    s.resolve_placeholders(promoted_vars, params);
                }
            }
            Self::Switch {
                discriminant,
                cases,
            } => {
                *discriminant =
                    super::inliner::resolve_mw_var_placeholders(discriminant, promoted_vars, params);
                for (test_opt, csteps, _) in cases {
                    if let Some(t) = test_opt {
                        *t = super::inliner::resolve_mw_var_placeholders(t, promoted_vars, params);
                    }
                    for s in csteps {
                        s.resolve_placeholders(promoted_vars, params);
                    }
                }
            }
            Self::Loop {
                header_prefix,
                body_steps,
                footer_suffix,
            } => {
                *header_prefix = super::inliner::resolve_mw_var_placeholders(
                    header_prefix,
                    promoted_vars,
                    params,
                );
                *footer_suffix = super::inliner::resolve_mw_var_placeholders(
                    footer_suffix,
                    promoted_vars,
                    params,
                );
                for s in body_steps {
                    s.resolve_placeholders(promoted_vars, params);
                }
            }
        }
    }
}
