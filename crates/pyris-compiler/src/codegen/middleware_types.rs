//! Compile-time middleware IR types, static SHA-1 ETag hashing, and IPv4/CIDR rule parsers.

#[derive(Clone)]
pub(super) struct BasicAuthGuard {
    pub(super) expected_b64: String,
    pub(super) realm: String,
    pub(super) invalid_message: String,
}

pub(super) use super::zod_validator::ZodValidatorGuard;

#[derive(Clone)]
pub(super) struct HonoValidatorGuard {
    pub(super) target: String,
    pub(super) value_ident: Option<String>,
    pub(super) steps: Vec<CustomMwStep>,
    pub(super) return_expr: String,
    pub(super) may_return_response: bool,
    pub(super) is_async: bool,
    pub(super) has_user_call: bool,
}

#[derive(Clone)]
pub(super) struct CsrfGuard {
    /// None = default same-origin (`new URL(__url).origin`), Some(list) = static allowed origins
    pub(super) origins: Option<Vec<String>>,
    /// Optional callback `origin: (origin, c) => ...` rewritten with `__PYRIS_CSRF_ORIGIN__`
    pub(super) origin_cb: Option<super::inliner::MwCallbackExpr>,
    /// Validated subset of ["same-origin", "same-site", "none", "cross-site"]
    pub(super) sec_fetch_sites: Vec<String>,
    /// Optional callback `secFetchSite: (sfs, c) => ...` rewritten with `__PYRIS_CSRF_SFS__`
    pub(super) sec_fetch_site_cb: Option<super::inliner::MwCallbackExpr>,
}

impl CsrfGuard {
    pub(super) fn has_callback(&self) -> bool {
        self.origin_cb.is_some() || self.sec_fetch_site_cb.is_some()
    }
    pub(super) fn is_async(&self) -> bool {
        self.origin_cb.as_ref().is_some_and(|c| c.is_async)
            || self.sec_fetch_site_cb.as_ref().is_some_and(|c| c.is_async)
    }
    pub(super) fn has_user_call(&self) -> bool {
        self.origin_cb.as_ref().is_some_and(|c| c.has_user_call)
            || self.sec_fetch_site_cb.as_ref().is_some_and(|c| c.has_user_call)
    }
}

#[derive(Clone)]
pub(super) struct RequestIdMw {
    pub(super) limit_length: usize,
    pub(super) header_name: Option<String>,
    pub(super) generator_cb: Option<super::inliner::MwCallbackExpr>,
    pub(super) skip_cond: Option<String>,
}

impl RequestIdMw {
    pub(super) fn var_name(&self) -> &'static str {
        if self.skip_cond.is_some() {
            "__pyris_req_id_opt"
        } else {
            "__pyris_req_id"
        }
    }

    pub(super) fn has_user_call(&self) -> bool {
        self.generator_cb.as_ref().is_some_and(|cb| cb.has_user_call)
    }

    pub(super) fn generator_uses_placeholders(&self) -> bool {
        self.generator_cb.as_ref().is_some_and(|cb| {
            super::inliner_placeholder::contains_unresolved_mw_route_placeholder(&cb.expr_js)
                || cb.expr_js.contains("__PYRIS_MW_GET_")
                || cb.expr_js.contains("__PYRIS_MW_PARAM_")
                || cb.expr_js.contains("__PYRIS_MW_ALL_PARAMS__")
                || cb.expr_js.contains("__PYRIS_MW_VALID_")
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TrailingSlashKind {
    Trim,
    Append,
}

#[derive(Clone)]
pub(super) struct TrailingSlashMw {
    pub(super) kind: TrailingSlashKind,
    pub(super) always_redirect: bool,
    pub(super) skip_cond: Option<String>,
}

#[derive(Clone)]
pub(super) struct BodyLimitOnError {
    pub(super) res: super::inliner::InlineResponse,
    pub(super) has_user_call: bool,
    pub(super) is_throw: bool,
}

#[derive(Clone)]
pub(super) struct BodyLimitGuard {
    pub(super) max_size: u64,
    pub(super) on_error: Option<BodyLimitOnError>,
}

fn inline_response_uses_placeholders(res: &super::inliner::InlineResponse) -> bool {
    let has_any_ph = |s: &str| {
        s.contains("__PYRIS_MW_GET_")
            || s.contains("__PYRIS_MW_PARAM_")
            || s.contains("__PYRIS_MW_ALL_PARAMS__")
            || super::inliner_placeholder::contains_unresolved_mw_route_placeholder(s)
    };
    has_any_ph(&res.body_expr)
        || res.status_expr.as_deref().is_some_and(has_any_ph)
        || res
            .dyn_headers
            .iter()
            .any(|(k, v, _)| has_any_ph(k) || has_any_ph(v))
        || res.preamble.iter().any(|p| has_any_ph(p))
}

fn push_inline_response_exprs(res: &super::inliner::InlineResponse, buf: &mut String) {
    buf.push(' ');
    buf.push_str(&res.body_expr);
    if let Some(se) = &res.status_expr {
        buf.push(' ');
        buf.push_str(se);
    }
    for (k, v, _) in &res.dyn_headers {
        buf.push(' ');
        buf.push_str(k);
        buf.push(' ');
        buf.push_str(v);
    }
    for p in &res.preamble {
        buf.push(' ');
        buf.push_str(p);
    }
}

impl BodyLimitGuard {
    pub(super) fn has_user_call(&self) -> bool {
        self.on_error.as_ref().is_some_and(|oe| oe.has_user_call)
    }

    pub(super) fn on_error_uses_placeholders(&self) -> bool {
        self.on_error
            .as_ref()
            .is_some_and(|oe| inline_response_uses_placeholders(&oe.res))
    }

    pub(super) fn has_unresolved_route_placeholders(&self) -> bool {
        self.on_error.as_ref().is_some_and(|oe| {
            super::inliner_placeholder::inline_response_has_unresolved_mw_route_placeholder(&oe.res)
        })
    }

    pub(super) fn push_all_exprs(&self, buf: &mut String) {
        if let Some(oe) = &self.on_error {
            push_inline_response_exprs(&oe.res, buf);
        }
    }
}

#[derive(Clone)]
pub(super) struct LoggerMw {
    pub(super) fn_expr: String,
    pub(super) skip_cond: Option<String>,
}

#[derive(Clone)]
pub(super) struct TimeoutCustomException {
    pub(super) res: super::inliner::InlineResponse,
    pub(super) has_user_call: bool,
}

#[derive(Clone)]
pub(super) struct TimeoutMw {
    pub(super) duration_ms: u64,
    pub(super) custom_exception: Option<TimeoutCustomException>,
    pub(super) skip_cond: Option<String>,
}

impl TimeoutMw {
    pub(super) fn has_user_call(&self) -> bool {
        self.custom_exception
            .as_ref()
            .is_some_and(|ex| ex.has_user_call)
    }

    pub(super) fn exception_uses_placeholders(&self) -> bool {
        self.custom_exception
            .as_ref()
            .is_some_and(|ex| inline_response_uses_placeholders(&ex.res))
    }

    pub(super) fn has_unresolved_route_placeholders(&self) -> bool {
        self.skip_cond
            .as_deref()
            .is_some_and(super::inliner_placeholder::contains_unresolved_mw_route_placeholder)
            || self.custom_exception.as_ref().is_some_and(|ex| {
                super::inliner_placeholder::inline_response_has_unresolved_mw_route_placeholder(
                    &ex.res,
                )
            })
    }

    pub(super) fn push_all_exprs(&self, buf: &mut String) {
        if let Some(cond) = &self.skip_cond {
            buf.push(' ');
            buf.push_str(cond);
        }
        if let Some(ex) = &self.custom_exception {
            push_inline_response_exprs(&ex.res, buf);
        }
    }
}

#[derive(Clone)]
pub(super) struct TimingMw {
    pub(super) total: bool,
    pub(super) total_description: String,
    pub(super) auto_end: bool,
    pub(super) enabled: bool,
    pub(super) enabled_cb: Option<super::inliner::MwCallbackExpr>,
    pub(super) cross_origin: Option<String>,
    pub(super) cross_origin_cb: Option<super::inliner::MwCallbackExpr>,
    pub(super) skip_cond: Option<String>,
}

fn mw_cb_uses_placeholders(cb: &super::inliner::MwCallbackExpr) -> bool {
    super::inliner_placeholder::contains_unresolved_mw_route_placeholder(&cb.expr_js)
        || cb.expr_js.contains("__PYRIS_MW_GET_")
        || cb.expr_js.contains("__PYRIS_MW_PARAM_")
        || cb.expr_js.contains("__PYRIS_MW_ALL_PARAMS__")
        || cb.expr_js.contains("__PYRIS_MW_VALID_")
}

impl TimingMw {
    pub(super) fn has_user_call(&self) -> bool {
        self.enabled_cb.as_ref().is_some_and(|cb| cb.has_user_call)
            || self
                .cross_origin_cb
                .as_ref()
                .is_some_and(|cb| cb.has_user_call)
    }

    pub(super) fn callbacks_use_placeholders(&self) -> bool {
        self.enabled_cb.as_ref().is_some_and(mw_cb_uses_placeholders)
            || self
                .cross_origin_cb
                .as_ref()
                .is_some_and(mw_cb_uses_placeholders)
    }

    pub(super) fn has_unresolved_route_placeholders(&self) -> bool {
        use super::inliner_placeholder::contains_unresolved_mw_route_placeholder as has_rp;
        self.skip_cond.as_deref().is_some_and(has_rp)
            || self
                .enabled_cb
                .as_ref()
                .is_some_and(|cb| has_rp(&cb.expr_js))
            || self
                .cross_origin_cb
                .as_ref()
                .is_some_and(|cb| has_rp(&cb.expr_js))
    }

    pub(super) fn push_all_exprs(&self, buf: &mut String) {
        if let Some(cond) = &self.skip_cond {
            buf.push(' ');
            buf.push_str(cond);
        }
        if let Some(cb) = &self.enabled_cb {
            buf.push(' ');
            buf.push_str(&cb.expr_js);
        }
        if let Some(cb) = &self.cross_origin_cb {
            buf.push(' ');
            buf.push_str(&cb.expr_js);
        }
    }
}

#[derive(Clone)]
pub(super) struct EtagMw {
    pub(super) weak: bool,
    pub(super) retained_headers: Option<Vec<String>>,
    pub(super) generate_digest_expr: Option<String>,
    pub(super) skip_cond: Option<String>,
}

#[derive(Clone)]
pub(super) struct CompressMw {
    pub(super) encoding: Option<String>,
    pub(super) threshold: u64,
    pub(super) skip_cond: Option<String>,
}

#[derive(Clone)]
pub(super) enum JwtAuthKind {
    Hmac {
        secret: String,
        alg: String,
    },
    Jwk {
        keys_expr: Option<String>,
        keys_cb: Option<super::inliner::MwCallbackExpr>,
        jwks_uri: Option<String>,
        jwks_uri_cb: Option<super::inliner::MwCallbackExpr>,
        algs: Vec<String>,
        allow_anon: bool,
    },
}

impl JwtAuthGuard {
    pub(super) fn resolve_placeholders(
        &mut self,
        promoted_vars: &[(String, String)],
        params: &[crate::trie::TrieParam],
    ) {
        if let JwtAuthKind::Jwk {
            keys_cb,
            jwks_uri_cb,
            ..
        } = &mut self.kind
        {
            if let Some(cb) = keys_cb {
                cb.expr_js =
                    super::inliner::resolve_mw_var_placeholders(&cb.expr_js, promoted_vars, params);
            }
            if let Some(cb) = jwks_uri_cb {
                cb.expr_js =
                    super::inliner::resolve_mw_var_placeholders(&cb.expr_js, promoted_vars, params);
            }
        }
    }

    pub(super) fn push_all_exprs(&self, buf: &mut String) {
        if let JwtAuthKind::Jwk {
            keys_expr,
            keys_cb,
            jwks_uri_cb,
            ..
        } = &self.kind
        {
            if let Some(expr) = keys_expr {
                buf.push(' ');
                buf.push_str(expr);
            }
            if let Some(cb) = keys_cb {
                buf.push(' ');
                buf.push_str(&cb.expr_js);
            }
            if let Some(cb) = jwks_uri_cb {
                buf.push(' ');
                buf.push_str(&cb.expr_js);
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct JwtAuthGuard {
    pub(super) kind: JwtAuthKind,
    pub(super) header_name: String,
    pub(super) cookie: Option<String>,
    pub(super) realm: Option<String>,
    pub(super) nbf: bool,
    pub(super) exp: bool,
    pub(super) iat: bool,
    pub(super) iss: Option<String>,
    pub(super) aud: Option<Vec<String>>,
    pub(super) typ: Option<String>,
}

#[derive(Clone)]
pub(super) struct PrettyJsonMw {
    pub(super) space: u64,
    pub(super) query: String,
    pub(super) force: bool,
    pub(super) skip_cond: Option<String>,
}

/// Pure-Rust FIPS 180-4 SHA-1 hex digest for compile-time static `hono/etag` folding.
pub(super) fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut buf = Vec::with_capacity((data.len() + 9 + 63) & !63);
    buf.extend_from_slice(data);
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 80];
    for chunk in buf.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    format!(
        "{:08x}{:08x}{:08x}{:08x}{:08x}",
        h[0], h[1], h[2], h[3], h[4]
    )
}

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

#[derive(Clone)]
pub(super) enum CorsOrigin {
    Any,
    Single(String),
    List(Vec<String>),
    /// Callback `origin: (origin, c) => ...` rewritten with `__PYRIS_CORS_ORIGIN__`
    Dynamic {
        expr_js: String,
        is_async: bool,
        has_user_call: bool,
    },
}

impl CorsOrigin {
    pub(super) fn is_async(&self) -> bool {
        matches!(self, Self::Dynamic { is_async: true, .. })
    }
    pub(super) fn has_user_call(&self) -> bool {
        matches!(
            self,
            Self::Dynamic {
                has_user_call: true,
                ..
            }
        )
    }
    pub(super) fn expr_uses_placeholders(&self) -> bool {
        match self {
            Self::Dynamic { expr_js, .. } => {
                expr_js.contains("__PYRIS_MW_GET_")
                    || expr_js.contains("__PYRIS_MW_PARAM_")
                    || expr_js.contains("__PYRIS_MW_ALL_PARAMS__")
            }
            _ => false,
        }
    }
}

#[derive(Clone)]
pub(super) struct CorsMw {
    pub(super) origin: CorsOrigin,
    pub(super) allow_methods: String,
    pub(super) allow_methods_cb: Option<super::inliner::MwCallbackExpr>,
    pub(super) allow_headers: Option<String>,
    pub(super) expose_headers: Option<String>,
    pub(super) credentials: bool,
    pub(super) max_age: Option<i64>,
    pub(super) skip_cond: Option<String>,
    pub(super) omit_vary: bool,
}

impl CorsMw {
    pub(super) fn allow_methods_uses_placeholders(&self) -> bool {
        self.allow_methods_cb.as_ref().is_some_and(|cb| {
            cb.expr_js.contains("__PYRIS_MW_GET_")
                || cb.expr_js.contains("__PYRIS_MW_PARAM_")
                || cb.expr_js.contains("__PYRIS_MW_ALL_PARAMS__")
        })
    }
}

#[derive(Clone)]
pub(super) struct LanguageDetectorMw {
    pub(super) supported: Vec<String>,
    pub(super) fallback: String,
    /// Compact order string: each char in 'q' (querystring), 'c' (cookie), 'h' (header), 'p' (path).
    pub(super) order: String,
    pub(super) lookup_query: String,
    pub(super) lookup_cookie: String,
    pub(super) lookup_header: String,
    pub(super) lookup_path_index: u32,
    pub(super) ignore_case: bool,
    /// If Some((prefix, suffix, needs_encode)), appends Set-Cookie when a language is detected.
    pub(super) cache_cookie: Option<(String, String, bool)>,
    pub(super) convert_detected_language_expr: Option<String>,
    pub(super) skip_cond: Option<String>,
}

impl LanguageDetectorMw {
    pub(super) fn var_name(&self) -> &'static str {
        if self.skip_cond.is_some() {
            "__pyris_lang_opt"
        } else {
            "__pyris_lang"
        }
    }
}

#[derive(Clone)]
pub(super) enum Ip4Rule {
    Wildcard,
    Static(u32),
    Cidr { net: u32, mask: u32 },
}

#[derive(Clone)]
pub(super) struct IpRestrictionGuard {
    pub(super) get_ip_expr: String,
    pub(super) deny_rules: Vec<Ip4Rule>,
    pub(super) allow_rules: Vec<Ip4Rule>,
    pub(super) has_allow_list: bool,
    pub(super) on_error: Option<BodyLimitOnError>,
}

impl IpRestrictionGuard {
    pub(super) fn has_user_call(&self) -> bool {
        self.on_error.as_ref().is_some_and(|oe| oe.has_user_call)
    }

    pub(super) fn is_async(&self) -> bool {
        self.on_error.as_ref().is_some_and(|oe| oe.res.is_async)
    }

    pub(super) fn on_error_uses_placeholders(&self) -> bool {
        self.on_error
            .as_ref()
            .is_some_and(|oe| inline_response_uses_placeholders(&oe.res))
    }

    pub(super) fn has_unresolved_route_placeholders(&self) -> bool {
        self.on_error.as_ref().is_some_and(|oe| {
            super::inliner_placeholder::inline_response_has_unresolved_mw_route_placeholder(&oe.res)
        })
    }

    pub(super) fn push_all_exprs(&self, buf: &mut String) {
        if let Some(oe) = &self.on_error {
            push_inline_response_exprs(&oe.res, buf);
        }
    }
}

fn parse_strict_ipv4(s: &str) -> Option<u32> {
    let mut parts = s.split('.');
    let mut out: u32 = 0;
    for i in 0..4 {
        let p = parts.next()?;
        if p.is_empty() || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let val: u32 = p.parse().ok()?;
        if val > 255 {
            return None;
        }
        out = (out << 8) | val;
        if i == 3 && parts.next().is_some() {
            return None;
        }
    }
    Some(out)
}

pub(super) fn parse_ip4_rule(s: &str) -> Option<Ip4Rule> {
    if s == "*" {
        return Some(Ip4Rule::Wildcard);
    }
    if let Some((addr_s, pfx_s)) = s.split_once('/') {
        let addr = parse_strict_ipv4(addr_s)?;
        if pfx_s.is_empty() || pfx_s.len() > 3 || !pfx_s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let pfx: u32 = pfx_s.parse().ok()?;
        if pfx > 32 {
            return None;
        }
        if pfx == 32 {
            return Some(Ip4Rule::Static(addr));
        }
        let mask = if pfx == 0 { 0 } else { (!0u32) << (32 - pfx) };
        return Some(Ip4Rule::Cidr {
            net: addr & mask,
            mask,
        });
    }
    Some(Ip4Rule::Static(parse_strict_ipv4(s)?))
}

#[derive(Clone)]
pub(super) enum MethodOverrideMode {
    Form { field_name: String },
    Header { header_name: String },
    Query { query_name: String },
}

#[derive(Clone)]
pub(super) struct MethodOverrideMw {
    pub(super) mode: MethodOverrideMode,
    pub(super) skip_cond: Option<String>,
}

#[derive(Clone)]
pub(super) enum SomeBranch {
    Bearer(String),
    Basic(BasicAuthGuard),
    Ip(IpRestrictionGuard),
    Csrf(CsrfGuard),
    Jwt(JwtAuthGuard),
    BodyLimit(BodyLimitGuard),
    CustomSteps {
        steps: Vec<CustomMwStep>,
        is_async: bool,
        has_user_call: bool,
    },
    Pred(String),
    Any(Vec<SomeBranch>),
    All(Vec<SomeBranch>),
}

impl SomeBranch {
    pub(super) fn has_async(&self) -> bool {
        match self {
            Self::Jwt(_) | Self::BodyLimit(_) => true,
            Self::Csrf(cg) => cg.is_async(),
            Self::Ip(ir) => ir.is_async(),
            Self::CustomSteps { is_async, .. } => *is_async,
            Self::Any(list) | Self::All(list) => list.iter().any(Self::has_async),
            _ => false,
        }
    }

    pub(super) fn has_jwt(&self) -> bool {
        match self {
            Self::Jwt(_) => true,
            Self::Any(list) | Self::All(list) => list.iter().any(Self::has_jwt),
            _ => false,
        }
    }

    pub(super) fn has_user_call(&self) -> bool {
        match self {
            Self::Csrf(cg) => cg.has_user_call(),
            Self::Ip(ir) => ir.has_user_call(),
            Self::BodyLimit(bl) => bl.has_user_call(),
            Self::CustomSteps { has_user_call, .. } => *has_user_call,
            Self::Any(list) | Self::All(list) => list.iter().any(Self::has_user_call),
            _ => false,
        }
    }

    pub(super) fn collect_set_var_keys(&self, out: &mut Vec<String>) {
        match self {
            Self::CustomSteps { steps, .. } => {
                for step in steps {
                    step.collect_set_var_keys(out);
                }
            }
            Self::Any(list) | Self::All(list) => {
                for b in list {
                    b.collect_set_var_keys(out);
                }
            }
            _ => {}
        }
    }

    pub(super) fn has_var_placeholders(&self) -> bool {
        let has_any_ph = |s: &str| {
            s.contains("__PYRIS_MW_GET_")
                || s.contains("__PYRIS_MW_PARAM_")
                || s.contains("__PYRIS_MW_ALL_PARAMS__")
                || super::inliner_placeholder::contains_unresolved_mw_route_placeholder(s)
        };
        match self {
            Self::Pred(expr_js) => has_any_ph(expr_js),
            Self::Csrf(cg) => {
                cg.origin_cb.as_ref().is_some_and(|c| has_any_ph(&c.expr_js))
                    || cg
                        .sec_fetch_site_cb
                        .as_ref()
                        .is_some_and(|c| has_any_ph(&c.expr_js))
            }
            Self::BodyLimit(bl) => bl.on_error_uses_placeholders(),
            Self::Ip(ir) => ir.on_error_uses_placeholders(),
            Self::CustomSteps { steps, .. } => {
                steps.iter().any(|s| s.has_var_placeholders(true))
            }
            Self::Any(list) | Self::All(list) => list.iter().any(Self::has_var_placeholders),
            _ => false,
        }
    }

    pub(super) fn has_unresolved_route_placeholders(&self) -> bool {
        use super::inliner_placeholder::contains_unresolved_mw_route_placeholder as has_rp;
        match self {
            Self::Pred(expr_js) => has_rp(expr_js),
            Self::Csrf(cg) => {
                cg.origin_cb.as_ref().is_some_and(|c| has_rp(&c.expr_js))
                    || cg
                        .sec_fetch_site_cb
                        .as_ref()
                        .is_some_and(|c| has_rp(&c.expr_js))
            }
            Self::BodyLimit(bl) => bl.has_unresolved_route_placeholders(),
            Self::Ip(ir) => ir.has_unresolved_route_placeholders(),
            Self::CustomSteps { steps, .. } => {
                steps.iter().any(CustomMwStep::has_unresolved_route_placeholders)
            }
            Self::Any(list) | Self::All(list) => {
                list.iter().any(Self::has_unresolved_route_placeholders)
            }
            _ => false,
        }
    }

    pub(super) fn resolve_placeholders(
        &mut self,
        promoted_vars: &[(String, String)],
        params: &[crate::trie::TrieParam],
    ) {
        use super::inliner::resolve_mw_var_placeholders;
        match self {
            Self::Pred(expr_js) => {
                *expr_js = resolve_mw_var_placeholders(expr_js, promoted_vars, params);
            }
            Self::Csrf(cg) => {
                if let Some(cb) = &mut cg.origin_cb {
                    cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, promoted_vars, params);
                }
                if let Some(cb) = &mut cg.sec_fetch_site_cb {
                    cb.expr_js = resolve_mw_var_placeholders(&cb.expr_js, promoted_vars, params);
                }
            }
            Self::BodyLimit(bl) => {
                if let Some(oe) = &mut bl.on_error {
                    super::inliner::resolve_mw_var_placeholders_in_response(
                        &mut oe.res,
                        promoted_vars,
                        params,
                    );
                }
            }
            Self::Ip(ir) => {
                if let Some(oe) = &mut ir.on_error {
                    super::inliner::resolve_mw_var_placeholders_in_response(
                        &mut oe.res,
                        promoted_vars,
                        params,
                    );
                }
            }
            Self::Jwt(jg) => jg.resolve_placeholders(promoted_vars, params),
            Self::CustomSteps { steps, .. } => {
                for step in steps {
                    step.resolve_placeholders(promoted_vars, params);
                }
            }
            Self::Any(list) | Self::All(list) => {
                for b in list {
                    b.resolve_placeholders(promoted_vars, params);
                }
            }
            _ => {}
        }
    }

    pub(super) fn push_all_exprs(&self, buf: &mut String) {
        match self {
            Self::Pred(expr_js) => {
                buf.push(' ');
                buf.push_str(expr_js);
            }
            Self::Ip(ir) => {
                buf.push(' ');
                buf.push_str(&ir.get_ip_expr);
            }
            Self::Csrf(cg) => {
                if let Some(cb) = &cg.origin_cb {
                    buf.push(' ');
                    buf.push_str(&cb.expr_js);
                }
                if let Some(cb) = &cg.sec_fetch_site_cb {
                    buf.push(' ');
                    buf.push_str(&cb.expr_js);
                }
            }
            Self::Jwt(jg) => jg.push_all_exprs(buf),
            Self::BodyLimit(bl) => bl.push_all_exprs(buf),
            Self::CustomSteps { steps, .. } => {
                for step in steps {
                    step.push_all_exprs(buf);
                }
            }
            Self::Any(list) | Self::All(list) => {
                for b in list {
                    b.push_all_exprs(buf);
                }
            }
            _ => {}
        }
    }
}

impl StaticHeaderMw {
    pub(super) fn has_async_some_guard(&self) -> bool {
        self.some_guards
            .iter()
            .any(|branches| branches.iter().any(SomeBranch::has_async))
    }

    pub(super) fn has_some_guard_user_call(&self) -> bool {
        self.some_guards
            .iter()
            .any(|branches| branches.iter().any(SomeBranch::has_user_call))
    }

    pub(super) fn push_some_guard_exprs(&self, buf: &mut String) {
        for branches in &self.some_guards {
            for b in branches {
                b.push_all_exprs(buf);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct MountMw {
    pub(super) handler_expr: String,
    pub(super) replace_request: bool,
    pub(super) strip_len: usize,
}

#[derive(Clone)]
pub(super) struct CacheMw {
    pub(super) cache_name: Option<String>,
    pub(super) cache_name_cb: Option<super::inliner::MwCallbackExpr>,
    pub(super) key_generator_cb: Option<super::inliner::MwCallbackExpr>,
    pub(super) wait: bool,
    pub(super) cache_control: Vec<(String, Option<String>)>,
    pub(super) vary: Vec<String>,
    pub(super) cacheable_status_codes: Vec<u16>,
    pub(super) log_not_available: bool,
    pub(super) skip_cond: Option<String>,
}

impl CacheMw {
    pub(super) fn has_user_call(&self) -> bool {
        self.cache_name_cb.as_ref().is_some_and(|cb| cb.has_user_call)
            || self
                .key_generator_cb
                .as_ref()
                .is_some_and(|cb| cb.has_user_call)
    }

    pub(super) fn callbacks_use_placeholders(&self) -> bool {
        self.cache_name_cb
            .as_ref()
            .is_some_and(mw_cb_uses_placeholders)
            || self
                .key_generator_cb
                .as_ref()
                .is_some_and(mw_cb_uses_placeholders)
    }
}

#[derive(Default, Clone)]
pub(super) struct StaticHeaderMw {
    pub(super) pre: Vec<(String, String)>,
    pub(super) pre_dyn: Vec<(String, String, bool)>,
    pub(super) post: Vec<(String, String)>,
    pub(super) post_delete: Vec<String>,
    pub(super) cors: Option<CorsMw>,
    pub(super) bearer_tokens: Vec<String>,
    pub(super) basic_auths: Vec<BasicAuthGuard>,
    pub(super) z_validators: Vec<ZodValidatorGuard>,
    pub(super) define_handler_form2: Option<super::define_handler::DefineHandlerForm2Guard>,
    pub(super) hono_validators: Vec<HonoValidatorGuard>,
    pub(super) csrf_guards: Vec<CsrfGuard>,
    pub(super) request_ids: Vec<RequestIdMw>,
    pub(super) trailing_slashes: Vec<TrailingSlashMw>,
    pub(super) body_limits: Vec<BodyLimitGuard>,
    pub(super) loggers: Vec<LoggerMw>,
    pub(super) timeouts: Vec<TimeoutMw>,
    pub(super) timings: Vec<TimingMw>,
    pub(super) etags: Vec<EtagMw>,
    pub(super) compresses: Vec<CompressMw>,
    pub(super) jwt_auths: Vec<JwtAuthGuard>,
    pub(super) pretty_jsons: Vec<PrettyJsonMw>,
    pub(super) language_detectors: Vec<LanguageDetectorMw>,
    pub(super) has_method_not_allowed: bool,
    pub(super) ip_restrictions: Vec<IpRestrictionGuard>,
    pub(super) some_guards: Vec<Vec<SomeBranch>>,
    /// Promoted `(key, var_name, outer_init_expr)` bindings for `SetVar` steps inside
    /// `some_guards`, resolved per-route during middleware chain preparation.
    pub(super) some_guard_vars: Vec<(String, String, Option<String>)>,
    pub(super) method_overrides: Vec<MethodOverrideMw>,
    pub(super) caches: Vec<CacheMw>,
    pub(super) mounts: Vec<MountMw>,
    pub(super) custom_steps: Vec<CustomMwStep>,
    pub(super) custom_steps_has_user_call: bool,
    pub(super) custom_steps_is_async: bool,
    /// Index in `custom_steps` of the first step that requires an async/try-catch boundary
    /// (`await`, or a user call inside an `async` middleware). Leading pure sync steps run
    /// synchronously before allocating the async IIFE/Promise.
    pub(super) custom_steps_first_async_idx: Option<usize>,
    /// Optional JS boolean predicate from `hono/combine` `except(cond, customMw)` that bypasses
    /// `custom_steps` when `=== true`.
    pub(super) custom_steps_skip_cond: Option<String>,
    /// For `SetVar` steps under `custom_steps_skip_cond` that shadow an outer promoted variable,
    /// records `(step_idx, outer_expr)` so the hoisted `let __pyris_var_N = <outer_expr>;`
    /// preserves the outer binding when the middleware is bypassed.
    pub(super) custom_steps_skip_inits: Vec<(usize, String)>,
    pub(super) custom_post_steps: Vec<CustomPostStep>,
    pub(super) custom_post_has_user_call: bool,
    pub(super) custom_post_is_async: bool,
    /// Shared `hono/combine` `every(...)` group prefix (from `mw_id` before `"__c"`), used so an
    /// inner `HTTPException` throw omits outer `cors()` post-`next()` `Vary: Origin`.
    pub(super) combine_group: Option<String>,
}

impl StaticHeaderMw {
    /// Returns `true` if any non-`SetVar` custom middleware step (`LocalConst`, `Stmt`, `Guard`,
    /// `CustomPostStep`, or dynamic callback option) references a deferred cross-middleware
    /// `c.get()` / `c.var` / `c.req.param` placeholder.
    pub(super) fn custom_steps_use_var_placeholders(&self) -> bool {
        if !self.pre_dyn.is_empty() || !self.custom_post_steps.is_empty() {
            return true;
        }
        let has_any_ph = |s: &str| {
            s.contains("__PYRIS_MW_GET_")
                || s.contains("__PYRIS_MW_PARAM_")
                || s.contains("__PYRIS_MW_ALL_PARAMS__")
                || super::inliner_placeholder::contains_unresolved_mw_route_placeholder(s)
        };
        if let Some(cm) = self.cors.as_ref() {
            if let CorsOrigin::Dynamic { expr_js, .. } = &cm.origin {
                if has_any_ph(expr_js) {
                    return true;
                }
            }
            if cm
                .allow_methods_cb
                .as_ref()
                .is_some_and(|cb| has_any_ph(&cb.expr_js))
            {
                return true;
            }
        }
        if self.csrf_guards.iter().any(|cg| {
            cg.origin_cb.as_ref().is_some_and(|c| has_any_ph(&c.expr_js))
                || cg
                    .sec_fetch_site_cb
                    .as_ref()
                    .is_some_and(|c| has_any_ph(&c.expr_js))
        }) {
            return true;
        }
        if self.request_ids.iter().any(|rid| {
            rid.generator_cb
                .as_ref()
                .is_some_and(|cb| has_any_ph(&cb.expr_js))
        }) {
            return true;
        }
        if self.caches.iter().any(|ca| {
            ca.cache_name_cb
                .as_ref()
                .is_some_and(|cb| has_any_ph(&cb.expr_js))
                || ca
                    .key_generator_cb
                    .as_ref()
                    .is_some_and(|cb| has_any_ph(&cb.expr_js))
        }) {
            return true;
        }
        if self
            .body_limits
            .iter()
            .any(BodyLimitGuard::on_error_uses_placeholders)
            || self
                .ip_restrictions
                .iter()
                .any(IpRestrictionGuard::on_error_uses_placeholders)
            || self
                .timeouts
                .iter()
                .any(TimeoutMw::exception_uses_placeholders)
            || self
                .timings
                .iter()
                .any(TimingMw::callbacks_use_placeholders)
        {
            return true;
        }
        if self
            .custom_steps_skip_cond
            .as_deref()
            .is_some_and(has_any_ph)
        {
            return true;
        }
        if self
            .some_guards
            .iter()
            .any(|branches| branches.iter().any(SomeBranch::has_var_placeholders))
        {
            return true;
        }
        self.custom_steps
            .iter()
            .any(|s| s.has_var_placeholders(false))
    }

    pub(super) fn has_unresolved_route_placeholders(&self) -> bool {
        use super::inliner_placeholder::{
            contains_unresolved_mw_route_placeholder as has_rp,
            inline_response_has_unresolved_mw_route_placeholder as res_has_rp,
        };
        if let Some(cm) = self.cors.as_ref() {
            if let CorsOrigin::Dynamic { expr_js, .. } = &cm.origin {
                if has_rp(expr_js) {
                    return true;
                }
            }
            if cm
                .allow_methods_cb
                .as_ref()
                .is_some_and(|cb| has_rp(&cb.expr_js))
            {
                return true;
            }
        }
        if self.csrf_guards.iter().any(|cg| {
            cg.origin_cb.as_ref().is_some_and(|c| has_rp(&c.expr_js))
                || cg
                    .sec_fetch_site_cb
                    .as_ref()
                    .is_some_and(|c| has_rp(&c.expr_js))
        }) {
            return true;
        }
        if self.pre_dyn.iter().any(|(_, expr, _)| has_rp(expr)) {
            return true;
        }
        if self.custom_steps_skip_cond.as_deref().is_some_and(has_rp)
            || self
                .cors
                .as_ref()
                .and_then(|c| c.skip_cond.as_deref())
                .is_some_and(has_rp)
            || self
                .timeouts
                .iter()
                .any(TimeoutMw::has_unresolved_route_placeholders)
            || self
                .etags
                .iter()
                .any(|x| x.skip_cond.as_deref().is_some_and(has_rp))
            || self
                .compresses
                .iter()
                .any(|x| x.skip_cond.as_deref().is_some_and(has_rp))
            || self
                .loggers
                .iter()
                .any(|x| x.skip_cond.as_deref().is_some_and(has_rp))
            || self
                .timings
                .iter()
                .any(TimingMw::has_unresolved_route_placeholders)
            || self
                .pretty_jsons
                .iter()
                .any(|x| x.skip_cond.as_deref().is_some_and(has_rp))
            || self
                .request_ids
                .iter()
                .any(|x| {
                    x.skip_cond.as_deref().is_some_and(has_rp)
                        || x.generator_cb.as_ref().is_some_and(|cb| has_rp(&cb.expr_js))
                })
            || self
                .trailing_slashes
                .iter()
                .any(|x| x.skip_cond.as_deref().is_some_and(has_rp))
            || self
                .language_detectors
                .iter()
                .any(|x| x.skip_cond.as_deref().is_some_and(has_rp))
            || self.caches.iter().any(|x| {
                x.skip_cond.as_deref().is_some_and(has_rp)
                    || x.cache_name_cb.as_ref().is_some_and(|cb| has_rp(&cb.expr_js))
                    || x.key_generator_cb
                        .as_ref()
                        .is_some_and(|cb| has_rp(&cb.expr_js))
            })
            || self
                .method_overrides
                .iter()
                .any(|x| x.skip_cond.as_deref().is_some_and(has_rp))
            || self
                .body_limits
                .iter()
                .any(BodyLimitGuard::has_unresolved_route_placeholders)
            || self
                .ip_restrictions
                .iter()
                .any(IpRestrictionGuard::has_unresolved_route_placeholders)
        {
            return true;
        }
        if self.some_guards.iter().any(|branches| {
            branches
                .iter()
                .any(SomeBranch::has_unresolved_route_placeholders)
        }) {
            return true;
        }
        if self
            .custom_steps
            .iter()
            .any(CustomMwStep::has_unresolved_route_placeholders)
            || self
                .custom_post_steps
                .iter()
                .any(CustomPostStep::has_unresolved_route_placeholders)
        {
            return true;
        }
        self.z_validators.iter().any(|zv| {
            zv.hook.as_ref().is_some_and(|h| {
                h.steps
                    .iter()
                    .any(CustomMwStep::has_unresolved_route_placeholders)
                    || h.tail_return
                        .as_ref()
                        .is_some_and(|(r, _)| res_has_rp(r))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen::inliner::MwCallbackExpr;

    #[test]
    fn csrf_guard_sec_fetch_site_only_flags_callback_async_and_user_call() {
        let sfs_only = CsrfGuard {
            origins: None,
            origin_cb: None,
            sec_fetch_sites: vec!["same-origin".to_string()],
            sec_fetch_site_cb: Some(MwCallbackExpr {
                expr_js: "checkSite(__PYRIS_CSRF_SFS__)".to_string(),
                is_async: true,
                has_user_call: true,
            }),
        };
        assert!(sfs_only.has_callback());
        assert!(sfs_only.is_async());
        assert!(sfs_only.has_user_call());

        let static_only = CsrfGuard {
            origins: None,
            origin_cb: None,
            sec_fetch_sites: vec!["same-origin".to_string()],
            sec_fetch_site_cb: None,
        };
        assert!(!static_only.has_callback());
        assert!(!static_only.is_async());
        assert!(!static_only.has_user_call());
    }

    #[test]
    fn cors_origin_expr_uses_placeholders_detects_param_only() {
        let param_only = CorsOrigin::Dynamic {
            expr_js: "__PYRIS_MW_PARAM_tenant__ === \"acme\" ? __PYRIS_CORS_ORIGIN__ : \"\""
                .to_string(),
            is_async: false,
            has_user_call: false,
        };
        assert!(param_only.expr_uses_placeholders());

        let plain = CorsOrigin::Dynamic {
            expr_js: "__PYRIS_CORS_ORIGIN__".to_string(),
            is_async: false,
            has_user_call: false,
        };
        assert!(!plain.expr_uses_placeholders());
    }

    #[test]
    fn parse_ip4_rule_rejects_overlong_and_empty_cidr_prefixes() {
        assert!(matches!(
            parse_ip4_rule("10.0.0.1/032"),
            Some(Ip4Rule::Static(0x0a00_0001))
        ));
        assert!(parse_ip4_rule("10.0.0.1/0032").is_none());
        assert!(parse_ip4_rule("10.0.0.1/").is_none());
        assert!(parse_ip4_rule("10.0.0.1/33").is_none());
    }

    #[test]
    fn static_header_mw_custom_steps_use_var_placeholders_checks_pre_dyn_and_post_steps() {
        let empty = StaticHeaderMw::default();
        assert!(!empty.custom_steps_use_var_placeholders());

        let with_pre_dyn = StaticHeaderMw {
            pre_dyn: vec![(
                "x-tenant".to_string(),
                "req.headers.get(\"x\")".to_string(),
                false,
            )],
            ..Default::default()
        };
        assert!(with_pre_dyn.custom_steps_use_var_placeholders());

        let with_post_step = StaticHeaderMw {
            custom_post_steps: vec![CustomPostStep::Stmt("void 0;".to_string())],
            ..Default::default()
        };
        assert!(with_post_step.custom_steps_use_var_placeholders());
    }

    #[test]
    fn custom_mw_step_collect_set_var_keys_dedups_and_preserves_distinct_keys() {
        let mut keys = Vec::new();
        let s1 = CustomMwStep::SetVar {
            key: "alpha".to_string(),
            expr: "\"1\"".to_string(),
        };
        let s2 = CustomMwStep::SetVar {
            key: "beta".to_string(),
            expr: "\"2\"".to_string(),
        };
        let s3 = CustomMwStep::SetVar {
            key: "alpha".to_string(),
            expr: "\"3\"".to_string(),
        };
        s1.collect_set_var_keys(&mut keys);
        s2.collect_set_var_keys(&mut keys);
        s3.collect_set_var_keys(&mut keys);
        assert_eq!(keys, vec!["alpha".to_string(), "beta".to_string()]);
    }

    #[test]
    fn custom_mw_step_check_guard_consts_only_marks_mw_idx_zero() {
        let guard = CustomMwStep::Guard {
            cond: "true".to_string(),
            res: super::super::inliner::InlineResponse {
                kind: super::super::inliner::InlineKind::Json,
                body_expr: "\"{\\\"ok\\\":true}\"".to_string(),
                status: 200,
                status_expr: None,
                extra_headers: Vec::new(),
                dyn_headers: Vec::new(),
                preamble: Vec::new(),
                steps: Vec::new(),
                has_user_call: false,
                is_async: false,
            },
            is_throw: false,
        };
        let (mut json0, mut html0) = (false, false);
        guard.check_guard_consts(0, &mut json0, &mut html0);
        assert!(json0);
        assert!(!html0);

        let (mut json1, mut html1) = (false, false);
        guard.check_guard_consts(1, &mut json1, &mut html1);
        assert!(!json1);
        assert!(!html1);
    }

    #[test]
    fn cache_mw_callback_flags_and_placeholders() {
        let static_cache = CacheMw {
            cache_name: Some("v1".to_string()),
            cache_name_cb: None,
            key_generator_cb: None,
            wait: false,
            cache_control: Vec::new(),
            vary: Vec::new(),
            cacheable_status_codes: vec![200],
            log_not_available: true,
            skip_cond: None,
        };
        assert!(!static_cache.has_user_call());
        assert!(!static_cache.callbacks_use_placeholders());

        let with_cbs = CacheMw {
            cache_name: None,
            cache_name_cb: Some(MwCallbackExpr {
                expr_js: "(\"ns:\" + __PYRIS_MW_GET_tenant__)".to_string(),
                is_async: false,
                has_user_call: false,
            }),
            key_generator_cb: Some(MwCallbackExpr {
                expr_js: "(await env.RESOLVE_KEY(__PYRIS_MW_PARAM_id__))".to_string(),
                is_async: true,
                has_user_call: true,
            }),
            wait: true,
            cache_control: Vec::new(),
            vary: Vec::new(),
            cacheable_status_codes: vec![200, 201],
            log_not_available: true,
            skip_cond: None,
        };
        assert!(with_cbs.has_user_call());
        assert!(with_cbs.callbacks_use_placeholders());
    }

    #[test]
    fn body_limit_guard_on_error_tracks_user_call_and_placeholders() {
        let plain = BodyLimitGuard {
            max_size: 1024,
            on_error: None,
        };
        assert!(!plain.has_user_call());
        assert!(!plain.on_error_uses_placeholders());
        assert!(!plain.has_unresolved_route_placeholders());

        let with_cb = BodyLimitGuard {
            max_size: 16,
            on_error: Some(BodyLimitOnError {
                res: crate::codegen::inliner::InlineResponse {
                    kind: crate::codegen::inliner::InlineKind::Text,
                    body_expr: "\"over:\" + __PYRIS_MW_GET_tenant__ + \":\" + __PYRIS_MW_PARAM_id__"
                        .to_string(),
                    status: 413,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: true,
                    is_async: false,
                },
                has_user_call: true,
                is_throw: false,
            }),
        };
        assert!(with_cb.has_user_call());
        assert!(with_cb.on_error_uses_placeholders());
        let mut buf = String::new();
        with_cb.push_all_exprs(&mut buf);
        assert!(buf.contains("__PYRIS_MW_GET_tenant__"));
    }

    #[test]
    fn ip_restriction_guard_on_error_tracks_async_user_call_and_placeholders() {
        let plain = IpRestrictionGuard {
            get_ip_expr: "request.headers.get(\"x-ip\")".to_string(),
            deny_rules: vec![Ip4Rule::Static(0x0102_0304)],
            allow_rules: Vec::new(),
            has_allow_list: false,
            on_error: None,
        };
        assert!(!plain.has_user_call());
        assert!(!plain.is_async());
        assert!(!plain.on_error_uses_placeholders());
        assert!(!plain.has_unresolved_route_placeholders());

        let with_cb = IpRestrictionGuard {
            get_ip_expr: "request.headers.get(\"x-ip\")".to_string(),
            deny_rules: vec![Ip4Rule::Static(0x0102_0304)],
            allow_rules: Vec::new(),
            has_allow_list: false,
            on_error: Some(BodyLimitOnError {
                res: crate::codegen::inliner::InlineResponse {
                    kind: crate::codegen::inliner::InlineKind::Text,
                    body_expr: "\"blocked:\" + __PYRIS_MW_GET_tenant__ + \":\" + __PYRIS_MW_PARAM_id__"
                        .to_string(),
                    status: 403,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: true,
                    is_async: true,
                },
                has_user_call: true,
                is_throw: false,
            }),
        };
        assert!(with_cb.has_user_call());
        assert!(with_cb.is_async());
        assert!(with_cb.on_error_uses_placeholders());
        let mut buf = String::new();
        with_cb.push_all_exprs(&mut buf);
        assert!(buf.contains("__PYRIS_MW_GET_tenant__"));
    }

    #[test]
    fn request_id_generator_var_placeholder_sets_mw_and_guard_flags() {
        let with_get_only = RequestIdMw {
            header_name: Some("X-Request-Id".to_string()),
            limit_length: 255,
            generator_cb: Some(MwCallbackExpr {
                expr_js: "(__PYRIS_MW_GET_org__ + \"-1\")".to_string(),
                is_async: false,
                has_user_call: false,
            }),
            skip_cond: None,
        };
        assert!(with_get_only.generator_uses_placeholders());
        let mw = StaticHeaderMw {
            request_ids: vec![with_get_only],
            ..Default::default()
        };
        assert!(mw.custom_steps_use_var_placeholders());
    }

    #[test]
    fn cache_callbacks_var_placeholder_sets_flag() {
        let with_get_only = CacheMw {
            cache_name: None,
            cache_name_cb: Some(MwCallbackExpr {
                expr_js: "(__PYRIS_MW_GET_tenant__ + \"-v1\")".to_string(),
                is_async: false,
                has_user_call: false,
            }),
            wait: false,
            cache_control: Vec::new(),
            vary: Vec::new(),
            key_generator_cb: None,
            cacheable_status_codes: Vec::new(),
            log_not_available: false,
            skip_cond: None,
        };
        assert!(with_get_only.callbacks_use_placeholders());
    }

    #[test]
    fn timeout_custom_exception_placeholder_and_expr_tracking() {
        let to = TimeoutMw {
            duration_ms: 50,
            custom_exception: Some(TimeoutCustomException {
                res: super::super::inliner::InlineResponse {
                    kind: super::super::inliner::InlineKind::Body,
                    body_expr: "`slow:${__PYRIS_MW_GET_tenant__}`".to_string(),
                    status: 408,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: true,
                    is_async: false,
                },
                has_user_call: true,
            }),
            skip_cond: None,
        };
        assert!(to.has_user_call());
        assert!(to.exception_uses_placeholders());
        assert!(!to.has_unresolved_route_placeholders());
        let mut buf = String::new();
        to.push_all_exprs(&mut buf);
        assert!(buf.contains("__PYRIS_MW_GET_tenant__"));
        let mw = StaticHeaderMw {
            timeouts: vec![to],
            ..Default::default()
        };
        assert!(mw.custom_steps_use_var_placeholders());
    }

    #[test]
    fn timing_callbacks_placeholder_and_user_call_tracking() {
        let tm = TimingMw {
            total: true,
            total_description: "Total Response Time".to_string(),
            auto_end: true,
            enabled: true,
            enabled_cb: Some(MwCallbackExpr {
                expr_js: "(__PYRIS_MW_GET_role__ === \"admin\")".to_string(),
                is_async: false,
                has_user_call: false,
            }),
            cross_origin: None,
            cross_origin_cb: Some(MwCallbackExpr {
                expr_js: "getOrigin(__PYRIS_MW_PARAM_id__)".to_string(),
                is_async: false,
                has_user_call: true,
            }),
            skip_cond: None,
        };
        assert!(tm.has_user_call());
        assert!(tm.callbacks_use_placeholders());
        assert!(!tm.has_unresolved_route_placeholders());
        let mut buf = String::new();
        tm.push_all_exprs(&mut buf);
        assert!(buf.contains("__PYRIS_MW_GET_role__"));
        assert!(buf.contains("getOrigin(__PYRIS_MW_PARAM_id__)"));
        let mw = StaticHeaderMw {
            timings: vec![tm],
            ..Default::default()
        };
        assert!(mw.custom_steps_use_var_placeholders());
        let cross_origin_only = TimingMw {
            total: true,
            total_description: "Total Response Time".to_string(),
            auto_end: true,
            enabled: true,
            enabled_cb: None,
            cross_origin: None,
            cross_origin_cb: Some(MwCallbackExpr {
                expr_js: "__PYRIS_MW_GET_orig__".to_string(),
                is_async: false,
                has_user_call: false,
            }),
            skip_cond: None,
        };
        assert!(cross_origin_only.callbacks_use_placeholders());
        let to_unresolved = TimeoutMw {
            duration_ms: 50,
            skip_cond: None,
            custom_exception: Some(TimeoutCustomException {
                res: crate::codegen::inliner::InlineResponse {
                    kind: crate::codegen::inliner_types::InlineKind::Text,
                    body_expr: crate::codegen::inliner_placeholder::MW_ROUTE_PATH_PLACEHOLDER.to_string(),
                    status: 504,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: false,
                    is_async: false,
                },
                has_user_call: false,
            }),
        };
        assert!(to_unresolved.has_unresolved_route_placeholders());
    }

    #[test]
    fn ip_restriction_on_error_placeholder_flags_propagate_through_static_header_mw() {
        let mut mw_var = StaticHeaderMw::default();
        mw_var.ip_restrictions.push(IpRestrictionGuard {
            get_ip_expr: "request.headers.get(\"x-ip\") ?? \"\"".to_string(),
            deny_rules: Vec::new(),
            allow_rules: Vec::new(),
            has_allow_list: false,
            on_error: Some(BodyLimitOnError {
                res: crate::codegen::inliner::InlineResponse {
                    kind: crate::codegen::inliner_types::InlineKind::Text,
                    body_expr: crate::codegen::inliner_placeholder::encode_mw_var_placeholder("tenant"),
                    status: 403,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: false,
                    is_async: false,
                },
                has_user_call: false,
                is_throw: false,
            }),
        });
        assert!(mw_var.custom_steps_use_var_placeholders());

        let mut mw_route = StaticHeaderMw::default();
        mw_route.ip_restrictions.push(IpRestrictionGuard {
            get_ip_expr: "request.headers.get(\"x-ip\") ?? \"\"".to_string(),
            deny_rules: Vec::new(),
            allow_rules: Vec::new(),
            has_allow_list: false,
            on_error: Some(BodyLimitOnError {
                res: crate::codegen::inliner::InlineResponse {
                    kind: crate::codegen::inliner_types::InlineKind::Text,
                    body_expr: crate::codegen::inliner_placeholder::MW_ROUTE_PATH_PLACEHOLDER.to_string(),
                    status: 403,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: false,
                    is_async: false,
                },
                has_user_call: false,
                is_throw: false,
            }),
        });
        assert!(mw_route.has_unresolved_route_placeholders());
    }
}
