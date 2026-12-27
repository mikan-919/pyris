//! Compile-time AOT fusion for official and custom header, auth, and CORS middlewares.

use std::collections::{BTreeMap, HashSet};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::AppIR;
use crate::jsx_aot;

#[derive(Clone)]
pub(super) struct BasicAuthGuard {
    pub(super) expected_b64: String,
    pub(super) realm: String,
    pub(super) invalid_message: String,
}

#[derive(Clone)]
pub(super) struct ZodValidatorGuard {
    pub(super) target: String,
    pub(super) schema_expr: String,
    /// True when `target == "header"` and the statically resolved `z.object(...)` shape
    /// uses exclusively lowercase header names (safe to pass `Object.fromEntries(request.headers)` directly).
    pub(super) header_all_lowercase: bool,
}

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
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TrailingSlashKind {
    Trim,
    Append,
}

#[derive(Clone, Copy)]
pub(super) struct TrailingSlashMw {
    pub(super) kind: TrailingSlashKind,
    pub(super) always_redirect: bool,
}

#[derive(Clone, Copy)]
pub(super) struct BodyLimitGuard {
    pub(super) max_size: u64,
}

#[derive(Clone)]
pub(super) struct LoggerMw {
    pub(super) fn_expr: String,
}

#[derive(Clone, Copy)]
pub(super) struct TimeoutMw {
    pub(super) duration_ms: u64,
}

#[derive(Clone)]
pub(super) struct TimingMw {
    pub(super) total: bool,
    pub(super) total_description: String,
    pub(super) auto_end: bool,
    pub(super) enabled: bool,
    pub(super) cross_origin: Option<String>,
}

#[derive(Clone)]
pub(super) struct EtagMw {
    pub(super) weak: bool,
    pub(super) retained_headers: Option<Vec<String>>,
}

#[derive(Clone)]
pub(super) struct CompressMw {
    pub(super) encoding: Option<String>,
    pub(super) threshold: u64,
}

#[derive(Clone)]
pub(super) enum JwtAuthKind {
    Hmac {
        secret: String,
        alg: String,
    },
    Jwk {
        keys_expr: Option<String>,
        jwks_uri: Option<String>,
        algs: Vec<String>,
        allow_anon: bool,
    },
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
    pub(super) allow_headers: Option<String>,
    pub(super) expose_headers: Option<String>,
    pub(super) credentials: bool,
    pub(super) max_age: Option<i64>,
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

fn parse_ip4_rule(s: &str) -> Option<Ip4Rule> {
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
pub(super) enum SomeBranch {
    Bearer(String),
    Basic(BasicAuthGuard),
    Ip(IpRestrictionGuard),
    Csrf(CsrfGuard),
    Pred(String),
}

#[derive(Debug, Clone)]
pub(super) struct MountMw {
    pub(super) handler_expr: String,
    pub(super) replace_request: bool,
    pub(super) strip_len: usize,
}

#[derive(Debug, Clone)]
pub(super) struct CacheMw {
    pub(super) cache_name: String,
    pub(super) wait: bool,
    pub(super) cache_control: Vec<(String, Option<String>)>,
    pub(super) vary: Vec<String>,
    pub(super) cacheable_status_codes: Vec<u16>,
    pub(super) log_not_available: bool,
}

#[derive(Default, Clone)]
pub(super) struct StaticHeaderMw {
    pub(super) pre: Vec<(String, String)>,
    pub(super) pre_dyn: Vec<(String, String)>,
    pub(super) post: Vec<(String, String)>,
    pub(super) post_delete: Vec<String>,
    pub(super) cors: Option<CorsMw>,
    pub(super) bearer_tokens: Vec<String>,
    pub(super) basic_auths: Vec<BasicAuthGuard>,
    pub(super) z_validators: Vec<ZodValidatorGuard>,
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
    pub(super) method_overrides: Vec<MethodOverrideMode>,
    pub(super) caches: Vec<CacheMw>,
    pub(super) mounts: Vec<MountMw>,
    pub(super) custom_steps: Vec<CustomMwStep>,
    pub(super) custom_steps_has_user_call: bool,
    pub(super) custom_steps_is_async: bool,
    /// Index in `custom_steps` of the first step that requires an async/try-catch boundary
    /// (`await`, or a user call inside an `async` middleware). Leading pure sync steps run
    /// synchronously before allocating the async IIFE/Promise.
    pub(super) custom_steps_first_async_idx: Option<usize>,
    pub(super) custom_post_steps: Vec<CustomPostStep>,
    pub(super) custom_post_has_user_call: bool,
    pub(super) custom_post_is_async: bool,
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
        };
        if let Some(CorsOrigin::Dynamic { expr_js, .. }) = self.cors.as_ref().map(|c| &c.origin) {
            if has_any_ph(expr_js) {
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
        let has_param_ph = |s: &str| {
            s.contains("__PYRIS_MW_PARAM_") || s.contains("__PYRIS_MW_ALL_PARAMS__")
        };
        self.custom_steps.iter().any(|s| match s {
            CustomMwStep::LocalConst { expr, .. } => {
                expr.contains("__PYRIS_MW_GET_") || has_param_ph(expr)
            }
            CustomMwStep::Stmt(st) => st.contains("__PYRIS_MW_GET_") || has_param_ph(st),
            CustomMwStep::Guard { cond, res, .. } => {
                cond.contains("__PYRIS_MW_GET_")
                    || has_param_ph(cond)
                    || super::inliner::inline_response_contains_token(res, "__PYRIS_MW_GET_")
                    || super::inliner::inline_response_contains_token(res, "__PYRIS_MW_PARAM_")
                    || super::inliner::inline_response_contains_token(res, "__PYRIS_MW_ALL_PARAMS__")
            }
            CustomMwStep::SetVar { expr, .. } => has_param_ph(expr),
        })
    }
}

#[derive(Default)]
pub(super) struct OfficialMwBindings {
    powered_by: HashSet<String>,
    secure_headers: HashSet<String>,
    cors: HashSet<String>,
    bearer_auth: HashSet<String>,
    basic_auth: HashSet<String>,
    zod_validator: HashSet<String>,
    hono_validator: HashSet<String>,
    pub(super) csrf: HashSet<String>,
    request_id: HashSet<String>,
    trim_trailing_slash: HashSet<String>,
    append_trailing_slash: HashSet<String>,
    body_limit: HashSet<String>,
    logger: HashSet<String>,
    timeout: HashSet<String>,
    timing: HashSet<String>,
    pub(super) timing_start: HashSet<String>,
    pub(super) timing_end: HashSet<String>,
    pub(super) timing_set: HashSet<String>,
    pub(super) timing_wrap: HashSet<String>,
    etag: HashSet<String>,
    compress: HashSet<String>,
    jwt: HashSet<String>,
    jwk: HashSet<String>,
    pretty_json: HashSet<String>,
    language_detector: HashSet<String>,
    method_not_allowed: HashSet<String>,
    ip_restriction: HashSet<String>,
    combine_every: HashSet<String>,
    combine_except: HashSet<String>,
    combine_some: HashSet<String>,
    method_override: HashSet<String>,
    cache: HashSet<String>,
    mount: HashSet<String>,
    pub(super) handler_mw_paths: std::collections::HashMap<String, String>,
    pub(super) handler_route_meta: std::collections::HashMap<String, (String, String, String)>,
    app_name: String,
    pub(super) cookie_get: HashSet<String>,
    pub(super) cookie_set: HashSet<String>,
    pub(super) cookie_delete: HashSet<String>,
    pub(super) cookie_get_signed: HashSet<String>,
    pub(super) cookie_set_signed: HashSet<String>,
    pub(super) accepts: HashSet<String>,
    pub(super) route_path_fn: HashSet<String>,
    pub(super) base_route_path_fn: HashSet<String>,
    pub(super) base_path_fn: HashSet<String>,
    pub(super) matched_routes_fn: HashSet<String>,
    pub(super) stream_fn: HashSet<String>,
    pub(super) stream_text_fn: HashSet<String>,
    pub(super) stream_sse_fn: HashSet<String>,
    pub(super) adapter_env_fn: HashSet<String>,
    pub(super) adapter_runtime_key_fn: HashSet<String>,
    pub(super) proxy_fn: HashSet<String>,
    pub(super) has_custom_not_found: bool,
    pub(super) http_exception: HashSet<String>,
    pub(super) schema_defs: std::collections::HashMap<String, String>,
}

fn eval_const_u64_expr(expr: &oxc_ast::ast::Expression<'_>) -> Option<u64> {
    use oxc_ast::ast::{BinaryOperator, Expression};
    match expr {
        Expression::NumericLiteral(n) => {
            if n.value >= 0.0 && n.value.fract() == 0.0 && n.value <= (u64::MAX as f64) {
                Some(n.value as u64)
            } else {
                None
            }
        }
        Expression::ParenthesizedExpression(p) => eval_const_u64_expr(&p.expression),
        Expression::BinaryExpression(b) => {
            let l = eval_const_u64_expr(&b.left)?;
            let r = eval_const_u64_expr(&b.right)?;
            match b.operator {
                BinaryOperator::Multiplication => l.checked_mul(r),
                BinaryOperator::Addition => l.checked_add(r),
                BinaryOperator::Subtraction => l.checked_sub(r),
                BinaryOperator::Division if r != 0 && l % r == 0 => Some(l / r),
                _ => None,
            }
        }
        _ => None,
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(super) fn is_prunable_official_mw_import(import_stmt: &str, active_code: &str) -> bool {
    use oxc_ast::ast::{ImportDeclarationSpecifier, Statement};
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, import_stmt, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ImportDeclaration(decl) = &parsed.program.body[0] else {
        return false;
    };
    let Some(src) = decl.source.value.as_str() else {
        return false;
    };
    if !matches!(
        src,
        "hono/powered-by"
            | "hono/secure-headers"
            | "hono/cors"
            | "hono/bearer-auth"
            | "hono/basic-auth"
            | "hono/cookie"
            | "hono/http-exception"
            | "hono/csrf"
            | "hono/request-id"
            | "hono/trailing-slash"
            | "hono/body-limit"
            | "hono/logger"
            | "hono/timeout"
            | "hono/timing"
            | "hono/etag"
            | "hono/compress"
            | "hono/jwt"
            | "hono/jwk"
            | "hono/pretty-json"
            | "hono/language"
            | "hono/method-not-allowed"
            | "hono/ip-restriction"
            | "hono/combine"
            | "hono/method-override"
            | "hono/cache"
            | "hono/mount"
            | "hono/factory"
            | "hono/handler"
            | "hono/accepts"
            | "hono/route"
            | "hono/streaming"
            | "hono/adapter"
            | "hono/proxy"
            | "hono/validator"
            | "@hono/zod-validator"
    ) {
        return false;
    }
    let Some(specifiers) = &decl.specifiers else {
        return false;
    };
    if specifiers.is_empty() {
        return false;
    }
    specifiers.iter().all(|spec| {
        let local = match spec {
            ImportDeclarationSpecifier::ImportSpecifier(s) => s.local.name.as_str(),
            ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => s.local.name.as_str(),
            ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => s.local.name.as_str(),
        };
        !jsx_aot::contains_ident(active_code, local)
    })
}

fn camel_to_kebab_csp(directive: &str) -> String {
    let bytes = directive.as_bytes();
    let mut out = String::with_capacity(directive.len() + 4);
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_uppercase() {
            let next_is_lower = bytes.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            let prev_is_upper = i > 0 && bytes[i - 1].is_ascii_uppercase();
            if i > 0 && (!prev_is_upper || next_is_lower) {
                out.push('-');
            }
            out.push((b + 32) as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn parse_static_csp_object(obj: &oxc_ast::ast::ObjectExpression<'_>) -> Option<String> {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, ObjectPropertyKind, PropertyKey};
    let mut parts: Vec<String> = Vec::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        let dir_name = camel_to_kebab_csp(key);
        let mut dir_val = dir_name;
        match &p.value {
            Expression::StringLiteral(s) => {
                dir_val.push(' ');
                dir_val.push_str(s.value.as_str()?);
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    let ArrayExpressionElement::StringLiteral(s) = el else {
                        return None;
                    };
                    dir_val.push(' ');
                    dir_val.push_str(s.value.as_str()?);
                }
            }
            _ => return None,
        }
        parts.push(dir_val);
    }
    Some(parts.join("; "))
}

pub(super) fn collect_official_mw_bindings(app: &AppIR) -> OfficialMwBindings {
    use oxc_ast::ast::{ImportDeclarationSpecifier, ModuleExportName, Statement};

    let mut out = OfficialMwBindings {
        app_name: app.app_name.clone(),
        has_custom_not_found: app.not_found.is_some(),
        ..Default::default()
    };
    for import_stmt in &app.passthrough_imports {
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, import_stmt, SourceType::mjs()).parse();
        if !parsed.diagnostics.is_empty() {
            continue;
        }
        for stmt in &parsed.program.body {
            let Statement::ImportDeclaration(decl) = stmt else {
                continue;
            };
            let Some(src) = decl.source.value.as_str() else {
                continue;
            };
            let Some(specifiers) = &decl.specifiers else {
                continue;
            };
            for spec in specifiers {
                let ImportDeclarationSpecifier::ImportSpecifier(named) = spec else {
                    continue;
                };
                let imported = match &named.imported {
                    ModuleExportName::IdentifierName(id) => id.name.as_str(),
                    ModuleExportName::IdentifierReference(id) => id.name.as_str(),
                    ModuleExportName::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                };
                let local = named.local.name.as_str().to_string();
                if src == "hono/powered-by" && imported == "poweredBy" {
                    out.powered_by.insert(local);
                } else if src == "hono/secure-headers" && imported == "secureHeaders" {
                    out.secure_headers.insert(local);
                } else if src == "hono/cors" && imported == "cors" {
                    out.cors.insert(local);
                } else if src == "hono/bearer-auth" && imported == "bearerAuth" {
                    out.bearer_auth.insert(local);
                } else if src == "hono/basic-auth"
                    && imported == "basicAuth"
                    && app.on_error.is_none()
                {
                    out.basic_auth.insert(local);
                } else if src == "@hono/zod-validator"
                    && imported == "zValidator"
                    && app.on_error.is_none()
                {
                    out.zod_validator.insert(local);
                } else if src == "hono/validator"
                    && imported == "validator"
                    && app.on_error.is_none()
                {
                    out.hono_validator.insert(local);
                } else if src == "hono/request-id" && imported == "requestId" {
                    out.request_id.insert(local);
                } else if src == "hono/trailing-slash" {
                    if imported == "trimTrailingSlash" {
                        out.trim_trailing_slash.insert(local);
                    } else if imported == "appendTrailingSlash" {
                        out.append_trailing_slash.insert(local);
                    }
                } else if src == "hono/body-limit"
                    && imported == "bodyLimit"
                    && app.on_error.is_none()
                {
                    out.body_limit.insert(local);
                } else if src == "hono/logger" && imported == "logger" {
                    out.logger.insert(local);
                } else if src == "hono/timeout"
                    && imported == "timeout"
                    && app.on_error.is_none()
                {
                    out.timeout.insert(local);
                } else if src == "hono/timing" {
                    match imported {
                        "timing" => {
                            out.timing.insert(local);
                        }
                        "startTime" => {
                            out.timing_start.insert(local);
                        }
                        "endTime" => {
                            out.timing_end.insert(local);
                        }
                        "setMetric" => {
                            out.timing_set.insert(local);
                        }
                        "wrapTime" => {
                            out.timing_wrap.insert(local);
                        }
                        _ => {}
                    }
                } else if src == "hono/etag" && imported == "etag" {
                    out.etag.insert(local);
                } else if src == "hono/compress" && imported == "compress" {
                    out.compress.insert(local);
                } else if src == "hono/jwt"
                    && imported == "jwt"
                    && app.on_error.is_none()
                {
                    out.jwt.insert(local);
                } else if src == "hono/jwk"
                    && imported == "jwk"
                    && app.on_error.is_none()
                {
                    out.jwk.insert(local);
                } else if src == "hono/pretty-json" && imported == "prettyJSON" {
                    out.pretty_json.insert(local);
                } else if src == "hono/language" && imported == "languageDetector" {
                    out.language_detector.insert(local);
                } else if src == "hono/method-not-allowed"
                    && imported == "methodNotAllowed"
                    && app.dynamic_stmts.is_empty()
                    && app.not_found.is_none()
                    && app.on_error.is_none()
                    && app.pending_route_imports.is_empty()
                {
                    out.method_not_allowed.insert(local);
                } else if src == "hono/ip-restriction"
                    && imported == "ipRestriction"
                    && app.on_error.is_none()
                {
                    out.ip_restriction.insert(local);
                } else if src == "hono/combine" {
                    if imported == "every" {
                        out.combine_every.insert(local);
                    } else if imported == "except" {
                        out.combine_except.insert(local);
                    } else if imported == "some" && app.on_error.is_none() {
                        out.combine_some.insert(local);
                    }
                } else if src == "hono/method-override"
                    && imported == "methodOverride"
                    && app.dynamic_stmts.is_empty()
                    && app.on_error.is_none()
                    && !app.app_name.is_empty()
                {
                    out.method_override.insert(local);
                } else if src == "hono/cache" && imported == "cache" {
                    out.cache.insert(local);
                } else if src == "hono/mount"
                    && imported == "mount"
                    && app.on_error.is_none()
                {
                    out.mount.insert(local);
                } else if src == "hono/csrf"
                    && imported == "csrf"
                    && app.on_error.is_none()
                {
                    out.csrf.insert(local);
                } else if src == "hono/http-exception"
                    && imported == "HTTPException"
                    && app.on_error.is_none()
                {
                    out.http_exception.insert(local);
                } else if src == "hono/cookie" {
                    if imported == "getCookie" {
                        out.cookie_get.insert(local);
                    } else if imported == "setCookie" {
                        out.cookie_set.insert(local);
                    } else if imported == "deleteCookie" {
                        out.cookie_delete.insert(local);
                    } else if imported == "getSignedCookie" {
                        out.cookie_get_signed.insert(local);
                    } else if imported == "setSignedCookie" {
                        out.cookie_set_signed.insert(local);
                    }
                } else if src == "hono/accepts" && imported == "accepts" {
                    out.accepts.insert(local);
                } else if src == "hono/route" {
                    match imported {
                        "routePath" => {
                            out.route_path_fn.insert(local);
                        }
                        "baseRoutePath" => {
                            out.base_route_path_fn.insert(local);
                        }
                        "basePath" => {
                            out.base_path_fn.insert(local);
                        }
                        "matchedRoutes" => {
                            out.matched_routes_fn.insert(local);
                        }
                        _ => {}
                    }
                } else if src == "hono/streaming" {
                    match imported {
                        "stream" => {
                            out.stream_fn.insert(local);
                        }
                        "streamText" => {
                            out.stream_text_fn.insert(local);
                        }
                        "streamSSE" => {
                            out.stream_sse_fn.insert(local);
                        }
                        _ => {}
                    }
                } else if src == "hono/adapter" {
                    if imported == "env" {
                        out.adapter_env_fn.insert(local);
                    } else if imported == "getRuntimeKey" {
                        out.adapter_runtime_key_fn.insert(local);
                    }
                } else if src == "hono/proxy" && imported == "proxy" {
                    out.proxy_fn.insert(local);
                }
            }
        }
    }
    for mw in &app.middlewares {
        for h in &mw.handlers {
            out.handler_mw_paths
                .insert(h.id.clone(), mw.path.raw.clone());
            out.handler_route_meta.insert(
                h.id.clone(),
                (mw.path.raw.clone(), "ALL".to_string(), mw.base_path.clone()),
            );
        }
    }
    for r in &app.routes {
        for h in &r.handlers {
            out.handler_route_meta.insert(
                h.id.clone(),
                (
                    r.path.raw.clone(),
                    r.method.as_str().to_string(),
                    r.base_path.clone(),
                ),
            );
        }
    }
    for stmt_src in app
        .passthrough_stmts
        .iter()
        .chain(app.module_scopes.iter().flat_map(|s| s.stmts.iter()))
    {
        let normalized = stmt_src
            .trim_start()
            .strip_prefix("export ")
            .unwrap_or(stmt_src);
        let alloc = Allocator::default();
        let parsed = Parser::new(&alloc, normalized, SourceType::mjs()).parse();
        if !parsed.diagnostics.is_empty() {
            continue;
        }
        for st in &parsed.program.body {
            if let Statement::VariableDeclaration(vd) = st {
                for d in &vd.declarations {
                    if let (oxc_ast::ast::BindingPattern::BindingIdentifier(id), Some(init)) =
                        (&d.id, &d.init)
                    {
                        let sp = init.span();
                        if let Some(expr_src) = normalized.get(sp.start as usize..sp.end as usize) {
                            out.schema_defs
                                .insert(id.name.as_str().to_string(), expr_src.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Returns `true` if `schema_expr` (inline or top-level `const` reference in `schema_defs`)
/// statically resolves to a `z.object({ ... })` (optionally chained with `.transform()`, `.pipe()`,
/// `.refine()`, etc.) whose declared keys are all strictly ASCII lowercase.
fn is_zod_header_schema_all_lowercase(
    schema_expr: &str,
    schema_defs: &std::collections::HashMap<String, String>,
) -> bool {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey, Statement};

    fn check_expr(
        mut expr: &Expression<'_>,
        schema_defs: &std::collections::HashMap<String, String>,
        visited: &mut HashSet<String>,
    ) -> bool {
        loop {
            while let Expression::ParenthesizedExpression(p) = expr {
                expr = &p.expression;
            }
            if let Expression::Identifier(id) = expr {
                let name = id.name.as_str();
                if !visited.insert(name.to_string()) {
                    return false;
                }
                let Some(def_src) = schema_defs.get(name) else {
                    return false;
                };
                let wrapped = format!("({def_src});");
                let alloc = Allocator::default();
                let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
                if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
                    return false;
                }
                let Statement::ExpressionStatement(es) = &parsed.program.body[0] else {
                    return false;
                };
                return check_expr(&es.expression, schema_defs, visited);
            }
            let Expression::CallExpression(call) = expr else {
                return false;
            };
            let mut callee = &call.callee;
            while let Expression::ParenthesizedExpression(p) = callee {
                callee = &p.expression;
            }
            let Expression::StaticMemberExpression(mem) = callee else {
                return false;
            };
            let method = mem.property.name.as_str();
            let mut recv = &mem.object;
            while let Expression::ParenthesizedExpression(p) = recv {
                recv = &p.expression;
            }
            if method == "object"
                || method == "strictObject"
                || method == "looseObject"
            {
                if !matches!(recv, Expression::Identifier(_)) || call.arguments.len() != 1 {
                    return false;
                }
                let Some(mut arg) = call.arguments[0].as_expression() else {
                    return false;
                };
                while let Expression::ParenthesizedExpression(p) = arg {
                    arg = &p.expression;
                };
                let Expression::ObjectExpression(obj) = arg else {
                    return false;
                };
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return false;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                            let Some(v) = s.value.as_str() else {
                                return false;
                            };
                            v
                        }
                        _ => return false,
                    };
                    if key.bytes().any(|b| b.is_ascii_uppercase()) {
                        return false;
                    }
                }
                return true;
            }
            if matches!(
                method,
                "transform"
                    | "pipe"
                    | "refine"
                    | "superRefine"
                    | "check"
                    | "overwrite"
                    | "readonly"
                    | "describe"
                    | "meta"
                    | "brand"
                    | "strict"
                    | "passthrough"
                    | "strip"
            ) {
                expr = recv;
                continue;
            }
            return false;
        }
    }

    let wrapped = format!("({schema_expr});");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return false;
    }
    let Statement::ExpressionStatement(es) = &parsed.program.body[0] else {
        return false;
    };
    let mut visited = HashSet::new();
    check_expr(&es.expression, schema_defs, &mut visited)
}

/// Detect pure static-header middlewares:
/// 1. Official `poweredBy()` / `poweredBy({ serverName: "..." })` from `hono/powered-by`
/// 2. Official `secureHeaders()` (default options) from `hono/secure-headers`
/// 3. Inline `async (c, next) => { [c.header("k", "v");]* await next(); [c.header("k", "v");]* }`
/// so they can be fused into pre-allocated ResponseInit objects at compile time.
pub(super) fn extract_static_header_middleware(
    js_code: &str,
    official: &OfficialMwBindings,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, ObjectPropertyKind, PropertyKey, Statement,
    };

    let wrapped = format!("({js_code});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let expr = match &stmt.expression {
        Expression::ParenthesizedExpression(p) => &p.expression,
        other => other,
    };

    // Official middleware factory calls: poweredBy(...) / secureHeaders()
    if let Expression::CallExpression(call) = expr {
        if let Expression::Identifier(callee) = &call.callee {
            let name = callee.name.as_str();
            if official.powered_by.contains(name) {
                if call.arguments.is_empty() {
                    return Some(StaticHeaderMw {
                        post: vec![("x-powered-by".to_string(), "Hono".to_string())],
                        ..Default::default()
                    });
                }
                if call.arguments.len() == 1 {
                    if let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    {
                        let mut server_name: Option<String> = None;
                        let mut valid = true;
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                valid = false;
                                break;
                            };
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => {
                                    valid = false;
                                    break;
                                }
                            };
                            if key == "serverName" {
                                if let Expression::StringLiteral(s) = &p.value {
                                    server_name = s.value.as_str().map(|v| v.to_string());
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else {
                                valid = false;
                                break;
                            }
                        }
                        if valid {
                            return Some(StaticHeaderMw {
                                post: vec![(
                                    "x-powered-by".to_string(),
                                    server_name.unwrap_or_else(|| "Hono".to_string()),
                                )],
                                ..Default::default()
                            });
                        }
                    }
                }
                return None;
            }
            // Official `secureHeaders()` and `secureHeaders({ ... })` from `hono/secure-headers`
            if official.secure_headers.contains(name) && call.arguments.len() <= 1 {
                const HEADERS_SPEC: [(&str, &str, &str, bool); 12] = [
                    ("crossOriginEmbedderPolicy", "cross-origin-embedder-policy", "require-corp", false),
                    ("crossOriginResourcePolicy", "cross-origin-resource-policy", "same-origin", true),
                    ("crossOriginOpenerPolicy", "cross-origin-opener-policy", "same-origin", true),
                    ("originAgentCluster", "origin-agent-cluster", "?1", true),
                    ("referrerPolicy", "referrer-policy", "no-referrer", true),
                    ("strictTransportSecurity", "strict-transport-security", "max-age=15552000; includeSubDomains", true),
                    ("xContentTypeOptions", "x-content-type-options", "nosniff", true),
                    ("xDnsPrefetchControl", "x-dns-prefetch-control", "off", true),
                    ("xDownloadOptions", "x-download-options", "noopen", true),
                    ("xFrameOptions", "x-frame-options", "SAMEORIGIN", true),
                    ("xPermittedCrossDomainPolicies", "x-permitted-cross-domain-policies", "none", true),
                    ("xXssProtection", "x-xss-protection", "0", true),
                ];
                let mut hdr_vals: Vec<Option<String>> = HEADERS_SPEC
                    .iter()
                    .map(|(_, _, def_val, enabled)| {
                        if *enabled {
                            Some((*def_val).to_string())
                        } else {
                            None
                        }
                    })
                    .collect();
                let mut remove_powered_by = true;
                let mut csp: Option<String> = None;
                let mut csp_ro: Option<String> = None;
                let mut valid = true;

                if call.arguments.len() == 1 {
                    if let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    {
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                valid = false;
                                break;
                            };
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => {
                                    valid = false;
                                    break;
                                }
                            };
                            if let Some(idx) =
                                HEADERS_SPEC.iter().position(|(opt, _, _, _)| *opt == key)
                            {
                                match &p.value {
                                    Expression::BooleanLiteral(b) => {
                                        hdr_vals[idx] = if b.value {
                                            Some(HEADERS_SPEC[idx].2.to_string())
                                        } else {
                                            None
                                        };
                                    }
                                    Expression::StringLiteral(s) => {
                                        if let Some(v) = s.value.as_str() {
                                            hdr_vals[idx] = Some(v.to_string());
                                        } else {
                                            valid = false;
                                            break;
                                        }
                                    }
                                    _ => {
                                        valid = false;
                                        break;
                                    }
                                }
                            } else if key == "removePoweredBy" {
                                if let Expression::BooleanLiteral(b) = &p.value {
                                    remove_powered_by = b.value;
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else if key == "overwrite" {
                                if !matches!(&p.value, Expression::BooleanLiteral(b) if b.value) {
                                    valid = false;
                                    break;
                                }
                            } else if key == "contentSecurityPolicy" {
                                if let Expression::ObjectExpression(csp_obj) = &p.value {
                                    if let Some(val) = parse_static_csp_object(csp_obj) {
                                        csp = Some(val);
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else if key == "contentSecurityPolicyReportOnly" {
                                if let Expression::ObjectExpression(csp_obj) = &p.value {
                                    if let Some(val) = parse_static_csp_object(csp_obj) {
                                        csp_ro = Some(val);
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                } else {
                                    valid = false;
                                    break;
                                }
                            } else {
                                valid = false;
                                break;
                            }
                        }
                    } else {
                        valid = false;
                    }
                }
                if valid {
                    let mut post = Vec::new();
                    for (idx, val_opt) in hdr_vals.into_iter().enumerate() {
                        if let Some(v) = val_opt {
                            post.push((HEADERS_SPEC[idx].1.to_string(), v));
                        }
                    }
                    if let Some(v) = csp {
                        post.push(("content-security-policy".to_string(), v));
                    }
                    if let Some(v) = csp_ro {
                        post.push(("content-security-policy-report-only".to_string(), v));
                    }
                    return Some(StaticHeaderMw {
                        post,
                        post_delete: if remove_powered_by {
                            vec!["x-powered-by".into()]
                        } else {
                            Vec::new()
                        },
                        ..Default::default()
                    });
                }
                return None;
            }
            // Round 25: Full official `cors(options?)` from `hono/cors` AOT fusion (non-OPTIONS + OPTIONS preflight)
            if official.cors.contains(name) && call.arguments.len() <= 1 {
                let mut origin = CorsOrigin::Any;
                let mut allow_methods = "GET,HEAD,PUT,POST,DELETE,PATCH,QUERY".to_string();
                let mut allow_headers: Option<String> = None;
                let mut expose_headers: Option<String> = None;
                let mut credentials = false;
                let mut max_age: Option<i64> = None;
                let mut valid = true;

                if let Some(arg0) = call.arguments.first() {
                    if let Some(Expression::ObjectExpression(obj)) = arg0.as_expression() {
                        for prop in &obj.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                valid = false;
                                break;
                            };
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => "",
                            };
                            match key {
                                "origin" => match &p.value {
                                    Expression::StringLiteral(s) => {
                                        if let Some(v) = s.value.as_str() {
                                            origin = if v == "*" {
                                                CorsOrigin::Any
                                            } else {
                                                CorsOrigin::Single(v.to_string())
                                            };
                                        } else {
                                            valid = false;
                                            break;
                                        }
                                    }
                                    Expression::ArrayExpression(arr) => {
                                        let mut list = Vec::with_capacity(arr.elements.len());
                                        for el in &arr.elements {
                                            if let Some(Expression::StringLiteral(s)) =
                                                el.as_expression()
                                            {
                                                if let Some(v) = s.value.as_str() {
                                                    list.push(v.to_string());
                                                } else {
                                                    valid = false;
                                                    break;
                                                }
                                            } else {
                                                valid = false;
                                                break;
                                            }
                                        }
                                        if !valid {
                                            break;
                                        }
                                        origin = CorsOrigin::List(list);
                                    }
                                    other => {
                                        if let Some(cb) = super::inliner::rewrite_mw_callback_fn(
                                            other,
                                            &["__PYRIS_CORS_ORIGIN__"],
                                            Some(official),
                                            &wrapped,
                                        ) {
                                            origin = CorsOrigin::Dynamic {
                                                expr_js: cb.expr_js,
                                                is_async: cb.is_async,
                                                has_user_call: cb.has_user_call,
                                            };
                                        } else {
                                            valid = false;
                                            break;
                                        }
                                    }
                                },
                                "allowMethods" => {
                                    if let Expression::ArrayExpression(arr) = &p.value {
                                        let mut list = Vec::with_capacity(arr.elements.len());
                                        for el in &arr.elements {
                                            if let Some(Expression::StringLiteral(s)) =
                                                el.as_expression()
                                            {
                                                if let Some(v) = s.value.as_str() {
                                                    list.push(v.to_string());
                                                } else {
                                                    valid = false;
                                                    break;
                                                }
                                            } else {
                                                valid = false;
                                                break;
                                            }
                                        }
                                        if !valid {
                                            break;
                                        }
                                        allow_methods = list.join(",");
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "allowHeaders" => {
                                    if let Expression::ArrayExpression(arr) = &p.value {
                                        let mut list = Vec::with_capacity(arr.elements.len());
                                        for el in &arr.elements {
                                            if let Some(Expression::StringLiteral(s)) =
                                                el.as_expression()
                                            {
                                                if let Some(v) = s.value.as_str() {
                                                    list.push(v.to_string());
                                                } else {
                                                    valid = false;
                                                    break;
                                                }
                                            } else {
                                                valid = false;
                                                break;
                                            }
                                        }
                                        if !valid {
                                            break;
                                        }
                                        allow_headers = if list.is_empty() {
                                            None
                                        } else {
                                            Some(list.join(","))
                                        };
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "exposeHeaders" => {
                                    if let Expression::ArrayExpression(arr) = &p.value {
                                        let mut list = Vec::with_capacity(arr.elements.len());
                                        for el in &arr.elements {
                                            if let Some(Expression::StringLiteral(s)) =
                                                el.as_expression()
                                            {
                                                if let Some(v) = s.value.as_str() {
                                                    list.push(v.to_string());
                                                } else {
                                                    valid = false;
                                                    break;
                                                }
                                            } else {
                                                valid = false;
                                                break;
                                            }
                                        }
                                        if !valid {
                                            break;
                                        }
                                        expose_headers = if list.is_empty() {
                                            None
                                        } else {
                                            Some(list.join(","))
                                        };
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "credentials" => {
                                    if let Expression::BooleanLiteral(b) = &p.value {
                                        credentials = b.value;
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                "maxAge" => {
                                    if let Expression::NumericLiteral(n) = &p.value {
                                        if n.value >= 0.0 && n.value.fract() == 0.0 {
                                            max_age = Some(n.value as i64);
                                        } else {
                                            valid = false;
                                            break;
                                        }
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                _ => {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                    } else {
                        valid = false;
                    }
                }
                if valid {
                    return Some(StaticHeaderMw {
                        cors: Some(CorsMw {
                            origin,
                            allow_methods,
                            allow_headers,
                            expose_headers,
                            credentials,
                            max_age,
                        }),
                        ..Default::default()
                    });
                }
                return None;
            }
            // Optimization 45 & v1.1.0: Official `bearerAuth({ token | verifyToken, realm?, prefix?, headerName?, ... })`
            if official.bearer_auth.contains(name) && call.arguments.len() == 1 {
                if let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression() {
                    if obj.properties.len() == 1 {
                        if let ObjectPropertyKind::ObjectProperty(p) = &obj.properties[0] {
                            let key = match &p.key {
                                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                PropertyKey::StaticStringLiteral(s)
                                | PropertyKey::StringLiteral(s) => s.value.as_str().unwrap_or(""),
                                _ => "",
                            };
                            if key == "token" {
                                if let Expression::StringLiteral(s) = &p.value {
                                    if let Some(tok) = s.value.as_str() {
                                        return Some(StaticHeaderMw {
                                            bearer_tokens: vec![tok.to_string()],
                                            ..Default::default()
                                        });
                                    }
                                }
                            }
                        }
                    }
                    return extract_bearer_auth_extended(obj, official, &wrapped);
                }
                return None;
            }
            // Round 13 & v1.1.0: Official `basicAuth({ username/password | verifyUser, realm?, invalidUserMessage?, onAuthSuccess? })`
            if official.basic_auth.contains(name) && call.arguments.len() == 1 {
                if let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression() {
                    let mut username: Option<String> = None;
                    let mut password: Option<String> = None;
                    let mut realm: Option<String> = None;
                    let mut invalid_message: Option<String> = None;
                    let mut valid_static = true;
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            valid_static = false;
                            break;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str().unwrap_or("")
                            }
                            _ => {
                                valid_static = false;
                                break;
                            }
                        };
                        let Expression::StringLiteral(s) = &p.value else {
                            valid_static = false;
                            break;
                        };
                        let Some(val) = s.value.as_str() else {
                            valid_static = false;
                            break;
                        };
                        match key {
                            "username" => username = Some(val.to_string()),
                            "password" => password = Some(val.to_string()),
                            "realm" => realm = Some(val.to_string()),
                            "invalidUserMessage" => invalid_message = Some(val.to_string()),
                            _ => {
                                valid_static = false;
                                break;
                            }
                        }
                    }
                    if valid_static {
                        if let (Some(u), Some(p)) = (username, password) {
                            let expected_b64 = encode_base64(format!("{u}:{p}").as_bytes());
                            return Some(StaticHeaderMw {
                                basic_auths: vec![BasicAuthGuard {
                                    expected_b64,
                                    realm: realm.unwrap_or_else(|| "Secure Area".to_string()),
                                    invalid_message: invalid_message
                                        .unwrap_or_else(|| "Unauthorized".to_string()),
                                }],
                                ..Default::default()
                            });
                        }
                    }
                    return extract_basic_auth_extended(obj, official, &wrapped);
                }
                return None;
            } else if official.zod_validator.contains(name) {
                if call.arguments.len() != 2 {
                    return None;
                }
                let Some(Expression::StringLiteral(target_lit)) =
                    call.arguments[0].as_expression()
                else {
                    return None;
                };
                let target = target_lit.value.as_str()?;
                if !matches!(target, "json" | "query" | "param" | "header" | "cookie") {
                    return None;
                }
                let schema_arg = call.arguments[1].as_expression()?;
                let sp = schema_arg.span();
                let schema_expr = wrapped.get(sp.start as usize..sp.end as usize)?.to_string();
                let header_all_lowercase = target == "header"
                    && is_zod_header_schema_all_lowercase(&schema_expr, &official.schema_defs);
                return Some(StaticHeaderMw {
                    z_validators: vec![ZodValidatorGuard {
                        target: target.to_string(),
                        schema_expr,
                        header_all_lowercase,
                    }],
                    ..Default::default()
                });
            } else if official.hono_validator.contains(name) {
                if call.arguments.len() != 2 {
                    return None;
                }
                let Some(Expression::StringLiteral(target_lit)) =
                    call.arguments[0].as_expression()
                else {
                    return None;
                };
                let target = target_lit.value.as_str()?;
                if !matches!(target, "json" | "query" | "param" | "header" | "cookie") {
                    return None;
                }
                let fn_arg = call.arguments[1].as_expression()?;
                let guard = parse_hono_validator_fn(target, fn_arg, official, &wrapped)?;
                return Some(StaticHeaderMw {
                    hono_validators: vec![guard],
                    ..Default::default()
                });
            } else if official.csrf.contains(name) && call.arguments.len() <= 1 {
                const VALID_SFS: [&str; 4] = ["same-origin", "same-site", "none", "cross-site"];
                let parse_str_or_arr = |e: &Expression<'_>| -> Option<Vec<String>> {
                    match e {
                        Expression::StringLiteral(s) => Some(vec![s.value.as_str()?.to_string()]),
                        Expression::ArrayExpression(arr) => {
                            let mut vals = Vec::with_capacity(arr.elements.len());
                            for el in &arr.elements {
                                let oxc_ast::ast::ArrayExpressionElement::StringLiteral(s) = el else {
                                    return None;
                                };
                                vals.push(s.value.as_str()?.to_string());
                            }
                            Some(vals)
                        }
                        _ => None,
                    }
                };
                let mut origins: Option<Vec<String>> = None;
                let mut origin_cb: Option<super::inliner::MwCallbackExpr> = None;
                let mut sec_fetch_sites: Option<Vec<String>> = None;
                let mut sec_fetch_site_cb: Option<super::inliner::MwCallbackExpr> = None;
                if call.arguments.len() == 1 {
                    let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str()?
                            }
                            _ => return None,
                        };
                        match key {
                            "origin" => {
                                if let Some(list) = parse_str_or_arr(&p.value) {
                                    origins = Some(list);
                                    origin_cb = None;
                                } else {
                                    let cb = super::inliner::rewrite_mw_callback_fn(
                                        &p.value,
                                        &["__PYRIS_CSRF_ORIGIN__"],
                                        Some(official),
                                        &wrapped,
                                    )?;
                                    origin_cb = Some(cb);
                                    origins = None;
                                }
                            }
                            "secFetchSite" => {
                                if let Some(raw) = parse_str_or_arr(&p.value) {
                                    let filtered: Vec<String> = raw
                                        .into_iter()
                                        .filter(|v| VALID_SFS.contains(&v.as_str()))
                                        .collect();
                                    sec_fetch_sites = Some(filtered);
                                    sec_fetch_site_cb = None;
                                } else {
                                    let cb = super::inliner::rewrite_mw_callback_fn(
                                        &p.value,
                                        &["__PYRIS_CSRF_SFS__"],
                                        Some(official),
                                        &wrapped,
                                    )?;
                                    sec_fetch_site_cb = Some(cb);
                                    sec_fetch_sites = None;
                                }
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    csrf_guards: vec![CsrfGuard {
                        origins,
                        origin_cb,
                        sec_fetch_sites: sec_fetch_sites
                            .unwrap_or_else(|| vec!["same-origin".to_string()]),
                        sec_fetch_site_cb,
                    }],
                    ..Default::default()
                });
            } else if official.request_id.contains(name) && call.arguments.len() <= 1 {
                let mut limit_length: usize = 255;
                let mut header_name: Option<String> = Some("X-Request-Id".to_string());
                if call.arguments.len() == 1 {
                    let Some(Expression::ObjectExpression(obj)) =
                        call.arguments[0].as_expression()
                    else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str()?
                            }
                            _ => return None,
                        };
                        match key {
                            "limitLength" => {
                                let Expression::NumericLiteral(n) = &p.value else {
                                    return None;
                                };
                                if n.value < 0.0 || n.value.fract() != 0.0 {
                                    return None;
                                }
                                limit_length = n.value as usize;
                            }
                            "headerName" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                let v = s.value.as_str()?;
                                header_name = if v.is_empty() {
                                    None
                                } else {
                                    Some(v.to_string())
                                };
                            }
                            // `generator` or unknown options fall back to runtime requestId()
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    request_ids: vec![RequestIdMw {
                        limit_length,
                        header_name,
                    }],
                    ..Default::default()
                });
            }
            if official.trim_trailing_slash.contains(name)
                || official.append_trailing_slash.contains(name)
            {
                let kind = if official.trim_trailing_slash.contains(name) {
                    TrailingSlashKind::Trim
                } else {
                    TrailingSlashKind::Append
                };
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut always_redirect = false;
                if let Some(arg0) = call.arguments.first() {
                    let Some(Expression::ObjectExpression(obj)) = arg0.as_expression() else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str()?
                            }
                            _ => return None,
                        };
                        match key {
                            "alwaysRedirect" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                always_redirect = b.value;
                            }
                            // `skip` or unknown options fall back to Hono runtime
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    trailing_slashes: vec![TrailingSlashMw {
                        kind,
                        always_redirect,
                    }],
                    ..Default::default()
                });
            }
            if official.body_limit.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression()
                else {
                    return None;
                };
                let mut max_size: Option<u64> = None;
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                            s.value.as_str()?
                        }
                        _ => return None,
                    };
                    match key {
                        "maxSize" => {
                            max_size = eval_const_u64_expr(&p.value);
                            if max_size.is_none() {
                                return None;
                            }
                        }
                        // custom `onError` or unknown options fall back to Hono runtime
                        _ => return None,
                    }
                }
                let max_size = max_size?;
                return Some(StaticHeaderMw {
                    body_limits: vec![BodyLimitGuard { max_size }],
                    ..Default::default()
                });
            }
            if official.logger.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let fn_expr = if call.arguments.is_empty() {
                    "console.log".to_string()
                } else {
                    let arg_expr = call.arguments[0].as_expression()?;
                    let sp = arg_expr.span();
                    wrapped[sp.start as usize..sp.end as usize].trim().to_string()
                };
                return Some(StaticHeaderMw {
                    loggers: vec![LoggerMw { fn_expr }],
                    ..Default::default()
                });
            }
            if official.timeout.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let arg_expr = call.arguments[0].as_expression()?;
                let duration_ms = eval_const_u64_expr(arg_expr)?;
                if duration_ms == 0 {
                    return None;
                }
                return Some(StaticHeaderMw {
                    timeouts: vec![TimeoutMw { duration_ms }],
                    ..Default::default()
                });
            }
            if official.timing.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut total = true;
                let mut total_description = "Total Response Time".to_string();
                let mut auto_end = true;
                let mut enabled = true;
                let mut cross_origin: Option<String> = None;
                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "total" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                total = b.value;
                            }
                            "totalDescription" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                total_description = s.value.as_str()?.to_string();
                            }
                            "autoEnd" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                auto_end = b.value;
                            }
                            "enabled" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                enabled = b.value;
                            }
                            "crossOrigin" => match &p.value {
                                Expression::BooleanLiteral(b) => {
                                    cross_origin = if b.value { Some("*".to_string()) } else { None };
                                }
                                Expression::StringLiteral(s) => {
                                    let sv = s.value.as_str()?;
                                    cross_origin = if sv.is_empty() { None } else { Some(sv.to_string()) };
                                }
                                _ => return None,
                            },
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    timings: vec![TimingMw {
                        total,
                        total_description,
                        auto_end,
                        enabled,
                        cross_origin,
                    }],
                    ..Default::default()
                });
            }
            if official.etag.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut weak = false;
                let mut retained_headers: Option<Vec<String>> = None;
                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "weak" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                weak = b.value;
                            }
                            "retainedHeaders" => {
                                let Expression::ArrayExpression(arr) = &p.value else {
                                    return None;
                                };
                                let mut list = Vec::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    let Expression::StringLiteral(s) = el.as_expression()? else {
                                        return None;
                                    };
                                    list.push(s.value.as_str()?.to_ascii_lowercase());
                                }
                                retained_headers = Some(list);
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    etags: vec![EtagMw {
                        weak,
                        retained_headers,
                    }],
                    ..Default::default()
                });
            }
            if official.compress.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut encoding: Option<String> = None;
                let mut threshold: u64 = 1024;
                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "encoding" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                let v = s.value.as_str()?;
                                if v != "gzip" && v != "deflate" {
                                    return None;
                                }
                                encoding = Some(v.to_string());
                            }
                            "threshold" => {
                                threshold = eval_const_u64_expr(&p.value)?;
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    compresses: vec![CompressMw {
                        encoding,
                        threshold,
                    }],
                    ..Default::default()
                });
            }
            if official.cache.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let Expression::ObjectExpression(obj) = call.arguments[0].as_expression()? else {
                    return None;
                };
                let mut cache_name: Option<String> = None;
                let mut wait = false;
                let mut cache_control: Vec<(String, Option<String>)> = Vec::new();
                let mut vary: Vec<String> = Vec::new();
                let mut cacheable_status_codes: Vec<u16> = vec![200];
                let mut log_not_available = true;
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    match key {
                        "cacheName" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            cache_name = Some(s.value.as_str()?.to_string());
                        }
                        "wait" => match &p.value {
                            Expression::BooleanLiteral(b) => wait = b.value,
                            Expression::Identifier(id) if id.name == "undefined" => wait = false,
                            _ => return None,
                        },
                        "cacheControl" => match &p.value {
                            Expression::StringLiteral(s) => {
                                let raw = s.value.as_str()?;
                                if !raw.is_empty() {
                                    cache_control.clear();
                                    for d in raw.split(',') {
                                        let trimmed = d.trim();
                                        let mut it = trimmed.splitn(2, '=');
                                        let dn = it.next().unwrap_or("").to_ascii_lowercase();
                                        let dv = it
                                            .next()
                                            .filter(|v| !v.is_empty())
                                            .map(|v| v.to_ascii_lowercase());
                                        cache_control.push((dn, dv));
                                    }
                                }
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {}
                            _ => return None,
                        },
                        "vary" => match &p.value {
                            Expression::StringLiteral(s) => {
                                vary.clear();
                                for d in s.value.as_str()?.split(',') {
                                    let norm = d.trim().to_ascii_lowercase();
                                    if norm == "*" {
                                        return None;
                                    }
                                    if !norm.is_empty() && !vary.contains(&norm) {
                                        vary.push(norm);
                                    }
                                }
                            }
                            Expression::ArrayExpression(arr) => {
                                vary.clear();
                                for el in &arr.elements {
                                    let Expression::StringLiteral(s) = el.as_expression()? else {
                                        return None;
                                    };
                                    let norm = s.value.as_str()?.trim().to_ascii_lowercase();
                                    if norm == "*" {
                                        return None;
                                    }
                                    if !norm.is_empty() && !vary.contains(&norm) {
                                        vary.push(norm);
                                    }
                                }
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {}
                            Expression::NullLiteral(_) => {}
                            _ => return None,
                        },
                        "cacheableStatusCodes" => match &p.value {
                            Expression::ArrayExpression(arr) => {
                                let mut codes = Vec::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    let v = eval_const_u64_expr(el.as_expression()?)?;
                                    if v > 999 {
                                        return None;
                                    }
                                    let c = v as u16;
                                    if !codes.contains(&c) {
                                        codes.push(c);
                                    }
                                }
                                cacheable_status_codes = codes;
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {}
                            _ => return None,
                        },
                        "onCacheNotAvailable" => match &p.value {
                            Expression::BooleanLiteral(b) if !b.value => {
                                log_not_available = false;
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {
                                log_not_available = true;
                            }
                            _ => return None,
                        },
                        "maxQueryBodySize" => {
                            let _ = eval_const_u64_expr(&p.value)?;
                        }
                        _ => return None,
                    }
                }
                let cache_name = cache_name?;
                return Some(StaticHeaderMw {
                    caches: vec![CacheMw {
                        cache_name,
                        wait,
                        cache_control,
                        vary,
                        cacheable_status_codes,
                        log_not_available,
                    }],
                    ..Default::default()
                });
            }
            if official.mount.contains(name) {
                if call.arguments.is_empty() || call.arguments.len() > 2 {
                    return None;
                }
                let handler_arg = call.arguments[0].as_expression()?;
                let span = oxc_span::GetSpan::span(handler_arg);
                let handler_expr = wrapped
                    .get(span.start as usize..span.end as usize)?
                    .to_string();
                let mut replace_request = true;
                if let Some(opt_arg) = call.arguments.get(1) {
                    let Expression::ObjectExpression(obj) = opt_arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "replaceRequest" => match &p.value {
                                Expression::BooleanLiteral(b) if !b.value => {
                                    replace_request = false;
                                }
                                Expression::Identifier(id) if id.name == "undefined" => {
                                    replace_request = true;
                                }
                                _ => return None,
                            },
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    mounts: vec![MountMw {
                        handler_expr,
                        replace_request,
                        strip_len: 0,
                    }],
                    ..Default::default()
                });
            }
            let is_jwt = official.jwt.contains(name);
            let is_jwk = official.jwk.contains(name);
            if (is_jwt || is_jwk) && call.arguments.len() == 1 {
                let Expression::ObjectExpression(obj) = call.arguments[0].as_expression()? else {
                    return None;
                };
                let mut secret: Option<String> = None;
                let mut alg: Option<String> = None;
                let mut keys_expr: Option<String> = None;
                let mut jwks_uri: Option<String> = None;
                let mut jwk_algs: Option<Vec<String>> = None;
                let mut allow_anon = false;
                let mut header_name = "authorization".to_string();
                let mut cookie: Option<String> = None;
                let mut realm: Option<String> = None;
                let mut nbf = true;
                let mut exp = true;
                let mut iat = true;
                let mut iss: Option<String> = None;
                let mut aud: Option<Vec<String>> = None;
                let mut typ: Option<String> = None;
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    match key {
                        "secret" if is_jwt => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            let v = s.value.as_str()?;
                            if v.is_empty() {
                                return None;
                            }
                            secret = Some(v.to_string());
                        }
                        "alg" if is_jwt => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            let v = s.value.as_str()?;
                            if !matches!(v, "HS256" | "HS384" | "HS512") {
                                return None;
                            }
                            alg = Some(v.to_string());
                        }
                        "keys" if is_jwk => match &p.value {
                            Expression::ArrayExpression(arr) => {
                                let slice = wrapped.get(arr.span.start as usize..arr.span.end as usize)?;
                                keys_expr = Some(slice.to_string());
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {}
                            _ => return None,
                        },
                        "jwks_uri" if is_jwk => match &p.value {
                            Expression::StringLiteral(s) => {
                                let v = s.value.as_str()?;
                                if v.is_empty() {
                                    return None;
                                }
                                jwks_uri = Some(v.to_string());
                            }
                            Expression::Identifier(id) if id.name == "undefined" => {}
                            _ => return None,
                        },
                        "alg" if is_jwk => {
                            let Expression::ArrayExpression(arr) = &p.value else {
                                return None;
                            };
                            let mut list = Vec::with_capacity(arr.elements.len());
                            for el in &arr.elements {
                                let Expression::StringLiteral(s) = el.as_expression()? else {
                                    return None;
                                };
                                let v = s.value.as_str()?;
                                if !matches!(
                                    v,
                                    "RS256"
                                        | "RS384"
                                        | "RS512"
                                        | "PS256"
                                        | "PS384"
                                        | "PS512"
                                        | "ES256"
                                        | "ES384"
                                        | "ES512"
                                        | "EdDSA"
                                ) {
                                    return None;
                                }
                                list.push(v.to_string());
                            }
                            jwk_algs = Some(list);
                        }
                        "allow_anon" if is_jwk => match &p.value {
                            Expression::BooleanLiteral(b) => allow_anon = b.value,
                            Expression::Identifier(id) if id.name == "undefined" => {
                                allow_anon = false;
                            }
                            _ => return None,
                        },
                        "headerName" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            let v = s.value.as_str()?;
                            if v.is_empty() {
                                return None;
                            }
                            header_name = v.to_ascii_lowercase();
                        }
                        "cookie" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            let v = s.value.as_str()?;
                            if v.is_empty() {
                                return None;
                            }
                            cookie = Some(v.to_string());
                        }
                        "realm" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            realm = Some(s.value.as_str()?.to_string());
                        }
                        "verification" => {
                            let Expression::ObjectExpression(vobj) = &p.value else {
                                return None;
                            };
                            for vp in &vobj.properties {
                                let ObjectPropertyKind::ObjectProperty(vp) = vp else {
                                    return None;
                                };
                                let vkey = match &vp.key {
                                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                    PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                    _ => return None,
                                };
                                match vkey {
                                    "nbf" => {
                                        let Expression::BooleanLiteral(b) = &vp.value else {
                                            return None;
                                        };
                                        nbf = b.value;
                                    }
                                    "exp" => {
                                        let Expression::BooleanLiteral(b) = &vp.value else {
                                            return None;
                                        };
                                        exp = b.value;
                                    }
                                    "iat" => {
                                        let Expression::BooleanLiteral(b) = &vp.value else {
                                            return None;
                                        };
                                        iat = b.value;
                                    }
                                    "iss" => {
                                        let Expression::StringLiteral(s) = &vp.value else {
                                            return None;
                                        };
                                        iss = Some(s.value.as_str()?.to_string());
                                    }
                                    "typ" => {
                                        let Expression::StringLiteral(s) = &vp.value else {
                                            return None;
                                        };
                                        let raw = s.value.as_str()?.to_ascii_lowercase();
                                        let norm = raw
                                            .strip_prefix("application/")
                                            .unwrap_or(&raw)
                                            .to_string();
                                        typ = Some(norm);
                                    }
                                    "aud" => match &vp.value {
                                        Expression::StringLiteral(s) => {
                                            aud = Some(vec![s.value.as_str()?.to_string()]);
                                        }
                                        Expression::ArrayExpression(arr) => {
                                            let mut list = Vec::with_capacity(arr.elements.len());
                                            for el in &arr.elements {
                                                let Expression::StringLiteral(s) =
                                                    el.as_expression()?
                                                else {
                                                    return None;
                                                };
                                                list.push(s.value.as_str()?.to_string());
                                            }
                                            aud = Some(list);
                                        }
                                        _ => return None,
                                    },
                                    _ => return None,
                                }
                            }
                        }
                        _ => return None,
                    }
                }
                if is_jwt {
                    if let (Some(secret), Some(alg)) = (secret, alg) {
                        return Some(StaticHeaderMw {
                            jwt_auths: vec![JwtAuthGuard {
                                kind: JwtAuthKind::Hmac { secret, alg },
                                header_name,
                                cookie,
                                realm,
                                nbf,
                                exp,
                                iat,
                                iss,
                                aud,
                                typ,
                            }],
                            ..Default::default()
                        });
                    }
                } else if is_jwk {
                    if (keys_expr.is_some() || jwks_uri.is_some()) && jwk_algs.is_some() {
                        return Some(StaticHeaderMw {
                            jwt_auths: vec![JwtAuthGuard {
                                kind: JwtAuthKind::Jwk {
                                    keys_expr,
                                    jwks_uri,
                                    algs: jwk_algs.unwrap(),
                                    allow_anon,
                                },
                                header_name,
                                cookie,
                                realm,
                                nbf,
                                exp,
                                iat,
                                iss,
                                aud,
                                typ,
                            }],
                            ..Default::default()
                        });
                    }
                }
            }
            if official.pretty_json.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut space: u64 = 2;
                let mut query = "pretty".to_string();
                let mut force = false;
                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "space" => {
                                space = eval_const_u64_expr(&p.value)?;
                            }
                            "query" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                query = s.value.as_str()?.to_string();
                            }
                            "force" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                force = b.value;
                            }
                            _ => return None,
                        }
                    }
                }
                return Some(StaticHeaderMw {
                    pretty_jsons: vec![PrettyJsonMw {
                        space,
                        query,
                        force,
                    }],
                    ..Default::default()
                });
            }
            if official.language_detector.contains(name) {
                if call.arguments.len() > 1 {
                    return None;
                }
                let mut supported = vec!["en".to_string()];
                let mut fallback = "en".to_string();
                let mut order = "qch".to_string();
                let mut lookup_query = "lang".to_string();
                let mut lookup_cookie = "language".to_string();
                let mut lookup_header = "accept-language".to_string();
                let mut lookup_path_index: u32 = 0;
                let mut ignore_case = true;
                let mut caches_cookie = true;
                // Default cookieOptions from Hono v5 languageDetector + setCookie path: "/"
                let mut c_max_age: Option<u64> = Some(31_536_000);
                let mut c_domain: Option<String> = None;
                let mut c_path: Option<String> = Some("/".to_string());
                let mut c_http_only = true;
                let mut c_secure = true;
                let mut c_same_site: Option<String> = Some("Strict".to_string());
                let mut c_priority: Option<String> = None;
                let mut c_partitioned = false;
                let mut c_prefix: Option<String> = None;

                if let Some(arg) = call.arguments.first() {
                    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
                        return None;
                    };
                    for prop in &obj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        match key {
                            "supportedLanguages" => {
                                let Expression::ArrayExpression(arr) = &p.value else {
                                    return None;
                                };
                                let mut list = Vec::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    let Expression::StringLiteral(s) = el.as_expression()? else {
                                        return None;
                                    };
                                    list.push(s.value.as_str()?.to_string());
                                }
                                supported = list;
                            }
                            "fallbackLanguage" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                fallback = s.value.as_str()?.to_string();
                            }
                            "order" => {
                                let Expression::ArrayExpression(arr) = &p.value else {
                                    return None;
                                };
                                let mut ord = String::with_capacity(arr.elements.len());
                                for el in &arr.elements {
                                    let Expression::StringLiteral(s) = el.as_expression()? else {
                                        return None;
                                    };
                                    let ch = match s.value.as_str()? {
                                        "querystring" => 'q',
                                        "cookie" => 'c',
                                        "header" => 'h',
                                        "path" => 'p',
                                        _ => return None,
                                    };
                                    ord.push(ch);
                                }
                                order = ord;
                            }
                            "lookupQueryString" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                lookup_query = s.value.as_str()?.to_string();
                            }
                            "lookupCookie" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                lookup_cookie = s.value.as_str()?.to_string();
                            }
                            "lookupFromHeaderKey" => {
                                let Expression::StringLiteral(s) = &p.value else {
                                    return None;
                                };
                                lookup_header = s.value.as_str()?.to_string();
                            }
                            "lookupFromPathIndex" => {
                                let v = eval_const_u64_expr(&p.value)?;
                                lookup_path_index = u32::try_from(v).ok()?;
                            }
                            "ignoreCase" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                ignore_case = b.value;
                            }
                            "debug" => {
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                if b.value {
                                    return None;
                                }
                            }
                            "caches" => match &p.value {
                                Expression::BooleanLiteral(b) if !b.value => {
                                    caches_cookie = false;
                                }
                                Expression::ArrayExpression(arr) => {
                                    let mut has_cookie = false;
                                    for el in &arr.elements {
                                        let Expression::StringLiteral(s) = el.as_expression()? else {
                                            return None;
                                        };
                                        if s.value.as_str()? == "cookie" {
                                            has_cookie = true;
                                        } else {
                                            return None;
                                        }
                                    }
                                    caches_cookie = has_cookie;
                                }
                                _ => return None,
                            },
                            "cookieOptions" => {
                                let Expression::ObjectExpression(cobj) = &p.value else {
                                    return None;
                                };
                                for cprop in &cobj.properties {
                                    let ObjectPropertyKind::ObjectProperty(cp) = cprop else {
                                        return None;
                                    };
                                    let ckey = match &cp.key {
                                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                        _ => return None,
                                    };
                                    match ckey {
                                        "maxAge" => {
                                            c_max_age = Some(eval_const_u64_expr(&cp.value)?);
                                        }
                                        "domain" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            c_domain = Some(s.value.as_str()?.to_string());
                                        }
                                        "path" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            c_path = Some(s.value.as_str()?.to_string());
                                        }
                                        "httpOnly" => {
                                            let Expression::BooleanLiteral(b) = &cp.value else {
                                                return None;
                                            };
                                            c_http_only = b.value;
                                        }
                                        "secure" => {
                                            let Expression::BooleanLiteral(b) = &cp.value else {
                                                return None;
                                            };
                                            c_secure = b.value;
                                        }
                                        "sameSite" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            let sv = s.value.as_str()?;
                                            let cap = match sv.to_ascii_lowercase().as_str() {
                                                "strict" => "Strict",
                                                "lax" => "Lax",
                                                "none" => "None",
                                                _ => return None,
                                            };
                                            c_same_site = Some(cap.to_string());
                                        }
                                        "priority" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            let pv = s.value.as_str()?;
                                            let cap = match pv.to_ascii_lowercase().as_str() {
                                                "low" => "Low",
                                                "medium" => "Medium",
                                                "high" => "High",
                                                _ => return None,
                                            };
                                            c_priority = Some(cap.to_string());
                                        }
                                        "partitioned" => {
                                            let Expression::BooleanLiteral(b) = &cp.value else {
                                                return None;
                                            };
                                            c_partitioned = b.value;
                                        }
                                        "prefix" => {
                                            let Expression::StringLiteral(s) = &cp.value else {
                                                return None;
                                            };
                                            let pf = s.value.as_str()?;
                                            if !matches!(pf, "secure" | "host") {
                                                return None;
                                            }
                                            c_prefix = Some(pf.to_string());
                                        }
                                        _ => return None,
                                    }
                                }
                            }
                            _ => return None,
                        }
                    }
                }
                // Hono validateOptions: fallback must be included in supportedLanguages
                if !supported.contains(&fallback) {
                    return None;
                }
                let cache_cookie = if caches_cookie {
                    let final_name = match c_prefix.as_deref() {
                        Some("secure") => {
                            c_secure = true;
                            format!("__Secure-{lookup_cookie}")
                        }
                        Some("host") => {
                            c_secure = true;
                            c_path = Some("/".to_string());
                            c_domain = None;
                            format!("__Host-{lookup_cookie}")
                        }
                        _ => lookup_cookie.clone(),
                    };
                    if final_name.is_empty()
                        || !final_name.bytes().all(|b| {
                            b > 0x20
                                && b < 0x7f
                                && !b"()<>@,;:\\\"/[]?={}".contains(&b)
                        })
                    {
                        return None;
                    }
                    let low_name = final_name.to_ascii_lowercase();
                    if low_name.starts_with("__secure-") && !c_secure {
                        return None;
                    }
                    if low_name.starts_with("__host-")
                        && (!c_secure || c_path.as_deref() != Some("/") || c_domain.is_some())
                    {
                        return None;
                    }
                    if c_partitioned && !c_secure {
                        return None;
                    }
                    if let Some(ma) = c_max_age {
                        if ma > 34_560_000 {
                            return None;
                        }
                    }
                    for opt_s in [c_domain.as_deref(), c_path.as_deref()] {
                        if let Some(s) = opt_s {
                            if s.contains(';') || s.contains('\r') || s.contains('\n') {
                                return None;
                            }
                        }
                    }
                    let mut suffix = String::new();
                    if let Some(ma) = c_max_age {
                        suffix.push_str(&format!("; Max-Age={ma}"));
                    }
                    if let Some(dom) = &c_domain {
                        if !dom.is_empty() {
                            suffix.push_str(&format!("; Domain={dom}"));
                        }
                    }
                    if let Some(pth) = &c_path {
                        if !pth.is_empty() {
                            suffix.push_str(&format!("; Path={pth}"));
                        }
                    }
                    if c_http_only {
                        suffix.push_str("; HttpOnly");
                    }
                    if c_secure {
                        suffix.push_str("; Secure");
                    }
                    if let Some(ss) = &c_same_site {
                        suffix.push_str(&format!("; SameSite={ss}"));
                    }
                    if let Some(pr) = &c_priority {
                        suffix.push_str(&format!("; Priority={pr}"));
                    }
                    if c_partitioned {
                        suffix.push_str("; Partitioned");
                    }
                    let needs_encode = supported.iter().any(|s| {
                        !s.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
                        })
                    });
                    Some((format!("{final_name}="), suffix, needs_encode))
                } else {
                    None
                };
                return Some(StaticHeaderMw {
                    language_detectors: vec![LanguageDetectorMw {
                        supported,
                        fallback,
                        order,
                        lookup_query,
                        lookup_cookie,
                        lookup_header,
                        lookup_path_index,
                        ignore_case,
                        cache_cookie,
                    }],
                    ..Default::default()
                });
            }
            if official.method_not_allowed.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let Expression::ObjectExpression(obj) = call.arguments[0].as_expression()? else {
                    return None;
                };
                let mut seen_app = false;
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    match key {
                        "app" => {
                            let Expression::Identifier(id) = &p.value else {
                                return None;
                            };
                            if id.name.as_str() != official.app_name {
                                return None;
                            }
                            seen_app = true;
                        }
                        _ => return None,
                    }
                }
                if !seen_app {
                    return None;
                }
                return Some(StaticHeaderMw {
                    has_method_not_allowed: true,
                    ..Default::default()
                });
            }
            if official.ip_restriction.contains(name) {
                if call.arguments.len() != 2 {
                    return None;
                }
                let get_ip_arg = call.arguments[0].as_expression()?;
                let (ip_c_name, ip_ret_expr) = match get_ip_arg {
                    Expression::ArrowFunctionExpression(arrow) => {
                        if arrow.r#async || arrow.params.items.len() != 1 {
                            return None;
                        }
                        let BindingPattern::BindingIdentifier(id) = &arrow.params.items[0].pattern
                        else {
                            return None;
                        };
                        let expr = match &arrow.body {
                            ArrowFunctionBody::FunctionBody(body) => {
                                if body.statements.len() != 1 {
                                    return None;
                                }
                                match &body.statements[0] {
                                    Statement::ExpressionStatement(es) => &es.expression,
                                    Statement::ReturnStatement(rs) => rs.argument.as_ref()?,
                                    _ => return None,
                                }
                            }
                            other => other.as_expression()?,
                        };
                        (id.name.as_str(), expr)
                    }
                    Expression::FunctionExpression(fn_ex) => {
                        if fn_ex.r#async || fn_ex.params.items.len() != 1 {
                            return None;
                        }
                        let BindingPattern::BindingIdentifier(id) = &fn_ex.params.items[0].pattern
                        else {
                            return None;
                        };
                        let body = fn_ex.body.as_ref()?;
                        if body.statements.len() != 1 {
                            return None;
                        }
                        let Statement::ReturnStatement(rs) = &body.statements[0] else {
                            return None;
                        };
                        (id.name.as_str(), rs.argument.as_ref()?)
                    }
                    _ => return None,
                };
                let (get_ip_expr, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    ip_ret_expr,
                    ip_c_name,
                    &[],
                    false,
                    Some(official),
                    &wrapped,
                )?;
                if used_call || used_await {
                    return None;
                }
                let Expression::ObjectExpression(obj) = call.arguments[1].as_expression()? else {
                    return None;
                };
                let mut deny_rules = Vec::new();
                let mut allow_rules = Vec::new();
                let mut has_allow_list = false;
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StringLiteral(s) => s.value.as_str()?,
                        _ => return None,
                    };
                    match key {
                        "denyList" => {
                            let Expression::ArrayExpression(arr) = &p.value else {
                                return None;
                            };
                            for el in &arr.elements {
                                let Expression::StringLiteral(s) = el.as_expression()? else {
                                    return None;
                                };
                                deny_rules.push(parse_ip4_rule(s.value.as_str()?)?);
                            }
                        }
                        "allowList" => {
                            let Expression::ArrayExpression(arr) = &p.value else {
                                return None;
                            };
                            for el in &arr.elements {
                                let Expression::StringLiteral(s) = el.as_expression()? else {
                                    return None;
                                };
                                allow_rules.push(parse_ip4_rule(s.value.as_str()?)?);
                            }
                            has_allow_list = !allow_rules.is_empty();
                        }
                        _ => return None,
                    }
                }
                return Some(StaticHeaderMw {
                    ip_restrictions: vec![IpRestrictionGuard {
                        get_ip_expr,
                        deny_rules,
                        allow_rules,
                        has_allow_list,
                    }],
                    ..Default::default()
                });
            }
            if official.combine_some.contains(name) {
                if call.arguments.is_empty() {
                    return None;
                }
                let mut branches = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    let arg_expr = arg.as_expression()?;
                    branches.push(extract_some_branch(arg_expr, &wrapped, official)?);
                }
                return Some(StaticHeaderMw {
                    some_guards: vec![branches],
                    ..Default::default()
                });
            }
            if official.method_override.contains(name) {
                if call.arguments.len() != 1 {
                    return None;
                }
                let Some(Expression::ObjectExpression(obj)) = call.arguments[0].as_expression()
                else {
                    return None;
                };
                let mut has_app = false;
                let mut header: Option<String> = None;
                let mut query: Option<String> = None;
                let mut form: Option<String> = None;
                for prop in &obj.properties {
                    let ObjectPropertyKind::ObjectProperty(p) = prop else {
                        return None;
                    };
                    let key = match &p.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                            s.value.as_str()?
                        }
                        _ => return None,
                    };
                    match key {
                        "app" => {
                            let Expression::Identifier(id) = &p.value else {
                                return None;
                            };
                            if id.name.as_str() != official.app_name {
                                return None;
                            }
                            has_app = true;
                        }
                        "header" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            header = Some(s.value.as_str()?.to_string());
                        }
                        "query" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            query = Some(s.value.as_str()?.to_string());
                        }
                        "form" => {
                            let Expression::StringLiteral(s) = &p.value else {
                                return None;
                            };
                            form = Some(s.value.as_str()?.to_string());
                        }
                        _ => return None,
                    }
                }
                if !has_app {
                    return None;
                }
                let mode = if let Some(header_name) = header {
                    MethodOverrideMode::Header { header_name }
                } else if let Some(query_name) = query {
                    MethodOverrideMode::Query { query_name }
                } else {
                    MethodOverrideMode::Form {
                        field_name: form.unwrap_or_else(|| "_method".to_string()),
                    }
                };
                return Some(StaticHeaderMw {
                    method_overrides: vec![mode],
                    ..Default::default()
                });
            }
        }
        return None;
    }

    let (is_async_fn, c_name, next_name, body) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.params.items.len() != 2 {
                return None;
            }
            let ArrowFunctionBody::FunctionBody(body) = &arrow.body else {
                return None;
            };
            let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
                return None;
            };
            let BindingPattern::BindingIdentifier(next_id) = &arrow.params.items[1].pattern else {
                return None;
            };
            (arrow.r#async, c_id.name.as_str(), next_id.name.as_str(), &**body)
        }
        Expression::FunctionExpression(func) => {
            if func.r#generator || func.params.items.len() != 2 {
                return None;
            }
            let body = func.body.as_deref()?;
            let BindingPattern::BindingIdentifier(c_id) = &func.params.items[0].pattern else {
                return None;
            };
            let BindingPattern::BindingIdentifier(next_id) = &func.params.items[1].pattern else {
                return None;
            };
            (func.r#async, c_id.name.as_str(), next_id.name.as_str(), body)
        }
        _ => return None,
    };

    let mut pre = Vec::new();
    let mut pre_dyn: Vec<(String, String)> = Vec::new();
    let mut post = Vec::new();
    let mut custom_steps = Vec::new();
    let mut custom_steps_has_user_call = false;
    let mut custom_steps_is_async = false;
    let mut custom_steps_first_async_idx: Option<usize> = None;
    let mut custom_post_steps: Vec<CustomPostStep> = Vec::new();
    let mut custom_post_has_user_call = false;
    let mut custom_post_is_async = false;
    let mut post_local_counter: usize = 0;
    let mut local_renames: Vec<(String, String)> = Vec::new();
    let mut seen_next = false;

    for s in &body.statements {
        if seen_next {
            // Fast path: keep pure 2-arg literal `c.header("K", "V")` in `post` until a dynamic
            // or non-header post-`next()` statement appears, then flush earlier `post` entries
            // into `custom_post_steps` so sequential order is preserved 100%.
            if custom_post_steps.is_empty() {
                if let Statement::ExpressionStatement(es) = s {
                    if let Expression::CallExpression(call) = &es.expression {
                        if let Expression::StaticMemberExpression(mem) = &call.callee {
                            if let Expression::Identifier(obj) = &mem.object {
                                if obj.name.as_str() == c_name
                                    && mem.property.name.as_str() == "header"
                                    && call.arguments.len() == 2
                                {
                                    if let (
                                        Some(Expression::StringLiteral(k)),
                                        Some(Expression::StringLiteral(v)),
                                    ) = (
                                        call.arguments[0].as_expression(),
                                        call.arguments[1].as_expression(),
                                    ) {
                                        post.push((
                                            k.value.as_str()?.to_string(),
                                            v.value.as_str()?.to_string(),
                                        ));
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                for (pk, pv) in post.drain(..) {
                    custom_post_steps.push(CustomPostStep::SetHeader {
                        key_expr: format!("{pk:?}"),
                        val_expr: format!("{pv:?}"),
                        append: false,
                    });
                }
            }
            parse_custom_post_stmt(
                s,
                c_name,
                next_name,
                is_async_fn,
                official,
                &wrapped,
                &mut local_renames,
                &mut post_local_counter,
                &mut custom_post_steps,
                &mut custom_post_has_user_call,
                &mut custom_post_is_async,
            )?;
            continue;
        }
        match s {
            // Round 24 & 26: Middleware-local `const <ident> = <safe_expr>;` (sync or async `await`) before `await next()`
            Statement::VariableDeclaration(vd) if !seen_next => {
                use oxc_ast::ast::VariableDeclarationKind;
                if vd.kind != VariableDeclarationKind::Const || vd.declarations.len() != 1 {
                    return None;
                }
                let decl = &vd.declarations[0];
                let BindingPattern::BindingIdentifier(id) = &decl.id else {
                    return None;
                };
                let orig = id.name.as_str();
                if orig == c_name
                    || orig == next_name
                    || local_renames.iter().any(|(k, _)| k == orig)
                {
                    return None;
                }
                let init_expr = decl.init.as_ref()?;
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    init_expr,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    &wrapped,
                )?;
                if (used_await || (is_async_fn && used_call))
                    && custom_steps_first_async_idx.is_none()
                {
                    custom_steps_first_async_idx = Some(custom_steps.len());
                }
                custom_steps_has_user_call |= used_call;
                custom_steps_is_async |= used_await;
                let renamed = format!("__PYRIS_MW_{orig}");
                local_renames.push((orig.to_string(), renamed.clone()));
                custom_steps.push(CustomMwStep::LocalConst {
                    ident: renamed,
                    expr: rewritten,
                });
            }
            // Round 24 & 26: Middleware early-return or `throw new HTTPException(...)` guard before `await next()`
            Statement::IfStatement(ifs) if !seen_next => {
                if ifs.alternate.is_some() {
                    return None;
                }
                let (cond_js, cond_call, cond_await) = super::inliner::rewrite_safe_ctx_expr(
                    &ifs.test,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    &wrapped,
                )?;
                let inner_stmt = match &ifs.consequent {
                    Statement::BlockStatement(blk) if blk.body.len() == 1 => &blk.body[0],
                    other => other,
                };
                let (guard_res, res_call, is_throw) = super::inliner::parse_mw_guard_response(
                    inner_stmt,
                    c_name,
                    &local_renames,
                    pre.clone(),
                    Some(official),
                    &wrapped,
                )?;
                if (cond_await || (is_async_fn && (cond_call || res_call)))
                    && custom_steps_first_async_idx.is_none()
                {
                    custom_steps_first_async_idx = Some(custom_steps.len());
                }
                custom_steps_has_user_call |= cond_call | res_call;
                custom_steps_is_async |= cond_await;
                custom_steps.push(CustomMwStep::Guard {
                    cond: cond_js,
                    res: guard_res,
                    is_throw,
                });
            }
            Statement::ExpressionStatement(es) => match &es.expression {
                Expression::AwaitExpression(aw) => {
                    if let Expression::CallExpression(call) = &aw.argument {
                        if let Expression::Identifier(id) = &call.callee {
                            if id.name.as_str() == next_name && call.arguments.is_empty() {
                                if seen_next {
                                    return None;
                                }
                                seen_next = true;
                                continue;
                            }
                        }
                    }
                    // Round 26: Standalone `await <safe_expr>;` before `await next()`
                    if seen_next || !is_async_fn {
                        return None;
                    }
                    let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                        &es.expression,
                        c_name,
                        &local_renames,
                        true,
                        Some(official),
                        &wrapped,
                    )?;
                    if (used_await || used_call) && custom_steps_first_async_idx.is_none() {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= used_call;
                    custom_steps_is_async |= used_await;
                    custom_steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
                }
                Expression::CallExpression(call) => {
                    let Expression::StaticMemberExpression(mem) = &call.callee else {
                        return None;
                    };
                    let Expression::Identifier(obj) = &mem.object else {
                        return None;
                    };
                    if obj.name.as_str() != c_name || call.arguments.len() != 2 {
                        return None;
                    }
                    match mem.property.name.as_str() {
                        "header" => {
                            let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            else {
                                return None;
                            };
                            let key_str = k.value.as_str()?.to_string();
                            let low_key = key_str.to_ascii_lowercase();
                            if let Some(Expression::StringLiteral(v)) =
                                call.arguments[1].as_expression()
                            {
                                let val_str = v.value.as_str()?.to_string();
                                if seen_next {
                                    post.push((key_str, val_str));
                                } else {
                                    if low_key != "set-cookie" {
                                        pre_dyn.retain(|(dk, _)| dk != &low_key);
                                    }
                                    pre.push((key_str, val_str));
                                }
                            } else if !seen_next {
                                let val_expr = call.arguments[1].as_expression()?;
                                let (rewritten, used_call, used_await) =
                                    super::inliner::rewrite_safe_ctx_expr(
                                        val_expr,
                                        c_name,
                                        &local_renames,
                                        is_async_fn,
                                        Some(official),
                                        &wrapped,
                                    )?;
                                if (used_await || (is_async_fn && used_call))
                                    && custom_steps_first_async_idx.is_none()
                                {
                                    custom_steps_first_async_idx = Some(custom_steps.len());
                                }
                                custom_steps_has_user_call |= used_call;
                                custom_steps_is_async |= used_await;
                                if low_key != "set-cookie" {
                                    pre.retain(|(pk, _)| !pk.eq_ignore_ascii_case(&low_key));
                                    pre_dyn.retain(|(dk, _)| dk != &low_key);
                                }
                                pre_dyn.push((low_key, rewritten));
                            } else {
                                return None;
                            }
                        }
                        // Round 23 & 26: Zero-Context `c.set("key", <safe_expr>)` before `await next()`
                        "set" if !seen_next => {
                            let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            else {
                                return None;
                            };
                            let key = k.value.as_str()?;
                            if key.is_empty() {
                                return None;
                            }
                            let val_expr = call.arguments[1].as_expression()?;
                            let (rewritten, used_call, used_await) =
                                super::inliner::rewrite_safe_ctx_expr(
                                    val_expr,
                                    c_name,
                                    &local_renames,
                                    is_async_fn,
                                    Some(official),
                                    &wrapped,
                                )?;
                            if (used_await || (is_async_fn && used_call))
                                && custom_steps_first_async_idx.is_none()
                            {
                                custom_steps_first_async_idx = Some(custom_steps.len());
                            }
                            custom_steps_has_user_call |= used_call;
                            custom_steps_is_async |= used_await;
                            custom_steps.push(CustomMwStep::SetVar {
                                key: key.to_string(),
                                expr: rewritten,
                            });
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            },
            _ => return None,
        }
    }

    if !seen_next {
        return None;
    }
    Some(StaticHeaderMw {
        pre,
        pre_dyn,
        post,
        custom_steps,
        custom_steps_has_user_call,
        custom_steps_is_async,
        custom_steps_first_async_idx: if custom_steps_is_async {
            custom_steps_first_async_idx
        } else {
            None
        },
        custom_post_steps,
        custom_post_has_user_call,
        custom_post_is_async,
        ..Default::default()
    })
}

fn make_auth_error_res(status: u16, msg: &str, www_auth: String) -> super::inliner::InlineResponse {
    super::inliner::InlineResponse {
        kind: super::inliner::InlineKind::Body,
        body_expr: format!("{msg:?}"),
        status,
        status_expr: None,
        extra_headers: vec![("WWW-Authenticate".to_string(), www_auth)],
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: false,
        is_async: false,
    }
}

/// Lower a `verifyToken(token, c)` or `verifyUser(u, p, c)` block body directly into
/// `CustomMwStep`s when it contains top-level `c.set("k", expr)` statements (so downstream
/// handlers reading `c.get("k")` promote to Zero-Context variables!).
fn try_extract_auth_verify_steps(
    fn_expr: &oxc_ast::ast::Expression<'_>,
    val_placeholders: &[&str],
    fail_res: &super::inliner::InlineResponse,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<(Vec<CustomMwStep>, bool, bool)> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, Statement, VariableDeclarationKind,
    };
    let expr = fn_expr.without_parentheses();
    let (is_async_fn, params, body) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            let ArrowFunctionBody::FunctionBody(body) = &arrow.body else {
                return None;
            };
            (arrow.r#async, &arrow.params, body.as_ref())
        }
        Expression::FunctionExpression(func) if !func.generator => {
            (func.r#async, &func.params, func.body.as_ref()?.as_ref())
        }
        _ => return None,
    };
    if params.rest.is_some() || params.items.len() > val_placeholders.len() + 1 {
        return None;
    }
    let mut local_renames: Vec<(String, String)> = Vec::new();
    let val_count = params.items.len().min(val_placeholders.len());
    for (i, item) in params.items[..val_count].iter().enumerate() {
        let BindingPattern::BindingIdentifier(id) = &item.pattern else {
            return None;
        };
        local_renames.push((id.name.as_str().to_string(), val_placeholders[i].to_string()));
    }
    let c_name = if let Some(cp) = params.items.get(val_placeholders.len()) {
        let BindingPattern::BindingIdentifier(id) = &cp.pattern else {
            return None;
        };
        id.name.as_str()
    } else {
        return None;
    };
    let (last_stmt, prefix_stmts) = body.statements.split_last()?;
    let Statement::ReturnStatement(ret) = last_stmt else {
        return None;
    };
    let ret_arg = ret.argument.as_ref()?;
    let mut saw_c_set = false;
    let mut steps = Vec::new();
    let mut has_user_call = false;
    let mut is_async = false;
    for (idx, s) in prefix_stmts.iter().enumerate() {
        match s {
            Statement::VariableDeclaration(vd) => {
                if vd.kind != VariableDeclarationKind::Const || vd.declarations.len() != 1 {
                    return None;
                }
                let decl = &vd.declarations[0];
                let BindingPattern::BindingIdentifier(id) = &decl.id else {
                    return None;
                };
                let orig = id.name.as_str();
                if orig == c_name || local_renames.iter().any(|(k, _)| k == orig) {
                    return None;
                }
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    decl.init.as_ref()?,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= used_call;
                is_async |= used_await || (is_async_fn && used_call);
                let renamed = format!("__PYRIS_MW_av{idx}_{orig}");
                local_renames.push((orig.to_string(), renamed.clone()));
                steps.push(CustomMwStep::LocalConst {
                    ident: renamed,
                    expr: rewritten,
                });
            }
            Statement::IfStatement(ifs) if ifs.alternate.is_none() => {
                let inner = match &ifs.consequent {
                    Statement::BlockStatement(b) if b.body.len() == 1 => &b.body[0],
                    other => other,
                };
                let Statement::ReturnStatement(rs) = inner else {
                    return None;
                };
                let Some(Expression::BooleanLiteral(bl)) = rs.argument.as_ref() else {
                    return None;
                };
                if bl.value {
                    return None;
                }
                let (cond_js, cond_call, cond_await) = super::inliner::rewrite_safe_ctx_expr(
                    &ifs.test,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= cond_call;
                is_async |= cond_await || (is_async_fn && cond_call);
                steps.push(CustomMwStep::Guard {
                    cond: cond_js,
                    res: fail_res.clone(),
                    is_throw: true,
                });
            }
            Statement::ExpressionStatement(es) => {
                let Expression::CallExpression(call) = &es.expression else {
                    return None;
                };
                let Expression::StaticMemberExpression(mem) = &call.callee else {
                    return None;
                };
                if !matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    || mem.property.name.as_str() != "set"
                    || call.arguments.len() != 2
                {
                    return None;
                }
                let Some(Expression::StringLiteral(k_lit)) = call.arguments[0].as_expression()
                else {
                    return None;
                };
                let key = k_lit.value.as_str()?;
                if key.is_empty() {
                    return None;
                }
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    call.arguments[1].as_expression()?,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= used_call;
                is_async |= used_await || (is_async_fn && used_call);
                saw_c_set = true;
                steps.push(CustomMwStep::SetVar {
                    key: key.to_string(),
                    expr: rewritten,
                });
            }
            _ => return None,
        }
    }
    if !saw_c_set {
        return None;
    }
    // If `c.set(...)` was already executed, final `return` must be `return true;` so variables
    // are not set on failed authentication unless an earlier `if (...) return false;` guarded it.
    if !matches!(ret_arg, Expression::BooleanLiteral(b) if b.value) {
        return None;
    }
    Some((steps, is_async, has_user_call))
}

fn extract_nested_message_opt(expr: &oxc_ast::ast::Expression<'_>) -> Option<Option<String>> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let Expression::ObjectExpression(obj) = expr else {
        return None;
    };
    let mut msg = None;
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        if key == "message" {
            let Expression::StringLiteral(s) = &p.value else {
                return None;
            };
            msg = Some(s.value.as_str()?.to_string());
        } else {
            return None;
        }
    }
    Some(msg)
}

fn extract_bearer_auth_extended<'a>(
    obj: &'a oxc_ast::ast::ObjectExpression<'a>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let mut tokens: Option<Vec<String>> = None;
    let mut verify_fn: Option<&'a Expression<'a>> = None;
    let mut realm = String::new();
    let mut prefix = "Bearer".to_string();
    let mut header_name = "Authorization".to_string();
    let mut no_auth_msg = "Unauthorized".to_string();
    let mut bad_hdr_msg = "Bad Request".to_string();
    let mut bad_tok_msg = "Unauthorized".to_string();

    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        match key {
            "token" => match &p.value {
                Expression::StringLiteral(s) => {
                    tokens = Some(vec![s.value.as_str()?.to_string()]);
                }
                Expression::ArrayExpression(arr) => {
                    let mut list = Vec::with_capacity(arr.elements.len());
                    for el in &arr.elements {
                        let Some(Expression::StringLiteral(s)) = el.as_expression() else {
                            return None;
                        };
                        list.push(s.value.as_str()?.to_string());
                    }
                    tokens = Some(list);
                }
                _ => return None,
            },
            "verifyToken" => {
                verify_fn = Some(&p.value);
            }
            "realm" => {
                let Expression::StringLiteral(s) = &p.value else {
                    return None;
                };
                realm = s.value.as_str()?.to_string();
            }
            "prefix" => {
                let Expression::StringLiteral(s) = &p.value else {
                    return None;
                };
                prefix = s.value.as_str()?.to_string();
            }
            "headerName" => {
                let Expression::StringLiteral(s) = &p.value else {
                    return None;
                };
                let v = s.value.as_str()?;
                if !v.is_empty() {
                    header_name = v.to_string();
                }
            }
            "noAuthenticationHeaderMessage" => {
                let Expression::StringLiteral(s) = &p.value else {
                    return None;
                };
                no_auth_msg = s.value.as_str()?.to_string();
            }
            "invalidAuthenticationHeaderMessage" => {
                let Expression::StringLiteral(s) = &p.value else {
                    return None;
                };
                bad_hdr_msg = s.value.as_str()?.to_string();
            }
            "invalidTokenMessage" => {
                let Expression::StringLiteral(s) = &p.value else {
                    return None;
                };
                bad_tok_msg = s.value.as_str()?.to_string();
            }
            "noAuthenticationHeader" => {
                if let Some(m) = extract_nested_message_opt(&p.value)? {
                    no_auth_msg = m;
                }
            }
            "invalidAuthenticationHeader" => {
                if let Some(m) = extract_nested_message_opt(&p.value)? {
                    bad_hdr_msg = m;
                }
            }
            "invalidToken" => {
                if let Some(m) = extract_nested_message_opt(&p.value)? {
                    bad_tok_msg = m;
                }
            }
            _ => return None,
        }
    }
    if verify_fn.is_none() && tokens.is_none() {
        return None;
    }

    let hname_low = header_name.to_ascii_lowercase();
    let escaped_realm = realm.replace('\\', "\\\\").replace('"', "\\\"");
    let www_prefix = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix} ")
    };

    let mut custom_steps = Vec::new();
    custom_steps.push(CustomMwStep::LocalConst {
        ident: "__PYRIS_MW_bh".to_string(),
        expr: format!("request.headers.get({hname_low:?})"),
    });
    custom_steps.push(CustomMwStep::Guard {
        cond: "!__PYRIS_MW_bh".to_string(),
        res: make_auth_error_res(
            401,
            &no_auth_msg,
            format!("{www_prefix}realm=\"{escaped_realm}\""),
        ),
        is_throw: true,
    });
    let tok_extract = if prefix.is_empty() {
        "__PYRIS_MW_bh".to_string()
    } else {
        let p_low = prefix.to_ascii_lowercase();
        let plen = prefix.len();
        format!(
            "(__PYRIS_MW_bh.toLowerCase().startsWith({p_low:?}) && __PYRIS_MW_bh.charCodeAt({plen}) === 32 ? __PYRIS_MW_bh.slice({plen}).trimStart() : \"\")"
        )
    };
    custom_steps.push(CustomMwStep::LocalConst {
        ident: "__PYRIS_MW_bt".to_string(),
        expr: tok_extract,
    });
    custom_steps.push(CustomMwStep::Guard {
        cond: "!__PYRIS_MW_bt || !/^[A-Za-z0-9._~+/-]+=*$/.test(__PYRIS_MW_bt)".to_string(),
        res: make_auth_error_res(
            400,
            &bad_hdr_msg,
            format!("{www_prefix}error=\"invalid_request\""),
        ),
        is_throw: true,
    });

    let fail_401 = make_auth_error_res(
        401,
        &bad_tok_msg,
        format!("{www_prefix}error=\"invalid_token\""),
    );
    let mut is_async = false;
    let mut has_user_call = false;
    let first_async_idx = custom_steps.len();

    if let Some(vt_expr) = verify_fn {
        if let Some((extra_steps, st_async, st_call)) =
            try_extract_auth_verify_steps(vt_expr, &["__PYRIS_MW_bt"], &fail_401, official, wrapped)
        {
            is_async = st_async;
            has_user_call = st_call;
            custom_steps.extend(extra_steps);
        } else {
            let cb = super::inliner::rewrite_mw_callback_fn(
                vt_expr,
                &["__PYRIS_MW_bt"],
                Some(official),
                wrapped,
            )?;
            is_async = cb.is_async;
            has_user_call = cb.has_user_call;
            custom_steps.push(CustomMwStep::Guard {
                cond: format!("!{}", cb.expr_js),
                res: fail_401,
                is_throw: true,
            });
        }
    } else if let Some(tok_list) = tokens {
        let cond = if tok_list.is_empty() {
            "true".to_string()
        } else {
            tok_list
                .iter()
                .map(|t| format!("__PYRIS_MW_bt !== {t:?}"))
                .collect::<Vec<_>>()
                .join(" && ")
        };
        custom_steps.push(CustomMwStep::Guard {
            cond,
            res: fail_401,
            is_throw: true,
        });
    }

    Some(StaticHeaderMw {
        custom_steps,
        custom_steps_has_user_call: has_user_call,
        custom_steps_is_async: is_async,
        custom_steps_first_async_idx: is_async.then_some(first_async_idx),
        ..Default::default()
    })
}

fn extract_basic_auth_extended<'a>(
    obj: &'a oxc_ast::ast::ObjectExpression<'a>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, ObjectPropertyKind, PropertyKey, Statement};
    let mut verify_fn: Option<&'a Expression<'a>> = None;
    let mut on_success_fn: Option<&'a Expression<'a>> = None;
    let mut realm = "Secure Area".to_string();
    let mut invalid_msg = "Unauthorized".to_string();

    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        match key {
            "verifyUser" => verify_fn = Some(&p.value),
            "onAuthSuccess" => on_success_fn = Some(&p.value),
            "realm" => {
                let Expression::StringLiteral(s) = &p.value else {
                    return None;
                };
                let v = s.value.as_str()?;
                if !v.is_empty() {
                    realm = v.to_string();
                }
            }
            "invalidUserMessage" => {
                let Expression::StringLiteral(s) = &p.value else {
                    return None;
                };
                let v = s.value.as_str()?;
                if !v.is_empty() {
                    invalid_msg = v.to_string();
                }
            }
            _ => return None,
        }
    }
    let vu_expr = verify_fn?;
    let escaped_realm = realm.replace('\\', "\\\\").replace('"', "\\\"");
    let fail_401 = make_auth_error_res(
        401,
        &invalid_msg,
        format!("Basic realm=\"{escaped_realm}\""),
    );

    let mut custom_steps = Vec::new();
    custom_steps.push(CustomMwStep::LocalConst {
        ident: "__PYRIS_MW_bc".to_string(),
        expr: "__pyris_basic_creds(request)".to_string(),
    });
    custom_steps.push(CustomMwStep::Guard {
        cond: "!__PYRIS_MW_bc".to_string(),
        res: fail_401.clone(),
        is_throw: true,
    });

    let mut is_async = false;
    let mut has_user_call = false;
    let mut first_async_idx: Option<usize> = None;

    if let Some((extra_steps, st_async, st_call)) = try_extract_auth_verify_steps(
        vu_expr,
        &["__PYRIS_MW_bc[0]", "__PYRIS_MW_bc[1]"],
        &fail_401,
        official,
        wrapped,
    ) {
        if st_async {
            first_async_idx = Some(custom_steps.len());
        }
        is_async |= st_async;
        has_user_call |= st_call;
        custom_steps.extend(extra_steps);
    } else {
        let cb = super::inliner::rewrite_mw_callback_fn(
            vu_expr,
            &["__PYRIS_MW_bc[0]", "__PYRIS_MW_bc[1]"],
            Some(official),
            wrapped,
        )?;
        if cb.is_async {
            first_async_idx = Some(custom_steps.len());
        }
        is_async |= cb.is_async;
        has_user_call |= cb.has_user_call;
        custom_steps.push(CustomMwStep::Guard {
            cond: format!("!{}", cb.expr_js),
            res: fail_401,
            is_throw: true,
        });
    }

    if let Some(os_expr) = on_success_fn {
        let os_unwrapped = os_expr.without_parentheses();
        let Expression::ArrowFunctionExpression(arrow) = os_unwrapped else {
            return None;
        };
        if arrow.params.rest.is_some() || arrow.params.items.len() > 2 {
            return None;
        }
        let c_name = if let Some(p0) = arrow.params.items.first() {
            let BindingPattern::BindingIdentifier(id) = &p0.pattern else {
                return None;
            };
            id.name.as_str()
        } else {
            ""
        };
        let mut renames = Vec::new();
        if let Some(p1) = arrow.params.items.get(1) {
            let BindingPattern::BindingIdentifier(id) = &p1.pattern else {
                return None;
            };
            renames.push((id.name.as_str().to_string(), "__PYRIS_MW_bc[0]".to_string()));
        }
        let mut push_c_set_or_stmt = |e: &Expression<'_>| -> Option<()> {
            if let Expression::CallExpression(call) = e {
                if let Expression::StaticMemberExpression(mem) = &call.callee {
                    if matches!(&mem.object, Expression::Identifier(id) if !c_name.is_empty() && id.name.as_str() == c_name)
                        && mem.property.name.as_str() == "set"
                        && call.arguments.len() == 2
                    {
                        let Some(Expression::StringLiteral(k_lit)) =
                            call.arguments[0].as_expression()
                        else {
                            return None;
                        };
                        let key = k_lit.value.as_str()?;
                        if key.is_empty() {
                            return None;
                        }
                        let (rewritten, used_call, used_await) =
                            super::inliner::rewrite_safe_ctx_expr(
                                call.arguments[1].as_expression()?,
                                c_name,
                                &renames,
                                arrow.r#async,
                                Some(official),
                                wrapped,
                            )?;
                        if (used_await || (arrow.r#async && used_call)) && first_async_idx.is_none()
                        {
                            first_async_idx = Some(custom_steps.len());
                        }
                        is_async |= used_await || (arrow.r#async && used_call);
                        has_user_call |= used_call;
                        custom_steps.push(CustomMwStep::SetVar {
                            key: key.to_string(),
                            expr: rewritten,
                        });
                        return Some(());
                    }
                }
            }
            let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                e,
                c_name,
                &renames,
                arrow.r#async,
                Some(official),
                wrapped,
            )?;
            if (used_await || (arrow.r#async && used_call)) && first_async_idx.is_none() {
                first_async_idx = Some(custom_steps.len());
            }
            is_async |= used_await || (arrow.r#async && used_call);
            has_user_call |= used_call;
            custom_steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
            Some(())
        };
        if let Some(e) = arrow.body.as_expression() {
            push_c_set_or_stmt(e)?;
        } else if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
            for st in &body.statements {
                let Statement::ExpressionStatement(es) = st else {
                    return None;
                };
                push_c_set_or_stmt(&es.expression)?;
            }
        } else {
            return None;
        }
    }

    Some(StaticHeaderMw {
        custom_steps,
        custom_steps_has_user_call: has_user_call,
        custom_steps_is_async: is_async,
        custom_steps_first_async_idx: if is_async { first_async_idx } else { None },
        ..Default::default()
    })
}

fn expr_mentions_ident(expr: &oxc_ast::ast::Expression<'_>, target: &str) -> bool {
    use oxc_ast::ast::Expression;
    match expr {
        Expression::Identifier(id) => id.name.as_str() == target,
        Expression::ParenthesizedExpression(p) => expr_mentions_ident(&p.expression, target),
        Expression::AwaitExpression(a) => expr_mentions_ident(&a.argument, target),
        Expression::CallExpression(c) => {
            expr_mentions_ident(&c.callee, target)
                || c.arguments
                    .iter()
                    .any(|a| a.as_expression().is_some_and(|e| expr_mentions_ident(e, target)))
        }
        Expression::StaticMemberExpression(m) => expr_mentions_ident(&m.object, target),
        Expression::ComputedMemberExpression(m) => {
            expr_mentions_ident(&m.object, target) || expr_mentions_ident(&m.expression, target)
        }
        Expression::UnaryExpression(u) => expr_mentions_ident(&u.argument, target),
        Expression::BinaryExpression(b) => {
            expr_mentions_ident(&b.left, target) || expr_mentions_ident(&b.right, target)
        }
        Expression::LogicalExpression(l) => {
            expr_mentions_ident(&l.left, target) || expr_mentions_ident(&l.right, target)
        }
        Expression::ConditionalExpression(c) => {
            expr_mentions_ident(&c.test, target)
                || expr_mentions_ident(&c.consequent, target)
                || expr_mentions_ident(&c.alternate, target)
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_custom_post_stmt(
    stmt: &oxc_ast::ast::Statement<'_>,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    local_renames: &mut Vec<(String, String)>,
    post_local_counter: &mut usize,
    out_steps: &mut Vec<CustomPostStep>,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<()> {
    use oxc_ast::ast::{
        BindingPattern, Expression, ObjectPropertyKind, PropertyKey, Statement,
        VariableDeclarationKind,
    };
    match stmt {
        Statement::VariableDeclaration(vd) => {
            if vd.kind != VariableDeclarationKind::Const || vd.declarations.len() != 1 {
                return None;
            }
            let decl = &vd.declarations[0];
            let BindingPattern::BindingIdentifier(id) = &decl.id else {
                return None;
            };
            let orig = id.name.as_str();
            if orig == c_name || orig == next_name {
                return None;
            }
            let init_expr = decl.init.as_ref()?;
            if expr_mentions_ident(init_expr, next_name) {
                return None;
            }
            let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_post_ctx_expr(
                init_expr,
                c_name,
                local_renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?;
            *has_user_call |= used_call;
            *is_async |= used_await;
            let n = *post_local_counter;
            *post_local_counter += 1;
            let renamed = format!("__PYRIS_MW_p{n}_{orig}");
            local_renames.push((orig.to_string(), renamed.clone()));
            out_steps.push(CustomPostStep::LocalConst {
                ident: renamed,
                expr: rewritten,
            });
            Some(())
        }
        Statement::IfStatement(ifs) => {
            if expr_mentions_ident(&ifs.test, next_name) {
                return None;
            }
            let (cond_js, cond_call, cond_await) = super::inliner::rewrite_safe_post_ctx_expr(
                &ifs.test,
                c_name,
                local_renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?;
            *has_user_call |= cond_call;
            *is_async |= cond_await;

            let mut then_steps = Vec::new();
            let mut then_renames = local_renames.clone();
            match &ifs.consequent {
                Statement::BlockStatement(blk) => {
                    for s in &blk.body {
                        parse_custom_post_stmt(
                            s,
                            c_name,
                            next_name,
                            is_async_fn,
                            official,
                            wrapped,
                            &mut then_renames,
                            post_local_counter,
                            &mut then_steps,
                            has_user_call,
                            is_async,
                        )?;
                    }
                }
                other => {
                    parse_custom_post_stmt(
                        other,
                        c_name,
                        next_name,
                        is_async_fn,
                        official,
                        wrapped,
                        &mut then_renames,
                        post_local_counter,
                        &mut then_steps,
                        has_user_call,
                        is_async,
                    )?;
                }
            }

            let mut else_steps = Vec::new();
            if let Some(alt) = &ifs.alternate {
                let mut else_renames = local_renames.clone();
                match alt {
                    Statement::BlockStatement(blk) => {
                        for s in &blk.body {
                            parse_custom_post_stmt(
                                s,
                                c_name,
                                next_name,
                                is_async_fn,
                                official,
                                wrapped,
                                &mut else_renames,
                                post_local_counter,
                                &mut else_steps,
                                has_user_call,
                                is_async,
                            )?;
                        }
                    }
                    other => {
                        parse_custom_post_stmt(
                            other,
                            c_name,
                            next_name,
                            is_async_fn,
                            official,
                            wrapped,
                            &mut else_renames,
                            post_local_counter,
                            &mut else_steps,
                            has_user_call,
                            is_async,
                        )?;
                    }
                }
            }
            out_steps.push(CustomPostStep::If {
                cond: cond_js,
                then_steps,
                else_steps,
            });
            Some(())
        }
        Statement::ExpressionStatement(es) => {
            if expr_mentions_ident(&es.expression, next_name) {
                return None;
            }
            if let Expression::CallExpression(call) = &es.expression {
                if let Expression::StaticMemberExpression(mem) = &call.callee {
                    if matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    {
                        if mem.property.name.as_str() != "header"
                            || !(2..=3).contains(&call.arguments.len())
                        {
                            return None;
                        }
                        let mut append = false;
                        if let Some(arg2) = call.arguments.get(2) {
                            let Expression::ObjectExpression(obj) = arg2.as_expression()? else {
                                return None;
                            };
                            for prop in &obj.properties {
                                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                    return None;
                                };
                                let k = match &p.key {
                                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                    PropertyKey::StaticStringLiteral(s)
                                    | PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                    _ => return None,
                                };
                                if k != "append" {
                                    return None;
                                }
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                append = b.value;
                            }
                        }
                        let (k_js, k_call, k_await) = super::inliner::rewrite_safe_post_ctx_expr(
                            call.arguments[0].as_expression()?,
                            c_name,
                            local_renames,
                            is_async_fn,
                            Some(official),
                            wrapped,
                        )?;
                        let (v_js, v_call, v_await) = super::inliner::rewrite_safe_post_ctx_expr(
                            call.arguments[1].as_expression()?,
                            c_name,
                            local_renames,
                            is_async_fn,
                            Some(official),
                            wrapped,
                        )?;
                        *has_user_call |= k_call | v_call;
                        *is_async |= k_await | v_await;
                        out_steps.push(CustomPostStep::SetHeader {
                            key_expr: k_js,
                            val_expr: v_js,
                            append,
                        });
                        return Some(());
                    }
                }
            }
            let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_post_ctx_expr(
                &es.expression,
                c_name,
                local_renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?;
            *has_user_call |= used_call;
            *is_async |= used_await;
            out_steps.push(CustomPostStep::Stmt(format!("{rewritten};")));
            Some(())
        }
        _ => None,
    }
}

pub(super) fn fuse_static_mws_headers(
    mws: &[StaticHeaderMw],
    default_ct: Option<&str>,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for mw in mws {
        for (k, v) in &mw.pre {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    if let Some(ct) = default_ct {
        headers
            .entry("content-type".to_string())
            .or_insert_with(|| ct.to_string());
    }
    for mw in mws.iter().rev() {
        for (k, v) in &mw.post {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &mw.post_delete {
            headers.remove(&k.to_ascii_lowercase());
        }
    }
    headers
}

fn expr_cannot_be_response(e: &oxc_ast::ast::Expression<'_>, value_name: Option<&str>) -> bool {
    use oxc_ast::ast::Expression;
    match e {
        Expression::ParenthesizedExpression(p) => expr_cannot_be_response(&p.expression, value_name),
        Expression::ObjectExpression(_)
        | Expression::ArrayExpression(_)
        | Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::TemplateLiteral(_) => true,
        Expression::Identifier(id) => value_name.is_some_and(|v| v == id.name.as_str()),
        _ => false,
    }
}

fn is_direct_response_expr(e: &oxc_ast::ast::Expression<'_>, c_name: &str) -> bool {
    use oxc_ast::ast::Expression;
    match e {
        Expression::ParenthesizedExpression(p) => is_direct_response_expr(&p.expression, c_name),
        Expression::NewExpression(ne) => {
            matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str() == "Response")
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                if let Expression::Identifier(obj) = &mem.object {
                    return !c_name.is_empty()
                        && obj.name.as_str() == c_name
                        && matches!(
                            mem.property.name.as_str(),
                            "json" | "text" | "html" | "redirect" | "body" | "notFound"
                        );
                }
            }
            false
        }
        _ => false,
    }
}

fn parse_hono_validator_fn(
    target: &str,
    fn_expr: &oxc_ast::ast::Expression<'_>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<HonoValidatorGuard> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, Statement, VariableDeclarationKind};

    let (is_async_fn, params, arrow_expr_opt, func_body_opt) = match fn_expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(expr) = arrow.body.as_expression() {
                (arrow.r#async, &arrow.params, Some(expr), None)
            } else if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                (arrow.r#async, &arrow.params, None, Some(body.as_ref()))
            } else {
                return None;
            }
        }
        Expression::FunctionExpression(func) => {
            let body = func.body.as_ref()?;
            (func.r#async, &func.params, None, Some(body.as_ref()))
        }
        _ => return None,
    };

    if params.rest.is_some() || params.items.len() > 2 {
        return None;
    }
    let value_name = match params.items.first() {
        Some(p) => {
            let BindingPattern::BindingIdentifier(id) = &p.pattern else {
                return None;
            };
            Some(id.name.as_str())
        }
        None => None,
    };
    let c_name = match params.items.get(1) {
        Some(p) => {
            let BindingPattern::BindingIdentifier(id) = &p.pattern else {
                return None;
            };
            id.name.as_str()
        }
        None => "",
    };
    if let Some(vn) = value_name {
        if vn == c_name {
            return None;
        }
    }

    let mut local_renames: Vec<(String, String)> = Vec::new();
    let value_ident = value_name.map(|vn| {
        let renamed = format!("__PYRIS_MW_{vn}");
        local_renames.push((vn.to_string(), renamed.clone()));
        renamed
    });

    if let Some(expr) = arrow_expr_opt {
        if is_direct_response_expr(expr, c_name) {
            return None;
        }
        let may_return_response = !expr_cannot_be_response(expr, value_name);
        let (return_expr, has_user_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
            expr,
            c_name,
            &local_renames,
            is_async_fn,
            Some(official),
            wrapped,
        )?;
        return Some(HonoValidatorGuard {
            target: target.to_string(),
            value_ident,
            steps: Vec::new(),
            return_expr,
            may_return_response,
            is_async: used_await,
            has_user_call,
        });
    }

    let body = func_body_opt?;
    let (last_stmt, prefix_stmts) = body.statements.split_last()?;
    let Statement::ReturnStatement(ret) = last_stmt else {
        return None;
    };
    let ret_arg = ret.argument.as_ref()?;
    if is_direct_response_expr(ret_arg, c_name) {
        return None;
    }

    let mut steps = Vec::new();
    let mut has_user_call = false;
    let mut is_async = false;

    for s in prefix_stmts {
        match s {
            Statement::VariableDeclaration(vd) => {
                if vd.kind != VariableDeclarationKind::Const || vd.declarations.len() != 1 {
                    return None;
                }
                let decl = &vd.declarations[0];
                let BindingPattern::BindingIdentifier(id) = &decl.id else {
                    return None;
                };
                let orig = id.name.as_str();
                if orig == c_name || local_renames.iter().any(|(k, _)| k == orig) {
                    return None;
                }
                let init_expr = decl.init.as_ref()?;
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    init_expr,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= used_call;
                is_async |= used_await;
                if value_ident.as_deref() == Some(rewritten.as_str())
                    || local_renames.iter().any(|(_, v)| v == &rewritten)
                {
                    local_renames.push((orig.to_string(), rewritten));
                    continue;
                }
                let renamed = format!("__PYRIS_MW_{orig}");
                local_renames.push((orig.to_string(), renamed.clone()));
                steps.push(CustomMwStep::LocalConst {
                    ident: renamed,
                    expr: rewritten,
                });
            }
            Statement::IfStatement(ifs) => {
                if ifs.alternate.is_some() {
                    return None;
                }
                let (cond_js, cond_call, cond_await) = super::inliner::rewrite_safe_ctx_expr(
                    &ifs.test,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= cond_call;
                is_async |= cond_await;
                let inner_stmt = match &ifs.consequent {
                    Statement::BlockStatement(blk) if blk.body.len() == 1 => &blk.body[0],
                    other => other,
                };
                let (guard_res, res_call, is_throw) = super::inliner::parse_mw_guard_response(
                    inner_stmt,
                    c_name,
                    &local_renames,
                    Vec::new(),
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= res_call;
                steps.push(CustomMwStep::Guard {
                    cond: cond_js,
                    res: guard_res,
                    is_throw,
                });
            }
            Statement::ExpressionStatement(es) => {
                if !is_async_fn || !matches!(&es.expression, Expression::AwaitExpression(_)) {
                    return None;
                }
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    &es.expression,
                    c_name,
                    &local_renames,
                    true,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= used_call;
                is_async |= used_await;
                steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
            }
            _ => return None,
        }
    }

    let may_return_response = !expr_cannot_be_response(ret_arg, value_name);
    let (return_expr, ret_call, ret_await) = super::inliner::rewrite_safe_ctx_expr(
        ret_arg,
        c_name,
        &local_renames,
        is_async_fn,
        Some(official),
        wrapped,
    )?;
    has_user_call |= ret_call;
    is_async |= ret_await;

    Some(HonoValidatorGuard {
        target: target.to_string(),
        value_ident,
        steps,
        return_expr,
        may_return_response,
        is_async,
        has_user_call,
    })
}

fn extract_some_branch(
    arg_expr: &oxc_ast::ast::Expression<'_>,
    wrapped: &str,
    official: &OfficialMwBindings,
) -> Option<SomeBranch> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, Statement};

    let span = arg_expr.span();
    let arg_src = &wrapped[span.start as usize..span.end as usize];
    if let Some(m) = extract_static_header_middleware(arg_src, official) {
        let is_pure_sync_guard_only = m.pre.is_empty()
            && m.post.is_empty()
            && m.post_delete.is_empty()
            && m.cors.is_none()
            && m.z_validators.is_empty()
            && m.hono_validators.is_empty()
            && m.request_ids.is_empty()
            && m.trailing_slashes.is_empty()
            && m.body_limits.is_empty()
            && m.loggers.is_empty()
            && m.timeouts.is_empty()
            && m.timings.is_empty()
            && m.etags.is_empty()
            && m.compresses.is_empty()
            && m.jwt_auths.is_empty()
            && m.pretty_jsons.is_empty()
            && m.language_detectors.is_empty()
            && !m.has_method_not_allowed
            && m.some_guards.is_empty()
            && m.method_overrides.is_empty()
            && m.caches.is_empty()
            && m.mounts.is_empty()
            && m.custom_steps.is_empty()
            && m.custom_post_steps.is_empty();
        if is_pure_sync_guard_only {
            if m.bearer_tokens.len() == 1
                && m.basic_auths.is_empty()
                && m.ip_restrictions.is_empty()
                && m.csrf_guards.is_empty()
            {
                return Some(SomeBranch::Bearer(m.bearer_tokens.into_iter().next()?));
            }
            if m.basic_auths.len() == 1
                && m.bearer_tokens.is_empty()
                && m.ip_restrictions.is_empty()
                && m.csrf_guards.is_empty()
            {
                return Some(SomeBranch::Basic(m.basic_auths.into_iter().next()?));
            }
            if m.ip_restrictions.len() == 1
                && m.bearer_tokens.is_empty()
                && m.basic_auths.is_empty()
                && m.csrf_guards.is_empty()
            {
                return Some(SomeBranch::Ip(m.ip_restrictions.into_iter().next()?));
            }
            if m.csrf_guards.len() == 1
                && !m.csrf_guards[0].has_callback()
                && m.bearer_tokens.is_empty()
                && m.basic_auths.is_empty()
                && m.ip_restrictions.is_empty()
            {
                return Some(SomeBranch::Csrf(m.csrf_guards.into_iter().next()?));
            }
        }
        return None;
    }

    // Also support sync predicate functions: `(c) => <bool_expr>` or `(c) => { return <bool_expr>; }`
    let (c_name, ret_expr) = match arg_expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.r#async || arrow.params.items.len() != 1 {
                return None;
            }
            let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
                return None;
            };
            let ret = match &arrow.body {
                ArrowFunctionBody::FunctionBody(body) => {
                    if body.statements.len() != 1 {
                        return None;
                    }
                    match &body.statements[0] {
                        Statement::ExpressionStatement(es) => &es.expression,
                        Statement::ReturnStatement(rs) => rs.argument.as_ref()?,
                        _ => return None,
                    }
                }
                other => other.as_expression()?,
            };
            (c_id.name.as_str(), ret)
        }
        Expression::FunctionExpression(func) => {
            if func.r#async || func.r#generator || func.params.items.len() != 1 {
                return None;
            }
            let BindingPattern::BindingIdentifier(c_id) = &func.params.items[0].pattern else {
                return None;
            };
            let body = func.body.as_deref()?;
            if body.statements.len() != 1 {
                return None;
            }
            let Statement::ReturnStatement(rs) = &body.statements[0] else {
                return None;
            };
            let arg = rs.argument.as_ref()?;
            (c_id.name.as_str(), arg)
        }
        _ => return None,
    };

    let (expr_js, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
        ret_expr,
        c_name,
        &[],
        false,
        Some(official),
        wrapped,
    )?;
    if used_call || used_await {
        return None;
    }
    Some(SomeBranch::Pred(expr_js))
}

fn unwrap_combine_exprs(
    expr: &oxc_ast::ast::Expression<'_>,
    current_excepts: &[crate::path::ParsedPath],
    mw_path: &crate::path::ParsedPath,
    routes: &[crate::ir::RouteEntry],
    wrapped: &str,
    official: &OfficialMwBindings,
    out: &mut Vec<(Vec<crate::path::ParsedPath>, String)>,
) -> bool {
    use oxc_ast::ast::Expression;
    if let Expression::CallExpression(call) = expr {
        if let Expression::Identifier(callee) = &call.callee {
            let cname = callee.name.as_str();
            if official.combine_every.contains(cname) {
                if call.arguments.is_empty() {
                    return false;
                }
                for arg in &call.arguments {
                    let Some(arg_expr) = arg.as_expression() else {
                        return false;
                    };
                    if !unwrap_combine_exprs(
                        arg_expr,
                        current_excepts,
                        mw_path,
                        routes,
                        wrapped,
                        official,
                        out,
                    ) {
                        return false;
                    }
                }
                return true;
            }
            if official.combine_except.contains(cname) && call.arguments.len() >= 2 {
                let Some(ep) = call.arguments[0]
                    .as_expression()
                    .and_then(parse_except_condition_paths)
                else {
                    return false;
                };
                let overlaps_dynamic_route = routes.iter().any(|r| {
                    !r.path.is_static()
                        && mw_path.matches_route_pattern(&r.path)
                        && ep.iter().any(|p| {
                            p.matches_route_pattern(&r.path) || r.path.matches_route_pattern(p)
                        })
                });
                if overlaps_dynamic_route {
                    return false;
                }
                let mut combined_ep = current_excepts.to_vec();
                combined_ep.extend(ep);
                for arg in &call.arguments[1..] {
                    let Some(arg_expr) = arg.as_expression() else {
                        return false;
                    };
                    if !unwrap_combine_exprs(
                        arg_expr,
                        &combined_ep,
                        mw_path,
                        routes,
                        wrapped,
                        official,
                        out,
                    ) {
                        return false;
                    }
                }
                return true;
            }
        }
    }
    let span = expr.span();
    let js = wrapped[span.start as usize..span.end as usize].to_string();
    if extract_static_header_middleware(&js, official).is_some() {
        out.push((current_excepts.to_vec(), js));
        true
    } else {
        false
    }
}

fn parse_except_condition_paths(
    expr: &oxc_ast::ast::Expression<'_>,
) -> Option<Vec<crate::path::ParsedPath>> {
    use oxc_ast::ast::{ArrayExpressionElement, Expression};
    match expr {
        Expression::StringLiteral(s) => {
            let raw = s.value.as_str()?;
            let parsed = crate::path::parse_path(raw).ok()?;
            if !super::dispatch::is_simple_static_mw_path(&parsed.raw) {
                return None;
            }
            Some(vec![parsed])
        }
        Expression::ArrayExpression(arr) => {
            if arr.elements.is_empty() {
                return None;
            }
            let mut out = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                let ArrayExpressionElement::StringLiteral(s) = el else {
                    return None;
                };
                let raw = s.value.as_str()?;
                let parsed = crate::path::parse_path(raw).ok()?;
                if !super::dispatch::is_simple_static_mw_path(&parsed.raw) {
                    return None;
                }
                out.push(parsed);
            }
            Some(out)
        }
        _ => None,
    }
}

pub(super) fn normalize_combine_middlewares(app: &AppIR) -> std::borrow::Cow<'_, AppIR> {
    use oxc_ast::ast::{Expression, Statement};

    let official = collect_official_mw_bindings(app);
    if official.combine_every.is_empty() && official.combine_except.is_empty() {
        return std::borrow::Cow::Borrowed(app);
    }

    let mut changed = false;
    let mut new_middlewares = Vec::with_capacity(app.middlewares.len());

    for mw in &app.middlewares {
        if mw.handlers.is_empty() {
            new_middlewares.push(mw.clone());
            continue;
        }
        let mut segments: Vec<(Vec<crate::path::ParsedPath>, Vec<crate::ir::HandlerExpr>)> =
            Vec::new();

        for h in &mw.handlers {
            if h.from_module_scope {
                if let Some((ep, list)) = segments.last_mut().filter(|(ep, _)| ep.is_empty()) {
                    let _ = ep;
                    list.push(h.clone());
                } else {
                    segments.push((Vec::new(), vec![h.clone()]));
                }
                continue;
            }
            let wrapped = format!("({});", h.js_code);
            let allocator = Allocator::default();
            let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
            let unwrapped_kind = if parsed.diagnostics.is_empty() && parsed.program.body.len() == 1
            {
                if let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] {
                    let expr = match &stmt.expression {
                        Expression::ParenthesizedExpression(p) => &p.expression,
                        other => other,
                    };
                    if let Expression::CallExpression(call) = expr {
                        if let Expression::Identifier(callee) = &call.callee {
                            let cname = callee.name.as_str();
                            if official.combine_every.contains(cname)
                                || official.combine_except.contains(cname)
                            {
                                let mut flat = Vec::new();
                                if unwrap_combine_exprs(
                                    expr,
                                    &[],
                                    &mw.path,
                                    &app.routes,
                                    &wrapped,
                                    &official,
                                    &mut flat,
                                ) && !flat.is_empty()
                                {
                                    // Hono's `every()`/`except()` uses `compose()` without `onError`,
                                    // so an inner middleware throwing HTTPException skips outer
                                    // post-next() headers inside the same `every()`/`except()`.
                                    let mut saw_post = false;
                                    let mut post_before_throw = false;
                                    for (_, js) in &flat {
                                        if let Some(m) = extract_static_header_middleware(js, &official) {
                                            let can_throw = !m.bearer_tokens.is_empty()
                                                || !m.basic_auths.is_empty()
                                                || !m.ip_restrictions.is_empty()
                                                || !m.csrf_guards.is_empty()
                                                || !m.jwt_auths.is_empty()
                                                || !m.body_limits.is_empty()
                                                || !m.some_guards.is_empty()
                                                || !m.z_validators.is_empty()
                                                || !m.hono_validators.is_empty()
                                                || m.custom_steps.iter().any(|s| {
                                                    matches!(s, CustomMwStep::Guard { is_throw: true, .. })
                                                });
                                            if saw_post && can_throw {
                                                post_before_throw = true;
                                                break;
                                            }
                                            if !m.post.is_empty() || !m.post_delete.is_empty() {
                                                saw_post = true;
                                            }
                                        }
                                    }
                                    if post_before_throw {
                                        None
                                    } else {
                                        Some(flat)
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(flat_items) = unwrapped_kind {
                changed = true;
                for (idx, (ep, js_code)) in flat_items.into_iter().enumerate() {
                    let expanded_h = crate::ir::HandlerExpr {
                        id: format!("{}__c{idx}", h.id),
                        js_code,
                        from_module_scope: false,
                    };
                    if let Some((_, list)) = segments.last_mut().filter(|(p, _)| *p == ep) {
                        list.push(expanded_h);
                    } else {
                        segments.push((ep, vec![expanded_h]));
                    }
                }
            } else if let Some((_, list)) = segments.last_mut().filter(|(p, _)| p.is_empty()) {
                list.push(h.clone());
            } else {
                segments.push((Vec::new(), vec![h.clone()]));
            }
        }

        for (ep, handlers) in segments {
            new_middlewares.push(crate::ir::MiddlewareEntry {
                order: mw.order,
                path: mw.path.clone(),
                base_path: mw.base_path.clone(),
                except_paths: ep,
                handlers,
            });
        }
    }

    if !changed {
        return std::borrow::Cow::Borrowed(app);
    }
    let mut cloned = app.clone();
    cloned.middlewares = new_middlewares;
    std::borrow::Cow::Owned(cloned)
}
