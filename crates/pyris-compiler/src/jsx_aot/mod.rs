//! Ahead-of-time JSX-to-HTML compiler for `hono/jsx` and `hono/jsx-renderer`.
//!
//! Compiles `_jsx(...)` / `_jsxs(...)` trees (including local synchronous/async function
//! components, cross-file & barrel components, conditional JSX, `.map()` list rendering,
//! static `style` objects, `jsxRenderer` layouts with custom props, and `c.setRenderer` wrappers)
//! directly into static HTML string literals or zero-allocation string concatenation expressions,
//! preserving 100% Hono v5 escaping, void-element, boolean-attribute, and CSS parity.

mod compiler;
mod discovery;
mod env;
mod renderer;

use std::collections::{HashMap, HashSet};

use env::{expr_has_non_builtin_call, extract_decode_param_var, unquote_js_string};

pub use discovery::{
    is_hono_html_only_import, is_jsx_renderer_only_import, is_jsx_runtime_import,
    is_prunable_imported_jsx_import,
};
pub use renderer::extract_jsx_renderer_middleware;

/// Hono v5 `emptyTags` (void elements rendered as `<tag .../>`).
const EMPTY_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "keygen", "link", "meta", "param",
    "source", "track", "wbr",
];

/// Hono v5 `booleanAttributes` (`true` -> `attr=""`, `false` -> omitted).
const BOOLEAN_ATTRS: &[&str] = &[
    "allowfullscreen",
    "async",
    "autofocus",
    "autoplay",
    "checked",
    "controls",
    "default",
    "defer",
    "disabled",
    "download",
    "formnovalidate",
    "hidden",
    "inert",
    "ismap",
    "itemscope",
    "loop",
    "multiple",
    "muted",
    "nomodule",
    "novalidate",
    "open",
    "playsinline",
    "readonly",
    "required",
    "reversed",
    "selected",
    "shadowrootclonable",
    "shadowrootdelegatesfocus",
    "shadowrootserializable",
];

pub(super) fn is_empty_tag(tag: &str) -> bool {
    EMPTY_TAGS.contains(&tag)
}

pub(super) fn is_boolean_attr(attr: &str) -> bool {
    BOOLEAN_ATTRS.contains(&attr)
}

/// Escape static HTML text / attribute value identically to Hono v5 (`& < > " '`).
pub fn escape_html_static(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Matches Hono v5's unitless CSS property pattern from `styleObjectForEach`:
/// `/^(?:a|border-im|column(?:-c|s)|flex(?:$|-[^b])|grid-(?!.*gap)(?:ar|[^a])|font-w|li|or|sca|st|ta|wido|z)|ty$/`
pub(super) fn is_unitless_css_prop(key: &str) -> bool {
    if key.ends_with("ty") {
        return true;
    }
    if key.starts_with('a')
        || key.starts_with("border-im")
        || key.starts_with("column-c")
        || key.starts_with("columns")
        || key.starts_with("font-w")
        || key.starts_with("li")
        || key.starts_with("or")
        || key.starts_with("sca")
        || key.starts_with("st")
        || key.starts_with("ta")
        || key.starts_with("wido")
        || key.starts_with('z')
    {
        return true;
    }
    if key == "flex" {
        return true;
    }
    if let Some(rest) = key.strip_prefix("flex-") {
        if !rest.is_empty() && !rest.starts_with('b') {
            return true;
        }
    }
    if let Some(rest) = key.strip_prefix("grid-") {
        if !rest.contains("gap")
            && (rest.starts_with("ar") || (!rest.is_empty() && !rest.starts_with('a')))
        {
            return true;
        }
    }
    false
}

pub(super) fn camel_to_kebab_css(k: &str) -> String {
    if k.starts_with('-') || !k.bytes().any(|b| b.is_ascii_uppercase()) {
        return k.to_string();
    }
    let mut out = String::with_capacity(k.len() + 4);
    for ch in k.chars() {
        if ch.is_ascii_uppercase() {
            out.push('-');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub(super) fn is_valid_css_prop_name(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(super) fn is_safe_static_css_value(val: &str) -> bool {
    !val.contains(';')
        && !val.contains('{')
        && !val.contains('}')
        && !val.contains("/*")
        && !val.contains('"')
        && !val.contains('\'')
}

/// Parameter binding shape of a local synchronous JSX component.
#[derive(Debug, Clone)]
pub enum ComponentParam {
    /// `() => <...>`
    None,
    /// `(props) => <...>`
    SingleIdent(String),
    /// `({ a, b: localB, c = defaultExpr }) => <...>`
    Destructured(Vec<(String, String, Option<String>)>),
}

/// A leading statement inside a multi-statement JSX component before `return <JSX>;`.
#[derive(Debug, Clone)]
pub enum ComponentStmt {
    Const { name: String, init_expr: String },
    AwaitExpr(String),
    IfReturn { cond_expr: String, ret_expr: String },
}

/// A local or imported function component eligible for AOT inlining.
#[derive(Debug, Clone)]
pub struct LocalComponent {
    pub name: String,
    pub param: ComponentParam,
    /// Optional leading `const <ident> = <expr>;` or `await <expr>;` statements before `return <JSX>;`.
    pub leading_stmts: Vec<ComponentStmt>,
    /// True if the component is declared `async`.
    pub is_async: bool,
    /// Raw JS expression of the returned JSX tree.
    pub body_expr: String,
    /// Index into `app.passthrough_stmts` where this component was declared.
    pub stmt_index: usize,
}

/// Extracted JSX & `hono/html` runtime bindings + local/imported components for an `AppIR`.
#[derive(Debug, Default, Clone)]
pub struct JsxContext {
    pub jsx_fns: HashSet<String>,
    pub fragment_ids: HashSet<String>,
    pub jsx_renderer_ids: HashSet<String>,
    pub html_tag_ids: HashSet<String>,
    pub raw_fn_ids: HashSet<String>,
    pub components: HashMap<String, LocalComponent>,
    /// Local binding names of cross-file JSX components imported from relative modules.
    pub imported_component_locals: HashSet<String>,
}

/// Result of AOT-compiling a JSX expression into a JS string expression.
#[derive(Debug, Clone)]
pub struct CompiledHtml {
    /// Guaranteed-string JavaScript expression (e.g. `"<h1>Hi</h1>"` or `"<h1>" + __pyris_hesc(x) + "</h1>"`).
    pub js_expr: String,
    /// True if `js_expr` is a single compile-time string literal.
    pub is_static: bool,
    /// Whether `__pyris_hesc` helper is referenced.
    pub needs_hesc: bool,
    /// Whether `__pyris_hesc_dec` helper is referenced.
    pub needs_hesc_dec: bool,
    /// Whether `__pyris_hchild` helper is referenced.
    pub needs_hchild: bool,
    /// Whether `__pyris_hmap` helper is referenced.
    pub needs_hmap: bool,
    /// Whether the compiled expression still invokes non-builtin user functions that may throw.
    pub has_user_call: bool,
    /// Whether the compiled expression contains `await` (from an inlined `async` JSX component).
    pub is_async: bool,
    /// Local component names that were inlined during this compilation.
    pub inlined_components: HashSet<String>,
    /// Underlying merged chunks for seamless layout/children fusion without nested parens.
    chunks: Vec<HtmlChunk>,
}

impl CompiledHtml {
    /// Create a `CompiledHtml` directly from an already-valid static JS string literal (e.g. `"<p>hi</p>"`).
    pub fn from_static_js_literal(js_lit: String) -> Self {
        let chunks = if let Some(s) = unquote_js_string(&js_lit) {
            vec![HtmlChunk::Static(s)]
        } else {
            vec![HtmlChunk::DynamicRaw(js_lit.clone())]
        };
        Self {
            js_expr: js_lit,
            is_static: true,
            needs_hesc: false,
            needs_hesc_dec: false,
            needs_hchild: false,
            needs_hmap: false,
            has_user_call: false,
            is_async: false,
            inlined_components: HashSet::new(),
            chunks,
        }
    }
}

/// Kind of AOT-fusable renderer middleware.
#[derive(Debug, Clone)]
pub enum RendererKind {
    /// Official `jsxRenderer(({ children, ...props }) => <Layout>...</Layout>, options?)`
    JsxLayout {
        doc_type: String,
        bindings: Vec<(String, String, Option<String>)>,
        body_expr: String,
    },
    /// Custom `async (c, next) => { c.setRenderer((content) => c.html(`...${content}...`)); await next(); }`
    CustomTemplate {
        prefix: String,
        suffix: String,
    },
}

/// AOT-fusable renderer middleware (`jsxRenderer` or `c.setRenderer`).
#[derive(Debug, Clone)]
pub struct JsxRendererMw {
    pub kind: RendererKind,
}

#[derive(Debug, Clone)]
pub(super) enum HtmlChunk {
    Static(String),
    DynamicRaw(String),
    /// Dynamic HTML expression containing `await` (from an inlined `async` JSX component).
    AsyncRaw(String),
    DynamicEscaped(String),
    DynamicChild(String),
    Conditional {
        cond: String,
        cons: Vec<HtmlChunk>,
        alt: Vec<HtmlChunk>,
    },
}

#[derive(Debug, Clone)]
pub(super) enum BoundProp {
    /// A raw JS expression from caller props.
    Expr(String),
    /// A local `const` binding in the current component scope known to hold a `string`.
    LocalString(String),
    /// An already-compiled HTML fragment (e.g. `children`).
    CompiledRawHtml(CompiledHtml),
}

/// Compile a JS expression that may be a `_jsx(...)` / `_jsxs(...)` call into a guaranteed-string
/// HTML expression. Returns `None` if the expression is not a JSX call or uses unsupported dynamic features.
pub fn compile_jsx_expr(
    expr_src: &str,
    ctx: &JsxContext,
    safe_raw_vars: &HashSet<&str>,
) -> Option<CompiledHtml> {
    if !ctx.has_jsx() {
        return None;
    }
    let mut chunks = Vec::new();
    let env = HashMap::new();
    let mut visiting = HashSet::new();
    let mut inlined_components = HashSet::new();
    compiler::compile_jsx_str_into_chunks(
        expr_src,
        ctx,
        safe_raw_vars,
        &env,
        0,
        &mut visiting,
        &mut inlined_components,
        &mut chunks,
    )?;
    Some(finalize_chunks(chunks, inlined_components))
}


/// Merge adjacent static chunks and emit the final minimal JS string expression.
pub(super) fn finalize_chunks(
    chunks: Vec<HtmlChunk>,
    inlined_components: HashSet<String>,
) -> CompiledHtml {
    let mut merged: Vec<HtmlChunk> = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        match chunk {
            HtmlChunk::Static(s) => {
                if s.is_empty() {
                    continue;
                }
                if let Some(HtmlChunk::Static(prev)) = merged.last_mut() {
                    prev.push_str(&s);
                } else {
                    merged.push(HtmlChunk::Static(s));
                }
            }
            HtmlChunk::Conditional { cond, cons, alt } => {
                if let Some(HtmlChunk::Conditional {
                    cond: prev_cond,
                    cons: prev_cons,
                    alt: prev_alt,
                }) = merged.last_mut()
                {
                    if prev_cond == &cond {
                        prev_cons.extend(cons);
                        prev_alt.extend(alt);
                        continue;
                    }
                }
                merged.push(HtmlChunk::Conditional { cond, cons, alt });
            }
            other => merged.push(other),
        }
    }

    if merged.is_empty() {
        return CompiledHtml {
            js_expr: "\"\"".to_string(),
            is_static: true,
            needs_hesc: false,
            needs_hesc_dec: false,
            needs_hchild: false,
            needs_hmap: false,
            has_user_call: false,
            is_async: false,
            inlined_components,
            chunks: Vec::new(),
        };
    }

    if merged.len() == 1 {
        if let HtmlChunk::Static(s) = &merged[0] {
            return CompiledHtml {
                js_expr: format!("{s:?}"),
                is_static: true,
                needs_hesc: false,
                needs_hesc_dec: false,
                needs_hchild: false,
                needs_hmap: false,
                has_user_call: false,
                is_async: false,
                inlined_components,
                chunks: merged,
            };
        }
    }

    let has_static = merged.iter().any(|c| matches!(c, HtmlChunk::Static(_)));
    let dyn_count = merged
        .iter()
        .filter(|c| !matches!(c, HtmlChunk::Static(_)))
        .count();
    let has_hmap = merged.iter().any(|c| {
        matches!(c, HtmlChunk::DynamicRaw(e) | HtmlChunk::AsyncRaw(e) if e.contains("__pyris_hmap("))
    });
    let use_template = has_static && dyn_count >= 2 && !has_hmap;

    let mut needs_hesc = false;
    let mut needs_hesc_dec = false;
    let mut needs_hchild = false;
    let mut is_async = false;
    let mut parts: Vec<String> = Vec::with_capacity(merged.len());
    let mut tpl = if use_template {
        String::from("`")
    } else {
        String::new()
    };
    let mut has_string_prefix = false;

    fn escape_tpl_quasi(s: &str, out: &mut String) {
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => out.push_str("\\\\"),
                b'`' => out.push_str("\\`"),
                b'$' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
                    out.push_str("\\${");
                    i += 1;
                }
                b'\r' => out.push_str("\\r"),
                b'\n' => out.push_str("\\n"),
                _ => {
                    let ch = s[i..].chars().next().unwrap();
                    if ch == '\u{2028}' {
                        out.push_str("\\u2028");
                    } else if ch == '\u{2029}' {
                        out.push_str("\\u2029");
                    } else {
                        out.push(ch);
                    }
                    i += ch.len_utf8();
                    continue;
                }
            }
            i += 1;
        }
    }

    fn is_guaranteed_string_raw(e: &str) -> bool {
        (e.starts_with("(() => {") && e.ends_with("})()"))
            || (e.starts_with("(await (async () => {") && e.ends_with(")())"))
            || (e.starts_with("__pyris_hmap(") && e.ends_with(')'))
    }

    for chunk in &merged {
        match chunk {
            HtmlChunk::Static(s) => {
                has_string_prefix = true;
                if use_template {
                    escape_tpl_quasi(s, &mut tpl);
                } else {
                    parts.push(format!("{s:?}"));
                }
            }
            HtmlChunk::DynamicRaw(e) => {
                if use_template {
                    tpl.push_str("${");
                    tpl.push_str(e);
                    tpl.push('}');
                } else if is_guaranteed_string_raw(e) {
                    has_string_prefix = true;
                    if merged.len() == 1 || (e.starts_with('(') && e.ends_with(')')) {
                        parts.push(e.clone());
                    } else {
                        parts.push(format!("({e})"));
                    }
                } else {
                    if !has_string_prefix {
                        parts.push("\"\"".to_string());
                        has_string_prefix = true;
                    }
                    if is_simple_atomic_js_expr(e) {
                        parts.push(e.clone());
                    } else {
                        parts.push(format!("({e})"));
                    }
                }
            }
            HtmlChunk::AsyncRaw(e) => {
                is_async = true;
                if use_template {
                    tpl.push_str("${");
                    tpl.push_str(e);
                    tpl.push('}');
                } else if is_guaranteed_string_raw(e) {
                    has_string_prefix = true;
                    parts.push(e.clone());
                } else {
                    if !has_string_prefix {
                        parts.push("\"\"".to_string());
                        has_string_prefix = true;
                    }
                    parts.push(format!("({e})"));
                }
            }
            HtmlChunk::DynamicEscaped(e) => {
                has_string_prefix = true;
                let expr = if let Some(param_var) = extract_decode_param_var(e) {
                    needs_hesc_dec = true;
                    needs_hesc = true;
                    format!("__pyris_hesc_dec({param_var})")
                } else {
                    needs_hesc = true;
                    format!("__pyris_hesc({e})")
                };
                if use_template {
                    tpl.push_str("${");
                    tpl.push_str(&expr);
                    tpl.push('}');
                } else {
                    parts.push(expr);
                }
            }
            HtmlChunk::DynamicChild(e) => {
                needs_hesc = true;
                needs_hchild = true;
                has_string_prefix = true;
                if use_template {
                    tpl.push_str("${__pyris_hchild(");
                    tpl.push_str(e);
                    tpl.push_str(")}");
                } else {
                    parts.push(format!("__pyris_hchild({e})"));
                }
            }
            HtmlChunk::Conditional { cond, cons, alt } => {
                let cons_html = finalize_chunks(cons.clone(), HashSet::new());
                let alt_html = finalize_chunks(alt.clone(), HashSet::new());
                if cons_html.is_async || alt_html.is_async {
                    is_async = true;
                }
                has_string_prefix = true;
                let cons_js = if is_simple_atomic_js_expr(&cons_html.js_expr) {
                    cons_html.js_expr
                } else {
                    format!("({})", cons_html.js_expr)
                };
                let alt_js = if is_simple_atomic_js_expr(&alt_html.js_expr) {
                    alt_html.js_expr
                } else {
                    format!("({})", alt_html.js_expr)
                };
                let cond_js = if cond_needs_parens(cond) {
                    format!("({cond})")
                } else {
                    cond.clone()
                };
                if use_template {
                    tpl.push_str("${");
                    tpl.push_str(&cond_js);
                    tpl.push_str(" ? ");
                    tpl.push_str(&cons_js);
                    tpl.push_str(" : ");
                    tpl.push_str(&alt_js);
                    tpl.push('}');
                } else {
                    parts.push(format!("({cond_js} ? {cons_js} : {alt_js})"));
                }
            }
        }
    }

    let js_expr = if use_template {
        tpl.push('`');
        tpl
    } else {
        parts.join(" + ")
    };
    let needs_hmap = js_expr.contains("__pyris_hmap(");
    let needs_hchild = needs_hchild || js_expr.contains("__pyris_hchild(");
    let needs_hesc_dec = needs_hesc_dec || js_expr.contains("__pyris_hesc_dec(");
    let needs_hesc = needs_hesc || needs_hchild || needs_hesc_dec || js_expr.contains("__pyris_hesc(");
    let has_user_call = expr_has_non_builtin_call(&js_expr);
    CompiledHtml {
        js_expr,
        is_static: false,
        needs_hesc,
        needs_hesc_dec,
        needs_hchild,
        needs_hmap,
        has_user_call,
        is_async,
        inlined_components,
        chunks: merged,
    }
}

/// Check if an identifier appears in a JS source string as a whole word.
pub fn contains_ident(code: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = code.as_bytes();
    let needle = ident.as_bytes();
    let mut start = 0;
    while let Some(pos) = code[start..].find(ident) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let after = abs + needle.len();
        let after_ok = after >= bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// True if `s` is a simple atomic JS expression (identifier, dotted member chain,
/// quoted string literal, or non-negative numeric literal) that never needs outer parens
/// in string concatenation or ternary alternate position.
pub(super) fn is_simple_atomic_js_expr(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        let q = t.as_bytes()[0];
        let mut esc = false;
        let mut ok = true;
        for &b in &t.as_bytes()[1..t.len() - 1] {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == q {
                ok = false;
                break;
            }
        }
        if ok && !esc {
            return true;
        }
    }
    if t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && t.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    t.split('.').all(|seg| {
        !seg.is_empty()
            && seg.bytes().enumerate().all(|(i, b)| {
                if i == 0 {
                    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
                } else {
                    is_ident_byte(b)
                }
            })
    })
}

/// Returns true when `s` needs outer parens in `({s} ? cons : alt)`.
/// Only top-level `?`, `,`, or bare assignment `=` (not `==`/`===`/`!=`/`!==`/`<=`/`>=`/`=>`)
/// have lower precedence than the ternary operator.
fn cond_needs_parens(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut depth: i32 = 0;
    let mut i = 0;
    let mut quote: u8 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = b,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'?' | b',' if depth == 0 => return true,
            b'=' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                let is_cmp_or_arrow = prev == b'='
                    || prev == b'!'
                    || prev == b'<'
                    || prev == b'>'
                    || next == b'='
                    || next == b'>';
                if !is_cmp_or_arrow {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}
