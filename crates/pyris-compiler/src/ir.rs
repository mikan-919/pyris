//! Intermediate Representation (IR) for statically extracted Hono applications.

use crate::path::ParsedPath;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Options,
    Head,
    Query,
    All,
    Custom(String),
}

impl HttpMethod {
    pub fn from_method_name(name: &str) -> Option<Self> {
        match name {
            "get" => Some(Self::Get),
            "post" => Some(Self::Post),
            "put" => Some(Self::Put),
            "delete" => Some(Self::Delete),
            "patch" => Some(Self::Patch),
            "options" => Some(Self::Options),
            "query" => Some(Self::Query),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    pub fn from_http_verb(verb: &str) -> Self {
        match verb.to_ascii_uppercase().as_str() {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "DELETE" => Self::Delete,
            "PATCH" => Self::Patch,
            "OPTIONS" => Self::Options,
            "HEAD" => Self::Head,
            "QUERY" => Self::Query,
            "ALL" => Self::All,
            other => Self::Custom(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
            Self::Options => "OPTIONS",
            Self::Head => "HEAD",
            Self::Query => "QUERY",
            Self::All => "ALL",
            Self::Custom(s) => s.as_str(),
        }
    }
}

/// Hono v5 `defineHandler({ param, query, header, cookie, form, json, body, response })(...mws, handler)`
/// metadata attached to a `HandlerExpr` for Zero-Context AOT fusion while keeping `js_code` intact
/// for guaranteed-safe `__PyrisContext` fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefineHandlerForm2 {
    /// Input targets in Hono v5 fixed order:
    /// `("param" | "query" | "header" | "cookie" | "form" | "json" | "body", schema_or_fn_js)`
    pub inputs: Vec<(String, String)>,
    /// Subset of `inputs` targets whose validator expression is an adapted inline function
    /// `(value) => ...` rather than a Standard Schema.
    pub fn_targets: Vec<String>,
    /// Optional `response` Standard Schema or adapted inline transformer JS expression.
    pub response: Option<String>,
    /// Inner middlewares passed before the final handler in `defineHandler(opts)(...mws, final)`.
    pub mws: Vec<String>,
    /// Adapted 1-arg final handler JS `(c) => ...` binding the 2nd `input` parameter from
    /// `__pyris_dh_input` and adapting return values (including `__pyris_dh_resp` when `response` is set).
    pub final_handler_js: String,
}

/// A handler or middleware expression extracted as stripped JavaScript source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlerExpr {
    /// Unique hoisted identifier name (e.g. `__h_0` or `__m1_h_0`).
    pub id: String,
    /// JavaScript expression source code (TypeScript already stripped).
    pub js_code: String,
    /// True if this handler is already bound inside a `ModuleScope` IIFE.
    pub from_module_scope: bool,
    /// Optional Hono v5 `defineHandler` Form 2 metadata for Zero-Context AOT fusion.
    pub form2: Option<Box<DefineHandlerForm2>>,
}

/// A lexically isolated scope block emitted for an imported sub-app module.
/// Prevents identifier collisions between sub-app helper functions/constants while
/// keeping zero per-request overhead (evaluated once at module load time).
#[derive(Debug, Clone)]
pub struct ModuleScope {
    pub label: String,
    pub stmts: Vec<String>,
    pub handlers: Vec<HandlerExpr>,
}

/// Unresolved cross-file `app.route(prefix, importedIdent)` reference.
#[derive(Debug, Clone)]
pub struct PendingRouteImport {
    pub order: usize,
    pub prefix: String,
    pub import_source: String,
    pub imported_name: ImportedName,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportedName {
    Default,
    Named(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    /// Global registration order index (preserves Hono onion-model ordering).
    pub order: usize,
    pub method: HttpMethod,
    pub path: ParsedPath,
    pub base_path: String,
    pub handlers: Vec<HandlerExpr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiddlewareEntry {
    /// Global registration order index (preserves Hono onion-model ordering).
    pub order: usize,
    pub path: ParsedPath,
    pub base_path: String,
    pub except_paths: Vec<ParsedPath>,
    pub handlers: Vec<HandlerExpr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportKind {
    Default,
    Named(String),
    None,
}

#[derive(Debug, Clone)]
pub struct ImportedJsxModule {
    /// Original relative import specifier (e.g. `"./components/ui"`).
    pub import_source: String,
    /// Transpiled ESM JavaScript of the imported component file (TSX -> `_jsx`/`_jsxs`).
    pub js_source: String,
    /// `(imported_name, local_name)` pairs (`imported_name == "default"` for default imports).
    pub bindings: Vec<(String, String)>,
    /// True if directly imported by an app/sub-app entry file (eligible for entry import pruning).
    pub is_direct_import: bool,
}

/// Evaluated compile-time constant exported by a side-effect-free relative module
/// (used to fold cross-file middleware config constants into Zero-Context AOT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalConstValue {
    Str(String),
    U64(u64),
    StrArray(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct AppIR {
    pub app_name: String,
    pub strict: bool,
    pub routes: Vec<RouteEntry>,
    pub middlewares: Vec<MiddlewareEntry>,
    pub not_found: Option<HandlerExpr>,
    pub on_error: Option<HandlerExpr>,
    /// Auxiliary error handlers from nested `subApp.onError(...)` boundaries referenced by `__pyris_wrap_err`.
    pub sub_on_errors: Vec<HandlerExpr>,
    /// Non-Hono statements (imports, helper functions, constants) preserved in output.
    pub passthrough_imports: Vec<String>,
    pub passthrough_stmts: Vec<String>,
    /// Lexically isolated IIFE scopes for imported cross-file sub-apps.
    pub module_scopes: Vec<ModuleScope>,
    /// Cross-file `app.route(prefix, subApp)` calls pending resolution by the project loader.
    pub pending_route_imports: Vec<PendingRouteImport>,
    /// Cross-file JSX component modules loaded for AOT component inlining.
    pub imported_jsx_modules: Vec<ImportedJsxModule>,
    /// Cross-file relative-imported immutable config constants (local ident -> value).
    pub external_consts: std::collections::HashMap<String, ExternalConstValue>,
    /// Local names whose cross-file external const values conflicted across merged sub-apps.
    pub ambiguous_external_consts: std::collections::HashSet<String>,
    /// Runtime statements that dynamically mutate the Hono app (hybrid fallback tier).
    pub dynamic_stmts: Vec<String>,
    pub export_kind: ExportKind,
}

impl AppIR {
    pub fn new(app_name: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            strict: true,
            routes: Vec::new(),
            middlewares: Vec::new(),
            not_found: None,
            on_error: None,
            sub_on_errors: Vec::new(),
            passthrough_imports: Vec::new(),
            passthrough_stmts: Vec::new(),
            module_scopes: Vec::new(),
            pending_route_imports: Vec::new(),
            imported_jsx_modules: Vec::new(),
            external_consts: std::collections::HashMap::new(),
            ambiguous_external_consts: std::collections::HashSet::new(),
            dynamic_stmts: Vec::new(),
            export_kind: ExportKind::None,
        }
    }
}
