use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use pyris_compiler::{CompileOptions, OptimizationReport, compile_file, generate_client_file};

fn print_help() {
    println!("pyris {}", env!("CARGO_PKG_VERSION"));
    println!("Ahead-of-time compiler for Hono-compatible applications\n");
    println!("USAGE:");
    println!("  pyris build <entry> [-o|--out <file>] [--minify] [--sourcemap] [--strict] [--inspect] [--stats] [--explain] [--fail-on-fallback] [--watch] [--json]");
    println!("  pyris client <entry> [-o|--out <file>]");
    println!("  pyris dev <entry> [-p|--port <port>] [--host <host>] [--runtime bun|node] [--strict] [--no-log]");
    println!("  pyris --version");
    println!("  pyris --help");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") => {
            print_help();
        }
        Some("-V") | Some("--version") => {
            println!("pyris {}", env!("CARGO_PKG_VERSION"));
        }
        Some("build") => {
            run_build(&args[1..]);
        }
        Some("client") => {
            run_client(&args[1..]);
        }
        Some("dev") => {
            run_dev(&args[1..]);
        }
        Some(cmd) => {
            eprintln!("error: unknown command `{cmd}`");
            print_help();
            process::exit(1);
        }
    }
}

fn run_build(args: &[String]) {
    let mut entry: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut strict = false;
    let mut minify = false;
    let mut sourcemap = false;
    let mut inspect = false;
    let mut stats = false;
    let mut explain = false;
    let mut fail_on_fallback = false;
    let mut watch = false;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for `--out`");
                    process::exit(1);
                };
                out_path = Some(PathBuf::from(val));
            }
            "--strict" => strict = true,
            "-m" | "--minify" => minify = true,
            "--sourcemap" => sourcemap = true,
            "--inspect" => inspect = true,
            "--stats" => stats = true,
            "--explain" => explain = true,
            "--fail-on-fallback" => fail_on_fallback = true,
            "-w" | "--watch" => watch = true,
            "--json" => json_output = true,
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option `{arg}`");
                process::exit(1);
            }
            arg => {
                if entry.is_none() {
                    entry = Some(PathBuf::from(arg));
                } else {
                    eprintln!("error: unexpected positional argument `{arg}`");
                    process::exit(1);
                }
            }
        }
        i += 1;
    }

    let Some(entry_path) = entry else {
        eprintln!("error: missing <entry> argument for `pyris build`");
        process::exit(1);
    };

    let options = CompileOptions { strict, minify, sourcemap };
    let initial_deps = build_once(
        &entry_path,
        out_path.as_deref(),
        &options,
        inspect,
        stats,
        explain,
        fail_on_fallback,
        json_output,
    );
    if !watch {
        if initial_deps.is_none() {
            process::exit(1);
        }
        return;
    }

    let mut tracked_deps = initial_deps.unwrap_or_default();
    let watch_root = entry_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let ext_count = count_external_deps(&watch_root, &tracked_deps);
    if ext_count > 0 {
        println!(
            "pyris: watching `{}` (+{ext_count} external dependencies) for changes (Ctrl+C to stop)...",
            watch_root.display()
        );
    } else {
        println!(
            "pyris: watching `{}` for changes (Ctrl+C to stop)...",
            watch_root.display()
        );
    }

    let mut prev = snapshot_mtimes_with_deps(&watch_root, &tracked_deps);
    loop {
        thread::sleep(Duration::from_millis(200));
        let next = snapshot_mtimes_with_deps(&watch_root, &tracked_deps);
        if next != prev {
            if let Some(new_deps) = build_once(
                &entry_path,
                out_path.as_deref(),
                &options,
                inspect,
                stats,
                explain,
                fail_on_fallback,
                json_output,
            ) {
                tracked_deps = new_deps;
            }
            prev = snapshot_mtimes_with_deps(&watch_root, &tracked_deps);
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_report_json(report: &OptimizationReport) -> String {
    let routes_json: Vec<String> = report
        .routes
        .iter()
        .map(|r| {
            let reason = match &r.fallback_reason {
                Some(s) => json_escape(s),
                None => "null".to_string(),
            };
            format!(
                "{{\"order\":{},\"method\":{},\"path\":{},\"static\":{},\"zeroContext\":{},\"async\":{},\"fusedMiddlewares\":{},\"fallbackReason\":{reason}}}",
                r.order,
                json_escape(&r.method),
                json_escape(&r.path),
                r.is_static,
                r.zero_context,
                r.is_async,
                r.fused_middlewares,
            )
        })
        .collect();
    let mws_json: Vec<String> = report
        .middlewares
        .iter()
        .map(|m| {
            let reason = match &m.fallback_reason {
                Some(s) => json_escape(s),
                None => "null".to_string(),
            };
            format!(
                "{{\"order\":{},\"path\":{},\"fused\":{},\"fallbackReason\":{reason}}}",
                m.order,
                json_escape(&m.path),
                m.fused,
            )
        })
        .collect();
    format!(
        "{{\"totalRoutes\":{},\"zeroContextRoutes\":{},\"contextFallbackRoutes\":{},\"totalMiddlewares\":{},\"fusedMiddlewares\":{},\"contextEliminated\":{},\"prunedImports\":{},\"outputBytes\":{},\"routes\":[{}],\"middlewares\":[{}]}}",
        report.total_routes,
        report.zero_context_routes,
        report.context_fallback_routes,
        report.total_middlewares,
        report.fused_middlewares,
        report.context_eliminated,
        report.pruned_imports,
        report.output_bytes,
        routes_json.join(","),
        mws_json.join(","),
    )
}

fn format_optimization_report(report: &OptimizationReport, explain: bool) -> String {
    let mut out = String::new();
    let route_pct = if report.total_routes == 0 {
        100.0
    } else {
        (report.zero_context_routes as f64 / report.total_routes as f64) * 100.0
    };
    let mw_pct = if report.total_middlewares == 0 {
        100.0
    } else {
        (report.fused_middlewares as f64 / report.total_middlewares as f64) * 100.0
    };
    let ctx_status = if report.context_eliminated {
        "eliminated"
    } else {
        "kept (fallback routes present)"
    };
    let size_kb = report.output_bytes as f64 / 1024.0;
    out.push_str("pyris: optimization summary\n");
    out.push_str(&format!(
        "  Zero-Context routes : {}/{} ({:.1}%)\n",
        report.zero_context_routes, report.total_routes, route_pct
    ));
    out.push_str(&format!(
        "  Fused middlewares   : {}/{} ({:.1}%)\n",
        report.fused_middlewares, report.total_middlewares, mw_pct
    ));
    out.push_str(&format!("  __PyrisContext      : {ctx_status}\n"));
    out.push_str(&format!(
        "  Pruned imports      : {}\n",
        report.pruned_imports
    ));
    out.push_str(&format!(
        "  Output size         : {:.2} KB ({} bytes)\n",
        size_kb, report.output_bytes
    ));

    if explain {
        if !report.middlewares.is_empty() {
            out.push_str(&format!("\n  Middlewares ({}):\n", report.middlewares.len()));
            for mw in &report.middlewares {
                if mw.fused {
                    out.push_str(&format!("    [FUSED]    USE {}\n", mw.path));
                } else {
                    let reason = mw.fallback_reason.as_deref().unwrap_or("not fused");
                    out.push_str(&format!("    [FALLBACK] USE {} -> {reason}\n", mw.path));
                }
            }
        }
        if !report.routes.is_empty() {
            out.push_str(&format!("\n  Routes ({}):\n", report.routes.len()));
            for r in &report.routes {
                let kind = if r.is_static { "static" } else { "dynamic" };
                if r.zero_context {
                    let mode = if r.is_async { "async" } else { "sync" };
                    let mw_note = if r.fused_middlewares > 0 {
                        format!(", {} fused mw", r.fused_middlewares)
                    } else {
                        String::new()
                    };
                    out.push_str(&format!(
                        "    [ZERO-CTX] {:6} {:<28} ({kind}, {mode}{mw_note})\n",
                        r.method, r.path
                    ));
                } else {
                    let reason = r.fallback_reason.as_deref().unwrap_or("fallback");
                    out.push_str(&format!(
                        "    [FALLBACK] {:6} {:<28} ({kind}) -> {reason}\n",
                        r.method, r.path
                    ));
                }
            }
        }
    }
    out
}

fn has_fallback(report: &OptimizationReport) -> bool {
    report.context_fallback_routes > 0 || report.fused_middlewares < report.total_middlewares
}

#[allow(clippy::too_many_arguments)]
fn build_once(
    entry_path: &Path,
    out_path: Option<&Path>,
    options: &CompileOptions,
    inspect: bool,
    stats: bool,
    explain: bool,
    fail_on_fallback: bool,
    json_output: bool,
) -> Option<Vec<PathBuf>> {
    match compile_file(entry_path, options) {
        Ok(result) => {
            let fallback_triggered = fail_on_fallback && has_fallback(&result.report);
            if json_output {
                let code_json = json_escape(&result.code);
                let map_json = result.sourcemap.as_deref().unwrap_or("null");
                let deps_json: Vec<String> = result
                    .dependencies
                    .iter()
                    .map(|p| json_escape(&p.to_string_lossy()))
                    .collect();
                let diags_json: Vec<String> = result
                    .diagnostics
                    .iter()
                    .map(|d| json_escape(&d.to_string()))
                    .collect();
                if stats || explain || fail_on_fallback {
                    let report_json = format_report_json(&result.report);
                    println!(
                        "{{\"code\":{code_json},\"map\":{map_json},\"dependencies\":[{}],\"diagnostics\":[{}],\"report\":{report_json}}}",
                        deps_json.join(","),
                        diags_json.join(",")
                    );
                } else {
                    println!(
                        "{{\"code\":{code_json},\"map\":{map_json},\"dependencies\":[{}],\"diagnostics\":[{}]}}",
                        deps_json.join(","),
                        diags_json.join(",")
                    );
                }
                if fallback_triggered {
                    let unfused_mws = result
                        .report
                        .total_middlewares
                        .saturating_sub(result.report.fused_middlewares);
                    eprintln!(
                        "error: `--fail-on-fallback` triggered ({} fallback route(s), {} unfused middleware(s))",
                        result.report.context_fallback_routes, unfused_mws
                    );
                    return None;
                }
                return Some(result.dependencies);
            }

            for diag in &result.diagnostics {
                eprintln!("{diag}");
            }

            if inspect {
                println!(
                    "App: {} (strict: {})",
                    result.app.app_name, result.app.strict
                );
                println!("Middlewares ({}):", result.app.middlewares.len());
                for mw in &result.app.middlewares {
                    println!("  [order {}] USE {}", mw.order, mw.path.raw);
                }
                println!("Routes ({}):", result.app.routes.len());
                for r in &result.app.routes {
                    let kind = if r.path.is_static() { "static" } else { "dynamic" };
                    println!(
                        "  [order {}] {:6} {} ({kind})",
                        r.order,
                        r.method.as_str(),
                        r.path.raw
                    );
                }
            }

            if let Some(out) = out_path {
                if let Some(parent) = out.parent() {
                    if !parent.as_os_str().is_empty() {
                        if let Err(err) = fs::create_dir_all(parent) {
                            eprintln!(
                                "error: failed to create output directory `{}`: {err}",
                                parent.display()
                            );
                            return None;
                        }
                    }
                }
                let mut final_code = result.code.clone();
                if let Some(map_json) = &result.sourcemap {
                    let map_filename = format!(
                        "{}.map",
                        out.file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("index.js")
                    );
                    let map_path = out.with_file_name(&map_filename);
                    if let Err(err) = fs::write(&map_path, map_json) {
                        eprintln!("error: failed to write `{}`: {err}", map_path.display());
                        return None;
                    }
                    final_code.push_str(&format!("\n//# sourceMappingURL={map_filename}\n"));
                }
                if let Err(err) = fs::write(out, &final_code) {
                    eprintln!("error: failed to write `{}`: {err}", out.display());
                    return None;
                }
                println!(
                    "pyris: compiled `{}` -> `{}` ({} routes, {} middlewares)",
                    entry_path.display(),
                    out.display(),
                    result.app.routes.len(),
                    result.app.middlewares.len()
                );
                if stats || explain {
                    print!("{}", format_optimization_report(&result.report, explain));
                }
            } else if stats || explain {
                print!("{}", format_optimization_report(&result.report, explain));
            } else if !inspect {
                print!("{}", result.code);
            }
            if fallback_triggered {
                if !explain {
                    eprint!("{}", format_optimization_report(&result.report, true));
                }
                let unfused_mws = result
                    .report
                    .total_middlewares
                    .saturating_sub(result.report.fused_middlewares);
                eprintln!(
                    "error: `--fail-on-fallback` triggered ({} fallback route(s), {} unfused middleware(s))",
                    result.report.context_fallback_routes, unfused_mws
                );
                return None;
            }
            Some(result.dependencies)
        }
        Err(diags) => {
            for diag in diags {
                eprintln!("{diag}");
            }
            None
        }
    }
}

fn snapshot_mtimes(root: &Path) -> HashMap<PathBuf, SystemTime> {
    let mut map = HashMap::new();
    collect_mtimes(root, &mut map);
    map
}

fn snapshot_mtimes_with_deps(root: &Path, deps: &[PathBuf]) -> HashMap<PathBuf, SystemTime> {
    let mut map = snapshot_mtimes(root);
    for dep in deps {
        if let Ok(meta) = fs::metadata(dep) {
            if let Ok(mtime) = meta.modified() {
                map.insert(dep.clone(), mtime);
            }
        }
    }
    map
}

fn count_external_deps(watch_root: &Path, deps: &[PathBuf]) -> usize {
    let canon_root = fs::canonicalize(watch_root).unwrap_or_else(|_| watch_root.to_path_buf());
    deps.iter()
        .filter(|dep| {
            let canon_dep = fs::canonicalize(dep).unwrap_or_else(|_| (*dep).clone());
            !canon_dep.starts_with(&canon_root)
        })
        .count()
}

fn collect_mtimes(dir: &Path, out: &mut HashMap<PathBuf, SystemTime>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if matches!(name, "dist" | "node_modules" | "target" | ".git" | ".pyris") {
            continue;
        }
        if path.is_dir() {
            collect_mtimes(&path, out);
        } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            if matches!(ext, "ts" | "tsx" | "mts" | "js" | "jsx" | "mjs") {
                if let Ok(meta) = fs::metadata(&path) {
                    if let Ok(mtime) = meta.modified() {
                        out.insert(path, mtime);
                    }
                }
            }
        }
    }
}

fn run_client(args: &[String]) {
    let mut entry: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for `--out`");
                    process::exit(1);
                };
                out_path = Some(PathBuf::from(val));
            }
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option `{arg}`");
                process::exit(1);
            }
            arg => {
                if entry.is_none() {
                    entry = Some(PathBuf::from(arg));
                } else {
                    eprintln!("error: unexpected positional argument `{arg}`");
                    process::exit(1);
                }
            }
        }
        i += 1;
    }

    let Some(entry_path) = entry else {
        eprintln!("error: missing <entry> argument for `pyris client`");
        process::exit(1);
    };

    let t0 = Instant::now();
    match generate_client_file(&entry_path) {
        Ok(output) => {
            for diag in &output.diagnostics {
                eprintln!("{diag}");
            }
            match out_path {
                Some(path) => {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            if let Err(err) = fs::create_dir_all(parent) {
                                eprintln!(
                                    "error: failed to create output directory `{}`: {err}",
                                    parent.display()
                                );
                                process::exit(1);
                            }
                        }
                    }
                    if let Err(err) = fs::write(&path, &output.code) {
                        eprintln!("error: failed to write `{}`: {err}", path.display());
                        process::exit(1);
                    }
                    println!(
                        "pyris: generated typed RPC client `{}` -> `{}` ({} routes, {:.1}ms)",
                        entry_path.display(),
                        path.display(),
                        output.route_count,
                        t0.elapsed().as_secs_f64() * 1000.0
                    );
                }
                None => {
                    print!("{}", output.code);
                }
            }
        }
        Err(diags) => {
            for diag in diags {
                eprintln!("{diag}");
            }
            process::exit(1);
        }
    }
}

fn generate_dev_runner_js(host: &str, port: u16, log_requests: bool) -> String {
    let host_json = json_escape(host);
    let log_flag = if log_requests { "true" } else { "false" };
    format!(
        r#"let currentApp = (await import("./dev-app.mjs?v=0")).default;
const host = {host_json};
const port = {port};
const logRequests = {log_flag};

async function handleFetch(req) {{
  const t0 = performance.now();
  try {{
    const res = await currentApp.fetch(req);
    if (logRequests) {{
      const ms = (performance.now() - t0).toFixed(1);
      const url = new URL(req.url);
      console.log(`  ${{req.method}} ${{url.pathname}}${{url.search}} ${{res.status}} ${{ms}}ms`);
    }}
    return res;
  }} catch (err) {{
    console.error("pyris dev: unhandled error:", err);
    return new Response("Internal Server Error", {{ status: 500 }});
  }}
}}

if (typeof process !== "undefined" && process.stdin) {{
  process.stdin.setEncoding("utf8");
  let buf = "";
  process.stdin.on("data", async (chunk) => {{
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf("\n")) !== -1) {{
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line.startsWith("reload ")) {{
        const gen = line.slice(7).trim();
        const t0 = performance.now();
        try {{
          const mod = await import(`./dev-app.mjs?v=${{gen}}`);
          currentApp = mod.default;
          const ms = (performance.now() - t0).toFixed(1);
          console.log(`pyris dev: hot-reloaded v${{gen}} in ${{ms}}ms (zero-downtime)`);
        }} catch (err) {{
          console.error("pyris dev: hot-reload failed (keeping previous build):", err);
        }}
      }}
    }}
  }});
  process.stdin.on("end", () => process.exit(0));
  process.stdin.on("close", () => process.exit(0));
}}

if (typeof Bun !== "undefined") {{
  const server = Bun.serve({{ hostname: host, port, fetch: handleFetch }});
  console.log(`pyris dev: listening on http://${{host}}:${{server.port}} (Bun, hot-reload enabled)`);
}} else {{
  const http = await import("node:http");
  const server = http.createServer(async (req, res) => {{
    const url = `http://${{req.headers.host || host + ":" + port}}${{req.url || "/"}}`;
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length > 0 && req.method !== "GET" && req.method !== "HEAD" ? Buffer.concat(chunks) : undefined;
    const webReq = new Request(url, {{ method: req.method, headers: req.headers, body }});
    const webRes = await handleFetch(webReq);
    res.statusCode = webRes.status;
    webRes.headers.forEach((v, k) => res.setHeader(k, v));
    const outBuf = Buffer.from(await webRes.arrayBuffer());
    res.end(outBuf);
  }});
  server.listen(port, host, () => console.log(`pyris dev: listening on http://${{host}}:${{port}} (Node.js, hot-reload enabled)`));
}}
"#
    )
}

fn run_dev(args: &[String]) {
    let mut entry: Option<PathBuf> = None;
    let mut port: u16 = 3000;
    let mut host = String::from("127.0.0.1");
    let mut runtime_override: Option<String> = None;
    let mut strict = false;
    let mut log_requests = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-p" | "--port" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for `--port`");
                    process::exit(1);
                };
                match val.parse::<u16>() {
                    Ok(p) => port = p,
                    Err(_) => {
                        eprintln!("error: invalid port `{val}`");
                        process::exit(1);
                    }
                }
            }
            "--host" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for `--host`");
                    process::exit(1);
                };
                host = val.clone();
            }
            "--runtime" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for `--runtime`");
                    process::exit(1);
                };
                if val != "bun" && val != "node" {
                    eprintln!("error: `--runtime` must be `bun` or `node`, got `{val}`");
                    process::exit(1);
                }
                runtime_override = Some(val.clone());
            }
            "--strict" => strict = true,
            "--no-log" => log_requests = false,
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option `{arg}`");
                process::exit(1);
            }
            arg => {
                if entry.is_none() {
                    entry = Some(PathBuf::from(arg));
                } else {
                    eprintln!("error: unexpected positional argument `{arg}`");
                    process::exit(1);
                }
            }
        }
        i += 1;
    }

    let Some(entry_path) = entry else {
        eprintln!("error: missing <entry> argument for `pyris dev`");
        process::exit(1);
    };

    let dev_dir = PathBuf::from(".pyris");
    if let Err(err) = fs::create_dir_all(&dev_dir) {
        eprintln!("error: failed to create `.pyris` directory: {err}");
        process::exit(1);
    }

    let out_js = dev_dir.join("dev-app.mjs");
    let runner_js = dev_dir.join("dev-server.mjs");
    let options = CompileOptions {
        strict,
        minify: false,
        sourcemap: true,
    };

    let runner_code = generate_dev_runner_js(&host, port, log_requests);
    if let Err(err) = fs::write(&runner_js, runner_code) {
        eprintln!("error: failed to write dev runner: {err}");
        process::exit(1);
    }

    let runtime = runtime_override
        .as_deref()
        .unwrap_or_else(|| detect_js_runtime())
        .to_string();
    let mut child: Option<Child> = None;
    let mut reload_gen: u64 = 0;

    let mut tracked_deps = match build_once(&entry_path, Some(&out_js), &options, false, false, false, false, false) {
        Some(deps) => {
            child = spawn_dev_server(&runtime, &runner_js);
            deps
        }
        None => Vec::new(),
    };

    let watch_root = entry_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let ext_count = count_external_deps(&watch_root, &tracked_deps);
    if ext_count > 0 {
        println!(
            "pyris dev: watching `{}` (+{ext_count} external dependencies) (Ctrl+C to stop)...",
            watch_root.display()
        );
    } else {
        println!(
            "pyris dev: watching `{}` (Ctrl+C to stop)...",
            watch_root.display()
        );
    }

    let dotenv_path = PathBuf::from(".env");
    let mut prev = snapshot_dev_mtimes(&watch_root, &tracked_deps);
    loop {
        thread::sleep(Duration::from_millis(150));
        let mut next = snapshot_dev_mtimes(&watch_root, &tracked_deps);
        if next != prev {
            // Debounce rapid multi-file saves (100ms quiet window)
            loop {
                thread::sleep(Duration::from_millis(100));
                let settled = snapshot_dev_mtimes(&watch_root, &tracked_deps);
                if settled == next {
                    break;
                }
                next = settled;
            }
            let env_changed = prev.get(&dotenv_path) != next.get(&dotenv_path);
            let t0 = Instant::now();
            println!("pyris dev: change detected, rebuilding...");
            if let Some(new_deps) = build_once(&entry_path, Some(&out_js), &options, false, false, false, false, false) {
                tracked_deps = new_deps;
                let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
                reload_gen += 1;
                let hot_reloaded = if !env_changed {
                    if let Some(ref mut c) = child {
                        if let Some(ref mut stdin) = c.stdin {
                            writeln!(stdin, "reload {reload_gen}").is_ok()
                                && stdin.flush().is_ok()
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };

                if hot_reloaded {
                    println!("pyris dev: rebuilt in {build_ms:.1}ms");
                } else {
                    if let Some(mut c) = child.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    child = spawn_dev_server(&runtime, &runner_js);
                }
            }
            prev = snapshot_dev_mtimes(&watch_root, &tracked_deps);
        }
    }
}

fn snapshot_dev_mtimes(watch_root: &Path, deps: &[PathBuf]) -> HashMap<PathBuf, SystemTime> {
    let mut map = snapshot_mtimes_with_deps(watch_root, deps);
    let dotenv = Path::new(".env");
    if let Ok(meta) = fs::metadata(dotenv) {
        if let Ok(mtime) = meta.modified() {
            map.insert(dotenv.to_path_buf(), mtime);
        }
    }
    map
}

fn load_dotenv(path: &Path) -> Vec<(String, String)> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim();
        if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            val = &val[1..val.len() - 1];
        }
        pairs.push((key.to_string(), val.to_string()));
    }
    pairs
}

fn detect_js_runtime() -> &'static str {
    if Command::new("bun").arg("--version").output().is_ok() {
        "bun"
    } else {
        "node"
    }
}

fn spawn_dev_server(runtime: &str, runner_js: &Path) -> Option<Child> {
    let mut cmd = Command::new(runtime);
    if runtime == "node" {
        cmd.arg("--enable-source-maps");
    }
    cmd.arg(runner_js);
    cmd.stdin(Stdio::piped());
    for (k, v) in load_dotenv(Path::new(".env")) {
        cmd.env(k, v);
    }
    match cmd.spawn() {
        Ok(child) => Some(child),
        Err(err) => {
            eprintln!("error: failed to start dev server with `{runtime}`: {err}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn snapshot_mtimes_with_deps_tracks_out_of_tree_files() {
        let base = env::temp_dir().join(format!(
            "pyris_cli_watch_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let app_dir = base.join("app");
        let shared_dir = base.join("shared");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&shared_dir).unwrap();

        let entry = app_dir.join("index.tsx");
        let shared_component = shared_dir.join("badge.tsx");
        fs::write(
            &shared_component,
            "export const Badge = ({ label }: { label: string }) => <span>{label}</span>;\n",
        )
        .unwrap();
        fs::write(
            &entry,
            r#"import { Hono } from "hono";
import { Badge } from "../shared/badge";
const app = new Hono();
app.get("/", (c) => c.html(<Badge label="hi" />));
export default app;
"#,
        )
        .unwrap();

        let compiled = compile_file(&entry, &CompileOptions::default()).expect("compile failed");
        let canon_shared = fs::canonicalize(&shared_component).unwrap();
        assert!(
            compiled.dependencies.iter().any(|d| {
                fs::canonicalize(d).map(|c| c == canon_shared).unwrap_or(false)
            }),
            "expected compiler dependencies to include out-of-tree JSX component: {:?}",
            compiled.dependencies
        );
        assert_eq!(count_external_deps(&app_dir, &compiled.dependencies), 1);

        let root_only = snapshot_mtimes(&app_dir);
        assert!(
            !root_only.keys().any(|k| {
                fs::canonicalize(k).map(|c| c == canon_shared).unwrap_or(false)
            }),
            "root-only snapshot should not contain out-of-tree file"
        );

        let snap1 = snapshot_mtimes_with_deps(&app_dir, &compiled.dependencies);
        assert!(
            snap1.keys().any(|k| {
                fs::canonicalize(k).map(|c| c == canon_shared).unwrap_or(false)
            }),
            "dependency-aware snapshot must track out-of-tree file"
        );

        // Bump mtime of the out-of-tree dependency and verify change detection
        let bumped = SystemTime::now() + Duration::from_secs(5);
        let file = fs::File::options().write(true).open(&shared_component).unwrap();
        file.set_modified(bumped).unwrap();

        let snap2 = snapshot_mtimes_with_deps(&app_dir, &compiled.dependencies);
        assert_ne!(snap1, snap2, "out-of-tree dependency edit must invalidate snapshot");

        // Ensure deterministic mtime comparison doesn't depend on sub-second sleep
        assert!(snap2.values().any(|t| *t > UNIX_EPOCH));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn generate_dev_runner_emits_hot_reload_and_host() {
        let code = generate_dev_runner_js("0.0.0.0", 4123, true);
        assert!(code.contains("const host = \"0.0.0.0\";"));
        assert!(code.contains("const port = 4123;"));
        assert!(code.contains("const logRequests = true;"));
        assert!(code.contains("line.startsWith(\"reload \")"));
        assert!(code.contains("import(`./dev-app.mjs?v=${gen}`)"));

        let quiet = generate_dev_runner_js("127.0.0.1", 3000, false);
        assert!(quiet.contains("const logRequests = false;"));
    }

    #[test]
    fn format_optimization_report_and_json_cover_stats_and_explain() {
        let src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("/ok", poweredBy());
app.get("/ok", (c) => c.json({ ok: true }));
app.get("/fallback", (c) => {
  c.res = new Response("custom");
  return c.res;
});

export default app;
"#;
        let out = pyris_compiler::compile_source(src, "cli_report.ts", &CompileOptions::default()).unwrap();
        let stats_txt = format_optimization_report(&out.report, false);
        assert!(stats_txt.contains("Zero-Context routes : 1/2 (50.0%)"));
        assert!(stats_txt.contains("Fused middlewares   : 1/1 (100.0%)"));
        assert!(stats_txt.contains("Pruned imports      : 1"));
        assert!(!stats_txt.contains("[ZERO-CTX]"));

        let explain_txt = format_optimization_report(&out.report, true);
        assert!(explain_txt.contains("[FUSED]    USE /ok"));
        assert!(explain_txt.contains("[ZERO-CTX] GET    /ok"));
        assert!(explain_txt.contains("[FALLBACK] GET    /fallback"));
        assert!(explain_txt.contains("c.res"));

        let json = format_report_json(&out.report);
        assert!(json.contains("\"totalRoutes\":2"));
        assert!(json.contains("\"zeroContextRoutes\":1"));
        assert!(json.contains("\"fusedMiddlewares\":1"));
        assert!(json.contains("\"fallbackReason\":"));
        assert!(has_fallback(&out.report));

        let clean_src = r#"
import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";

const app = new Hono();
app.use("*", poweredBy());
app.get("/ok", (c) => c.json({ ok: true }));
export default app;
"#;
        let clean_out =
            pyris_compiler::compile_source(clean_src, "cli_clean.ts", &CompileOptions::default())
                .unwrap();
        assert!(!has_fallback(&clean_out.report));
    }
}
