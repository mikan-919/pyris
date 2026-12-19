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
    println!("  pyris init [dir] [-t|--template cloudflare|bun|node] [--force]");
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
        Some("init") => {
            run_init(&args[1..]);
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

    let options = CompileOptions { strict, minify, sourcemap, out_dir: None };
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
    let mut effective_options = options.clone();
    if effective_options.out_dir.is_none() {
        effective_options.out_dir = out_path.and_then(Path::parent).map(Path::to_path_buf);
    }
    match compile_file(entry_path, &effective_options) {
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
                let tmp_filename = format!(
                    ".{}.tmp",
                    out.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("index.js")
                );
                let tmp_path = out.with_file_name(tmp_filename);
                let write_res = fs::write(&tmp_path, &final_code).and_then(|()| {
                    fs::rename(&tmp_path, out).or_else(|_| {
                        let res = fs::write(out, &final_code);
                        let _ = fs::remove_file(&tmp_path);
                        res
                    })
                });
                if let Err(err) = write_res {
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
  let latestGen = 0;
  process.stdin.on("data", async (chunk) => {{
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf("\n")) !== -1) {{
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line.startsWith("reload ")) {{
        const gen = line.slice(7).trim();
        const genNum = Number(gen);
        const t0 = performance.now();
        try {{
          const mod = await import(`./dev-app.mjs?v=${{gen}}`);
          if (!Number.isNaN(genNum) && genNum < latestGen) continue;
          if (!Number.isNaN(genNum)) latestGen = genNum;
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
    const setCookies = typeof webRes.headers.getSetCookie === "function" ? webRes.headers.getSetCookie() : [];
    webRes.headers.forEach((v, k) => {{ if (k.toLowerCase() !== "set-cookie") res.setHeader(k, v); }});
    if (setCookies.length > 0) res.setHeader("set-cookie", setCookies);
    if (webRes.body && req.method !== "HEAD") {{
      for await (const chunk of webRes.body) {{
        res.write(chunk);
      }}
      res.end();
    }} else {{
      res.end();
    }}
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
        out_dir: None,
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
    let entry_dotenv_path = watch_root.join(".env");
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
            let env_changed = prev.get(&dotenv_path) != next.get(&dotenv_path)
                || prev.get(&entry_dotenv_path) != next.get(&entry_dotenv_path);
            let t0 = Instant::now();
            println!("pyris dev: change detected, rebuilding...");
            if let Some(new_deps) = build_once(&entry_path, Some(&out_js), &options, false, false, false, false, false) {
                tracked_deps = new_deps;
                let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
                reload_gen += 1;
                // If compiled `dev-app.mjs` retains un-inlined relative passthrough imports
                // (`from "./..."` or `from "../..."`), respawn the child worker so Bun/Node's
                // ESM module cache cannot serve stale transitive helper modules.
                let has_rel_passthrough = fs::read_to_string(&out_js)
                    .map(|code| {
                        code.contains("from \"./")
                            || code.contains("from \"../")
                            || code.contains("from './")
                            || code.contains("from '../")
                    })
                    .unwrap_or(false);
                let hot_reloaded = if !env_changed && !has_rel_passthrough {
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
    for dotenv in [PathBuf::from(".env"), watch_root.join(".env")] {
        if let Ok(meta) = fs::metadata(&dotenv) {
            if let Ok(mtime) = meta.modified() {
                map.insert(dotenv, mtime);
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitTemplate {
    Cloudflare,
    Bun,
    Node,
}

impl InitTemplate {
    fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "cloudflare" | "cf" | "workers" => Ok(Self::Cloudflare),
            "bun" => Ok(Self::Bun),
            "node" | "nodejs" => Ok(Self::Node),
            other => Err(format!(
                "unknown template `{other}` (expected `cloudflare`, `bun`, or `node`)"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Bun => "bun",
            Self::Node => "node",
        }
    }
}

fn sanitize_package_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        String::from("my-pyris-app")
    } else {
        out
    }
}

fn derive_project_name(dir: &Path) -> String {
    if let Some(name) = dir.file_name().and_then(|s| s.to_str()) {
        if name != "." && name != ".." {
            return sanitize_package_name(name);
        }
    }
    if let Ok(cwd) = env::current_dir() {
        if let Some(name) = cwd.file_name().and_then(|s| s.to_str()) {
            return sanitize_package_name(name);
        }
    }
    String::from("my-pyris-app")
}

fn build_init_files(project_name: &str, template: InitTemplate) -> Vec<(&'static str, String)> {
    let pyris_ver = env!("CARGO_PKG_VERSION");
    let dev_script = match template {
        InitTemplate::Cloudflare => "pyris dev src/index.ts --port 3000",
        InitTemplate::Bun => "pyris dev src/index.ts --port 3000 --runtime bun",
        InitTemplate::Node => "pyris dev src/index.ts --port 3000 --runtime node",
    };

    let extra_scripts = match template {
        InitTemplate::Cloudflare => ",\n    \"deploy\": \"npm run build && wrangler deploy\"",
        InitTemplate::Bun => ",\n    \"start\": \"bun run dist/index.js\"",
        InitTemplate::Node => ",\n    \"start\": \"node server.mjs\"",
    };

    let extra_dev_deps = match template {
        InitTemplate::Cloudflare => ",\n    \"wrangler\": \"^4.0.0\"",
        InitTemplate::Bun => "",
        InitTemplate::Node => ",\n    \"@types/node\": \"^22.0.0\"",
    };

    let package_json = format!(
        r#"{{
  "name": "{project_name}",
  "version": "0.1.0",
  "private": true,
  "type": "module",
  "scripts": {{
    "dev": "{dev_script}",
    "build": "pyris build src/index.ts -o dist/index.js --minify --sourcemap",
    "build:explain": "pyris build src/index.ts -o dist/index.js --minify --explain",
    "check": "pyris build src/index.ts -o dist/index.js --minify --fail-on-fallback"{extra_scripts}
  }},
  "dependencies": {{
    "hono": "^5.0.0"
  }},
  "devDependencies": {{
    "pyris": "^{pyris_ver}",
    "typescript": "^5.8.0"{extra_dev_deps}
  }}
}}
"#
    );

    let tsconfig_json = String::from(
        r#"{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "strict": true,
    "skipLibCheck": true,
    "noEmit": true,
    "jsx": "react-jsx",
    "jsxImportSource": "hono/jsx"
  },
  "include": ["src"]
}
"#,
    );

    let gitignore = String::from(
        r#"node_modules/
dist/
.wrangler/
.env
"#,
    );

    let index_ts = match template {
        InitTemplate::Cloudflare => String::from(
            r#"import { Hono } from "hono";
import { poweredBy } from "hono/powered-by";
import { secureHeaders } from "hono/secure-headers";

type Bindings = {
  APP_ENV?: string;
};

const app = new Hono<{ Bindings: Bindings }>();

app.use("*", poweredBy());
app.use("*", secureHeaders());

app.get("/", (c) => c.json({ ok: true, framework: "pyris", runtime: "cloudflare" }));
app.get("/health", (c) => c.text("ok"));
app.get("/hello/:name", (c) => c.json({ message: `Hello, ${c.req.param("name")}!` }));
app.get("/env", (c) => c.json({ env: c.env?.APP_ENV ?? "development" }));

export default app;
"#,
        ),
        InitTemplate::Bun | InitTemplate::Node => format!(
            r#"import {{ Hono }} from "hono";
import {{ poweredBy }} from "hono/powered-by";
import {{ secureHeaders }} from "hono/secure-headers";

const app = new Hono();

app.use("*", poweredBy());
app.use("*", secureHeaders());

app.get("/", (c) => c.json({{ ok: true, framework: "pyris", runtime: "{}" }}));
app.get("/health", (c) => c.text("ok"));
app.get("/hello/:name", (c) => c.json({{ message: `Hello, ${{c.req.param("name")}}!` }}));

export default app;
"#,
            template.as_str()
        ),
    };

    let mut files = vec![
        ("package.json", package_json),
        ("tsconfig.json", tsconfig_json),
        (".gitignore", gitignore),
        ("src/index.ts", index_ts),
    ];

    match template {
        InitTemplate::Cloudflare => {
            let wrangler_toml = format!(
                r#"name = "{project_name}"
main = "dist/index.js"
compatibility_date = "2026-12-01"

[vars]
APP_ENV = "production"
"#
            );
            files.push(("wrangler.toml", wrangler_toml));
        }
        InitTemplate::Node => {
            let server_mjs = String::from(
                r#"import http from "node:http";
import app from "./dist/index.js";

const host = process.env.HOST ?? "127.0.0.1";
const port = Number(process.env.PORT ?? 3000);

const server = http.createServer(async (req, res) => {
  const url = `http://${req.headers.host || `${host}:${port}`}${req.url || "/"}`;
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const body =
    chunks.length > 0 && req.method !== "GET" && req.method !== "HEAD"
      ? Buffer.concat(chunks)
      : undefined;
  const webReq = new Request(url, { method: req.method, headers: req.headers, body });
  const webRes = await app.fetch(webReq);
  res.statusCode = webRes.status;
  const setCookies = typeof webRes.headers.getSetCookie === "function" ? webRes.headers.getSetCookie() : [];
  webRes.headers.forEach((v, k) => {
    if (k.toLowerCase() !== "set-cookie") res.setHeader(k, v);
  });
  if (setCookies.length > 0) res.setHeader("set-cookie", setCookies);
  res.end(Buffer.from(await webRes.arrayBuffer()));
});

server.listen(port, host, () => {
  console.log(`Listening on http://${host}:${port}`);
});
"#,
            );
            files.push(("server.mjs", server_mjs));
        }
        InitTemplate::Bun => {}
    }

    files
}

fn init_project(dir: &Path, template: InitTemplate, force: bool) -> Result<Vec<PathBuf>, String> {
    let project_name = derive_project_name(dir);
    let files = build_init_files(&project_name, template);

    if !force {
        let mut existing = Vec::new();
        for (rel, _) in &files {
            let full = dir.join(rel);
            if full.exists() {
                existing.push(*rel);
            }
        }
        if !existing.is_empty() {
            return Err(format!(
                "refusing to overwrite existing file(s): {} (pass `--force` to overwrite)",
                existing.join(", ")
            ));
        }
    }

    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create directory `{}`: {e}", dir.display()))?;

    let mut written = Vec::with_capacity(files.len());
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory `{}`: {e}", parent.display()))?;
        }
        fs::write(&full, content)
            .map_err(|e| format!("failed to write `{}`: {e}", full.display()))?;
        written.push(full);
    }
    Ok(written)
}

fn run_init(args: &[String]) {
    let mut dir: Option<PathBuf> = None;
    let mut template = InitTemplate::Cloudflare;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-t" | "--template" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("error: missing value for `--template`");
                    process::exit(1);
                };
                match InitTemplate::parse(val) {
                    Ok(t) => template = t,
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        process::exit(1);
                    }
                }
            }
            "-f" | "--force" => force = true,
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option `{arg}`");
                process::exit(1);
            }
            arg => {
                if dir.is_none() {
                    dir = Some(PathBuf::from(arg));
                } else {
                    eprintln!("error: unexpected positional argument `{arg}`");
                    process::exit(1);
                }
            }
        }
        i += 1;
    }

    let target_dir = dir.unwrap_or_else(|| PathBuf::from("."));
    match init_project(&target_dir, template, force) {
        Ok(written) => {
            println!(
                "pyris: initialized {} project in `{}` ({} files)",
                template.as_str(),
                target_dir.display(),
                written.len()
            );
            for path in &written {
                println!("  + {}", path.display());
            }
            println!("\nNext steps:");
            if target_dir != Path::new(".") {
                println!("  cd {}", target_dir.display());
            }
            match template {
                InitTemplate::Bun => {
                    println!("  bun install");
                    println!("  bun run dev");
                    println!("  bun run build:explain");
                }
                InitTemplate::Cloudflare | InitTemplate::Node => {
                    println!("  npm install");
                    println!("  npm run dev");
                    println!("  npm run build:explain");
                }
            }
        }
        Err(msg) => {
            eprintln!("error: {msg}");
            process::exit(1);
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

    #[test]
    fn init_project_scaffolds_all_templates_with_100_percent_zero_context() {
        for template in [InitTemplate::Cloudflare, InitTemplate::Bun, InitTemplate::Node] {
            let base = env::temp_dir().join(format!(
                "pyris_cli_init_test_{}_{}",
                template.as_str(),
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&base);

            let written = init_project(&base, template, false).expect("init_project should succeed");
            assert!(written.iter().any(|p| p.ends_with("package.json")));
            assert!(written.iter().any(|p| p.ends_with("tsconfig.json")));
            assert!(written.iter().any(|p| p.ends_with(".gitignore")));
            assert!(written.iter().any(|p| p.ends_with("src/index.ts")));
            if template == InitTemplate::Cloudflare {
                assert!(written.iter().any(|p| p.ends_with("wrangler.toml")));
            }
            if template == InitTemplate::Node {
                assert!(written.iter().any(|p| p.ends_with("server.mjs")));
            }

            // Re-running without --force must refuse to overwrite
            let err = init_project(&base, template, false).expect_err("expected overwrite refusal");
            assert!(err.contains("--force"), "unexpected error: {err}");

            // Re-running with --force must succeed
            init_project(&base, template, true).expect("init_project with --force should succeed");

            // Generated src/index.ts must compile to 100% Zero-Context with zero fallbacks
            let entry = base.join("src/index.ts");
            let compiled = compile_file(&entry, &CompileOptions::default())
                .expect("scaffolded src/index.ts must compile cleanly");
            assert!(
                !has_fallback(&compiled.report),
                "template `{}` had fallback: {}",
                template.as_str(),
                format_optimization_report(&compiled.report, true)
            );
            assert!(
                compiled.report.context_eliminated,
                "template `{}` did not eliminate __PyrisContext",
                template.as_str()
            );

            let _ = fs::remove_dir_all(&base);
        }
    }
}
