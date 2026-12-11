use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime};

use pyris_compiler::{CompileOptions, compile_file};

fn print_help() {
    println!("pyris {}", env!("CARGO_PKG_VERSION"));
    println!("Ahead-of-time compiler for Hono-compatible applications\n");
    println!("USAGE:");
    println!("  pyris build <entry> [-o|--out <file>] [--minify] [--sourcemap] [--strict] [--inspect] [--watch] [--json]");
    println!("  pyris dev <entry> [-p|--port <port>] [--strict]");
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
    let ok = build_once(&entry_path, out_path.as_deref(), &options, inspect, json_output);
    if !watch {
        if !ok {
            process::exit(1);
        }
        return;
    }

    let watch_root = entry_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    println!(
        "pyris: watching `{}` for changes (Ctrl+C to stop)...",
        watch_root.display()
    );

    let mut prev = snapshot_mtimes(&watch_root);
    loop {
        thread::sleep(Duration::from_millis(200));
        let next = snapshot_mtimes(&watch_root);
        if next != prev {
            prev = next;
            let _ = build_once(&entry_path, out_path.as_deref(), &options, inspect, json_output);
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

fn build_once(
    entry_path: &Path,
    out_path: Option<&Path>,
    options: &CompileOptions,
    inspect: bool,
    json_output: bool,
) -> bool {
    match compile_file(entry_path, options) {
        Ok(result) => {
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
                println!(
                    "{{\"code\":{code_json},\"map\":{map_json},\"dependencies\":[{}],\"diagnostics\":[{}]}}",
                    deps_json.join(","),
                    diags_json.join(",")
                );
                return true;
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
                            return false;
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
                        return false;
                    }
                    final_code.push_str(&format!("\n//# sourceMappingURL={map_filename}\n"));
                }
                if let Err(err) = fs::write(out, &final_code) {
                    eprintln!("error: failed to write `{}`: {err}", out.display());
                    return false;
                }
                println!(
                    "pyris: compiled `{}` -> `{}` ({} routes, {} middlewares)",
                    entry_path.display(),
                    out.display(),
                    result.app.routes.len(),
                    result.app.middlewares.len()
                );
            } else if !inspect {
                print!("{}", result.code);
            }
            true
        }
        Err(diags) => {
            for diag in diags {
                eprintln!("{diag}");
            }
            false
        }
    }
}

fn snapshot_mtimes(root: &Path) -> HashMap<PathBuf, SystemTime> {
    let mut map = HashMap::new();
    collect_mtimes(root, &mut map);
    map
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

fn run_dev(args: &[String]) {
    let mut entry: Option<PathBuf> = None;
    let mut port: u16 = 3000;
    let mut strict = false;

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
            "--strict" => strict = true,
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

    let runner_code = format!(
        r#"import app from "./dev-app.mjs";
const port = {port};
// Exit automatically when parent `pyris dev` terminates and closes stdin
if (typeof process !== "undefined" && process.stdin) {{
  process.stdin.resume();
  process.stdin.on("end", () => process.exit(0));
  process.stdin.on("close", () => process.exit(0));
}}
if (typeof Bun !== "undefined") {{
  const server = Bun.serve({{ port, fetch: app.fetch }});
  console.log(`pyris dev: listening on http://localhost:${{server.port}} (Bun)`);
}} else {{
  const http = await import("node:http");
  const server = http.createServer(async (req, res) => {{
    const url = `http://${{req.headers.host || "localhost:" + port}}${{req.url || "/"}}`;
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length > 0 && req.method !== "GET" && req.method !== "HEAD" ? Buffer.concat(chunks) : undefined;
    const webReq = new Request(url, {{ method: req.method, headers: req.headers, body }});
    const webRes = await app.fetch(webReq);
    res.statusCode = webRes.status;
    webRes.headers.forEach((v, k) => res.setHeader(k, v));
    const buf = Buffer.from(await webRes.arrayBuffer());
    res.end(buf);
  }});
  server.listen(port, () => console.log(`pyris dev: listening on http://localhost:${{port}} (Node.js)`));
}}
"#
    );
    if let Err(err) = fs::write(&runner_js, runner_code) {
        eprintln!("error: failed to write dev runner: {err}");
        process::exit(1);
    }

    let runtime = detect_js_runtime();
    let mut child: Option<Child> = None;

    if build_once(&entry_path, Some(&out_js), &options, false, false) {
        child = spawn_dev_server(&runtime, &runner_js);
    }

    let watch_root = entry_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    println!(
        "pyris dev: watching `{}` (Ctrl+C to stop)...",
        watch_root.display()
    );

    let mut prev = snapshot_dev_mtimes(&watch_root);
    loop {
        thread::sleep(Duration::from_millis(200));
        let mut next = snapshot_dev_mtimes(&watch_root);
        if next != prev {
            // Debounce rapid multi-file saves (150ms quiet window)
            loop {
                thread::sleep(Duration::from_millis(150));
                let settled = snapshot_dev_mtimes(&watch_root);
                if settled == next {
                    break;
                }
                next = settled;
            }
            prev = next;
            println!("pyris dev: change detected, rebuilding...");
            if build_once(&entry_path, Some(&out_js), &options, false, false) {
                if let Some(mut c) = child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                child = spawn_dev_server(&runtime, &runner_js);
            }
        }
    }
}

fn snapshot_dev_mtimes(watch_root: &Path) -> HashMap<PathBuf, SystemTime> {
    let mut map = snapshot_mtimes(watch_root);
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
