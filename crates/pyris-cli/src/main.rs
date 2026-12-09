use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::thread;
use std::time::{Duration, SystemTime};

use pyris_compiler::{CompileOptions, compile_file};

fn print_help() {
    println!("pyris {}", env!("CARGO_PKG_VERSION"));
    println!("Ahead-of-time compiler for Hono-compatible applications\n");
    println!("USAGE:");
    println!("  pyris build <entry> [-o|--out <file>] [--minify] [--sourcemap] [--strict] [--inspect] [--watch]");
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
    let ok = build_once(&entry_path, out_path.as_deref(), &options, inspect);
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
            let _ = build_once(&entry_path, out_path.as_deref(), &options, inspect);
        }
    }
}

fn build_once(
    entry_path: &Path,
    out_path: Option<&Path>,
    options: &CompileOptions,
    inspect: bool,
) -> bool {
    match compile_file(entry_path, options) {
        Ok(result) => {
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
        if matches!(name, "dist" | "node_modules" | "target" | ".git") {
            continue;
        }
        if path.is_dir() {
            collect_mtimes(&path, out);
        } else if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
            if matches!(ext, "ts" | "tsx" | "mts" | "js" | "mjs") {
                if let Ok(meta) = fs::metadata(&path) {
                    if let Ok(mtime) = meta.modified() {
                        out.insert(path, mtime);
                    }
                }
            }
        }
    }
}
