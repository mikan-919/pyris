use std::env;
use std::process;

fn print_help() {
    println!("pyris {}", env!("CARGO_PKG_VERSION"));
    println!("Ahead-of-time compiler for Hono-compatible applications\n");
    println!("USAGE:");
    println!("  pyris build <entry> [--out <dir>]");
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
            let Some(entry) = args.get(1) else {
                eprintln!("error: missing <entry> argument for `pyris build`");
                process::exit(1);
            };
            println!("pyris: build pipeline initialized for `{entry}` (WIP)");
        }
        Some(cmd) => {
            eprintln!("error: unknown command `{cmd}`");
            print_help();
            process::exit(1);
        }
    }
}
