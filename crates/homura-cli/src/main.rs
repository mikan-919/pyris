use std::env;
use std::process;

fn print_help() {
    println!("homura {}", env!("CARGO_PKG_VERSION"));
    println!("Ahead-of-time compiler for Hono-compatible applications\n");
    println!("USAGE:");
    println!("  homura build <entry> [--out <dir>]");
    println!("  homura --version");
    println!("  homura --help");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") => {
            print_help();
        }
        Some("-V") | Some("--version") => {
            println!("homura {}", env!("CARGO_PKG_VERSION"));
        }
        Some("build") => {
            let Some(entry) = args.get(1) else {
                eprintln!("error: missing <entry> argument for `homura build`");
                process::exit(1);
            };
            println!("homura: build pipeline initialized for `{entry}` (WIP)");
        }
        Some(cmd) => {
            eprintln!("error: unknown command `{cmd}`");
            print_help();
            process::exit(1);
        }
    }
}
