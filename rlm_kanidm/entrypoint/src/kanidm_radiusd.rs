use clap::Parser;
use std::path::PathBuf;

mod bootstrap;

#[derive(Debug, Parser)]
struct Cli {
    #[arg(short, long, env = "DEBUG")]
    debug: bool,
    #[arg(long, env = "KUBIDM_RLM_CONFIG")]
    config: Option<PathBuf>,
}

fn main() {
    // SAFETY: first thing in main, the process is still single threaded. The legacy
    // KANIDM_* variables are also inherited by radiusd and the rlm module it loads.
    unsafe {
        kubidm_legacy_env::adopt_legacy_env();
    }

    let cli = Cli::parse();

    if let Err(error) = bootstrap::run(cli.config.as_deref(), cli.debug) {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
