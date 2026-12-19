#![deny(warnings)]
#![warn(unused_extern_crates)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::panic)]
#![deny(clippy::unreachable)]
#![deny(clippy::await_holding_lock)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::trivially_copy_pass_by_ref)]
// We allow expect since it forces good error messages at the least.
#![allow(clippy::expect_used)]

use clap::Parser;
use kubidm_cli::{FailOnErrorLayer, KubidmClientParser};
use std::{process::ExitCode, thread};
use tokio::runtime;
use tracing_subscriber::{filter::LevelFilter, fmt, prelude::*, EnvFilter};

#[cfg(target_family = "unix")]
use tokio::signal::unix::{signal, SignalKind};

#[cfg(target_family = "unix")]
async fn signal_handler(opt: KubidmClientParser) -> ExitCode {
    // We need a signal handler to deal with a few things that can occur during runtime, especially
    // sigpipe on linux.

    let mut signal_quit = signal(SignalKind::quit()).expect("Invalid Signal");
    let mut signal_term = signal(SignalKind::terminate()).expect("Invalid Signal");
    let mut signal_pipe = signal(SignalKind::pipe()).expect("Invalid Signal");

    tokio::select! {
        _ = opt.exec() => {
            exit_code()
        }
        _ = signal_quit.recv() => {
            ExitCode::SUCCESS
        }
        _ = signal_term.recv() => {
            ExitCode::SUCCESS
        }
        _ = signal_pipe.recv() => {
            ExitCode::SUCCESS
        }
    }
}

#[cfg(target_family = "windows")]
async fn signal_handler(opt: KubidmClientParser) -> ExitCode {
    opt.exec().await;
    exit_code()
}

/// The exit code of a command that ran to its end: non-zero when it reported an error.
fn exit_code() -> ExitCode {
    if kubidm_cli::command_failed() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    // SAFETY: first thing in main, the process is still single threaded.
    unsafe {
        kubidm_legacy_env::adopt_legacy_env();
    }

    let opt = KubidmClientParser::parse();

    let fmt_layer = fmt::layer().with_writer(std::io::stderr);

    let filter_layer = if opt.debug {
        match EnvFilter::try_new("kubidm=debug,kubidm_client=debug,webauthn=debug,kubidm_cli=debug")
        {
            Ok(f) => f,
            Err(e) => {
                eprintln!("ERROR! Unable to start tracing {e:?}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match EnvFilter::try_from_default_env() {
            Ok(f) => f,
            Err(_) => EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                .parse_lossy("kubidm_client=warn,kubidm_cli=info"),
        }
    };

    // The log filter only decides what is shown: every error of a command fails it.
    tracing_subscriber::registry()
        .with(fmt_layer.with_filter(filter_layer))
        .with(FailOnErrorLayer::new().with_filter(LevelFilter::ERROR))
        .init();

    kubidm_legacy_env::log_legacy_env_usage(tracing::Level::DEBUG);

    let par_count = thread::available_parallelism()
        .expect("Failed to determine available parallelism")
        .get();

    let rt = runtime::Builder::new_current_thread()
        // We configure this as it's used by the badlist pre-processor
        .max_blocking_threads(par_count)
        .enable_all()
        .build()
        .expect("Failed to initialise tokio runtime!");

    #[cfg(debug_assertions)]
    tracing::debug!("Using {} worker threads", par_count);

    rt.block_on(signal_handler(opt))
}
