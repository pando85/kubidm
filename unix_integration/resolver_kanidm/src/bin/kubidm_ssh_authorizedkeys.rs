#![deny(warnings)]
#![warn(unused_extern_crates)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::unreachable)]
#![deny(clippy::await_holding_lock)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::trivially_copy_pass_by_ref)]

use kubidm_flavour::Msg;
use std::process::ExitCode;

fn main() -> ExitCode {
    // SAFETY: first thing in main, before the runtime exists the process is single threaded.
    unsafe {
        kubidm_legacy_env::adopt_legacy_env();
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("CRITICAL: Unable to start the tokio runtime - {err:?}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(sparkle_resolver_common::cli::ssh_authorisedkeys::main(
        Msg::default(),
    ))
}
