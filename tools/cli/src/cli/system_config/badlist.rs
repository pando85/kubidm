use crate::{handle_client_error, KubidmClientParser, OpType, OutputMode, PwBadlistOpt};

// use std::thread;
use kubidm_proto::config::PasswordMinimumStrength;
use std::{fs::File, io::Read};
use tokio::task;

const CHUNK_SIZE: usize = 1000;

/// Kubidm: whether the strength check of the server lets this password through, so that only the
/// badlist can refuse it. The server compares the list in lower case, and a capital letter can give
/// a password a higher score. So the password counts with a capital first letter too.
fn passes_strength_check(password: &str, minimum: PasswordMinimumStrength) -> bool {
    // The length is quick to check, and most passwords of a list are short.
    if password.chars().count() < minimum.shortest_password() {
        return false;
    }
    let passes =
        |password: &str| u8::from(zxcvbn::zxcvbn(password, &[]).score()) >= minimum.score();
    passes(password) || {
        let mut chars = password.chars();
        chars.next().is_some_and(|first| {
            let capitalised: String = first.to_uppercase().chain(chars).collect();
            capitalised != password && passes(&capitalised)
        })
    }
}

impl PwBadlistOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            PwBadlistOpt::Show => {
                let client = opt.to_client(OpType::Read).await;
                match client.system_password_badlist_get().await {
                    Ok(list) => {
                        match opt.output_mode {
                            OutputMode::Json => {
                                let json = serde_json::to_string(&list)
                                    .expect("Failed to serialise list to JSON!");
                                println!("{json}");
                            }
                            OutputMode::Text => {
                                // Print each entry on a new line
                                list.iter().for_each(|entry| {
                                    println!("{entry}");
                                });
                                eprintln!("--");
                                eprintln!("Success");
                            }
                        }
                    }
                    Err(e) => crate::handle_client_error(e, opt.output_mode),
                }
            }
            PwBadlistOpt::Upload {
                paths,
                minimum_strength,
                dryrun,
            } => {
                let minimum_strength = *minimum_strength;
                info!("pre-processing - this may take a while ...");

                let mut pwset: Vec<String> = Vec::new();

                for f in paths.iter() {
                    let mut file = match File::open(f) {
                        Ok(v) => v,
                        Err(e) => {
                            debug!(?e);
                            info!("Skipping file -> {:?}", f);
                            continue;
                        }
                    };
                    let mut contents = String::new();
                    if let Err(e) = file.read_to_string(&mut contents) {
                        error!("{:?} -> {:?}", f, e);
                        continue;
                    }
                    let mut inner_pw: Vec<_> =
                        contents.as_str().lines().map(str::to_string).collect();
                    pwset.append(&mut inner_pw);
                }

                debug!("Deduplicating pre-set ...");
                pwset.sort_unstable();
                pwset.dedup();

                info!("Have {} unique passwords to process", pwset.len());

                // Break the list into chunks per thread availability
                let task_handles: Vec<_> = pwset
                    .chunks(CHUNK_SIZE)
                    .map(|chunk| chunk.to_vec())
                    .map(|chunk| {
                        task::spawn_blocking(move || {
                            let x = chunk
                                .iter()
                                .filter(|v| passes_strength_check(v, minimum_strength))
                                .map(|s| s.to_string())
                                .collect::<Vec<_>>();
                            eprint!(".");
                            x
                        })
                    })
                    .collect();

                let mut filt_pwset = Vec::with_capacity(pwset.len());

                for task_handle in task_handles {
                    let Ok(mut results) = task_handle.await else {
                        error!("Failed to join a worker thread, unable to proceed");
                        return;
                    };
                    filt_pwset.append(&mut results);
                }

                filt_pwset.sort_unstable();

                info!(
                    "{} passwords passed zxcvbn, uploading ...",
                    filt_pwset.len()
                );

                if *dryrun {
                    for pw in filt_pwset {
                        println!("{pw}");
                    }
                } else {
                    let client = opt.to_client(OpType::Write).await;
                    match client.system_password_badlist_append(filt_pwset).await {
                        Ok(_) => println!("Success"),
                        Err(e) => handle_client_error(e, opt.output_mode),
                    }
                }
            } // End Upload
            PwBadlistOpt::Remove { paths } => {
                let client = opt.to_client(OpType::Write).await;

                let mut pwset: Vec<String> = Vec::new();

                for f in paths.iter() {
                    let mut file = match File::open(f) {
                        Ok(v) => v,
                        Err(e) => {
                            debug!(?e);
                            info!("Skipping file -> {:?}", f);
                            continue;
                        }
                    };
                    let mut contents = String::new();
                    if let Err(e) = file.read_to_string(&mut contents) {
                        error!("{:?} -> {:?}", f, e);
                        continue;
                    }
                    let mut inner_pw: Vec<_> =
                        contents.as_str().lines().map(str::to_string).collect();
                    pwset.append(&mut inner_pw);
                }

                debug!("Deduplicating pre-set ...");
                pwset.sort_unstable();
                pwset.dedup();

                if pwset.is_empty() {
                    opt.output_mode.print_message("No entries to remove?");
                    return;
                }

                match client.system_password_badlist_remove(pwset).await {
                    Ok(_) => opt.output_mode.print_message("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            } // End Remove
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::passes_strength_check;
    use crate::{KubidmClientOpt, KubidmClientParser, PwBadlistOpt, SystemOpt};
    use clap::Parser;
    use kubidm_proto::config::PasswordMinimumStrength::{self, Four, Three, Two};

    /// The list needs every password that a server with this minimum would accept without it.
    #[test]
    fn upload_keeps_what_the_strength_check_accepts() {
        for (password, score) in [("hockey123!", 1), ("Hockey123!", 2)] {
            assert_eq!(u8::from(zxcvbn::zxcvbn(password, &[]).score()), score);
        }
        for (password, kept_by) in [
            // A leaked password that looks strong enough for the lowest value.
            ("Summer2026!", &[Two][..]),
            // The first one has a score of 1, but people can choose the second one.
            ("hockey123!", &[Two]),
            ("Hockey123!", &[Two]),
            ("password123", &[]),
            ("vq7Rk-", &[]),
            ("vq7Rk-2m", &[Two]),
            ("vq7Rk-2mX", &[Two, Three]),
            ("vq7Rk-2mXz", &[Two, Three]),
            ("vq7Rk-2mXzL", &[Two, Three, Four]),
            // Characters count, not bytes.
            ("žqřwčvšmůk", &[Two, Three]),
        ] {
            for minimum in [Two, Three, Four] {
                assert_eq!(
                    passes_strength_check(password, minimum),
                    kept_by.contains(&minimum),
                    "{password} {minimum}"
                );
            }
        }
    }

    #[test]
    fn upload_arguments() {
        let parse = |args: &[&str]| -> Result<PasswordMinimumStrength, clap::Error> {
            let argv = ["kubidm", "system", "pw-badlist", "upload", "list.txt"];
            let argv = argv.iter().chain(args);
            KubidmClientParser::try_parse_from(argv).map(|parser| match parser.commands {
                KubidmClientOpt::System {
                    commands:
                        SystemOpt::PwBadlist {
                            commands:
                                PwBadlistOpt::Upload {
                                    minimum_strength, ..
                                },
                        },
                } => minimum_strength,
                other => panic!("parsed as {other:?}"),
            })
        };
        assert_eq!(parse(&[]).expect("default"), Four);
        assert_eq!(parse(&["--minimum-strength", "2"]).expect("2"), Two);
        for value in ["1", "5", "high"] {
            let err = parse(&["--minimum-strength", value]).expect_err(value);
            assert!(err.to_string().contains("2, 3 or 4"), "{err}");
        }
    }
}
