use crate::{
    handle_client_error, DomainBrandingOpt, DomainOpt, KubidmClientParser, OpType, OutputMode,
};
use anyhow::{Context, Error};
use kubidm_proto::branding::{BrandingImage, BrandingInfo, BrandingSetting, BrandingUpdate};
use kubidm_proto::internal::{ImageType, ImageValue};
use std::collections::BTreeMap;
use std::fs::read;
use std::path::Path;

/// Read the image file at `path`. Its type is that of the file extension unless given.
fn load_image(
    path: &Path,
    image_type: Option<&ImageType>,
    debug: bool,
) -> Result<ImageValue, Error> {
    let file_name = path
        .file_name()
        .context("Please pass a file")?
        .to_str()
        .context("Path contains non utf-8")?
        .to_string();

    let image_type = match image_type {
        Some(val) => val.clone(),
        None => {
        path
            .extension().context("Path has no extension so we can't infer the imageType, or you could pass the optional imageType argument yourself.")?
            .to_str().context("Path contains invalid utf-8")?
            .try_into()
            .map_err(Error::msg)?
        }
    };

    let read_res = read(path);
    match read_res {
        Ok(data) => Ok(ImageValue::new(file_name, image_type, data)),
        Err(err) => {
            if debug {
                eprintln!("{}", kubidm_lib_file_permissions::diagnose_path(path));
            }
            Err(err).context(format!("Failed to read file at '{}'", path.display()))
        }
    }
}

impl DomainOpt {
    pub async fn exec(&self, opt: KubidmClientParser) {
        match self {
            DomainOpt::SetDisplayname(dopt) => {
                eprintln!(
                    "Attempting to set the domain's display name to: {:?}",
                    dopt.new_display_name
                );
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_domain_set_display_name(&dopt.new_display_name)
                    .await
                {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetLdapMaxQueryableAttrs {
                new_max_queryable_attrs,
            } => {
                eprintln!(
                    "Attempting to set the maximum number of queryable LDAP attributes to: {new_max_queryable_attrs:?}"
                );
                let client = opt.to_client(OpType::Write).await;
                match client
                    .idm_domain_set_ldap_max_queryable_attrs(*new_max_queryable_attrs)
                    .await
                {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetLdapBasedn { new_basedn } => {
                eprintln!("Attempting to set the domain's ldap basedn to: {new_basedn:?}");
                let client = opt.to_client(OpType::Write).await;
                match client.idm_domain_set_ldap_basedn(new_basedn).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetLdapAllowUnixPasswordBind { enable } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_set_ldap_allow_unix_password_bind(*enable).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetAllowAccountRecovery { enable } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_set_domain_allow_account_recovery(*enable).await {
                    Ok(_) => {
                        if *enable {
                            println!("Success ✉️")
                        } else {
                            println!("Success")
                        }
                    }
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetAllowEasterEggs { enable } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_set_domain_allow_easter_eggs(*enable).await {
                    Ok(_) => {
                        if *enable {
                            println!("Success 🎉 🥚 🎉")
                        } else {
                            println!("Success")
                        }
                    }
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::Show => {
                let client = opt.to_client(OpType::Read).await;
                match client.idm_domain_get().await {
                    Ok(e) => println!("{e}"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::RevokeKey { key_id } => {
                let client = opt.to_client(OpType::Write).await;
                match client.idm_domain_revoke_key(key_id).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::SetImage { path, image_type } => {
                let client = opt.to_client(OpType::Write).await;
                let img = match load_image(path, image_type.as_ref(), opt.debug) {
                    Ok(img) => img,
                    Err(err) => {
                        eprintln!("{err}");
                        return;
                    }
                };

                match client.idm_domain_update_image(img).await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
            DomainOpt::Branding { commands } => commands.exec(opt).await,
            DomainOpt::RemoveImage => {
                let client = opt.to_client(OpType::Write).await;

                match client.idm_domain_delete_image().await {
                    Ok(_) => println!("Success"),
                    Err(e) => handle_client_error(e, opt.output_mode),
                }
            }
        }
    }
}

fn print_branding(output_mode: OutputMode, info: &BrandingInfo) {
    match output_mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string(info).unwrap_or_else(|_| format!("{info:?}"))
        ),
        OutputMode::Text => {
            for setting in BrandingSetting::ALL {
                let value = info
                    .settings
                    .get(&setting)
                    .map_or("(built-in)", String::as_str);
                println!("{setting}: {value}");
            }
            for image in BrandingImage::ALL {
                let value = if info.images.contains(&image) {
                    "custom"
                } else {
                    "(built-in)"
                };
                println!("{image}: {value}");
            }
        }
    }
}

impl DomainBrandingOpt {
    async fn exec(&self, opt: KubidmClientParser) {
        let result = match self {
            DomainBrandingOpt::Show => {
                let client = opt.to_unauth_client();
                match client.idm_domain_get_branding().await {
                    Ok(info) => {
                        print_branding(opt.output_mode, &info);
                        return;
                    }
                    Err(err) => Err(err),
                }
            }
            DomainBrandingOpt::Set { setting, value } => {
                // Report a mistake before asking for a login.
                let value = match setting.validate(value) {
                    Ok(value) => value,
                    Err(reason) => {
                        eprintln!("Error: {reason}");
                        std::process::exit(1);
                    }
                };
                let update = BrandingUpdate {
                    settings: BTreeMap::from([(*setting, Some(value))]),
                };
                let client = opt.to_client(OpType::Write).await;
                client.idm_domain_update_branding(&update).await
            }
            DomainBrandingOpt::Reset { settings } => {
                let update = BrandingUpdate {
                    settings: settings.iter().map(|setting| (*setting, None)).collect(),
                };
                let client = opt.to_client(OpType::Write).await;
                client.idm_domain_update_branding(&update).await
            }
            DomainBrandingOpt::SetImage {
                image,
                path,
                image_type,
            } => {
                let value = match load_image(path, image_type.as_ref(), opt.debug) {
                    Ok(value) => value,
                    Err(err) => {
                        eprintln!("Error: {err}");
                        std::process::exit(1);
                    }
                };
                let client = opt.to_client(OpType::Write).await;
                client.idm_domain_set_branding_image(*image, value).await
            }
            DomainBrandingOpt::ResetImage { image } => {
                let client = opt.to_client(OpType::Write).await;
                client.idm_domain_reset_branding_image(*image).await
            }
        };
        match result {
            Ok(()) => println!("Success"),
            Err(err) => handle_client_error(err, opt.output_mode),
        }
    }
}
