use std::io::Write;
use std::time::Duration;

use clap::Parser;
use clap::error::ErrorKind;
use fedimint_client::module_init::ClientModuleInitRegistry;
use fedimint_core::config::FederationId;
use fedimint_core::util::SafeUrl;

use super::cli::{Command, DecodeType, DevCmd, EncodeType, Opts};
use super::{
    CliOutput, FedimintCli, GuardianPrivacyReport, IrohConnectionReport, SALT_FILE,
    all_iroh_guardians_direct, decrypt_config, encrypt_config,
};

#[test]
fn dev_wait_rejects_invalid_durations_during_argument_parsing() {
    for seconds in ["NaN", "inf", "1e30", "-inf", "-1", "invalid"] {
        // The delimiter also exercises negative values that clap would otherwise
        // reject as unexpected flags.
        let result = Opts::try_parse_from(["fedimint-cli", "dev", "wait", "--", seconds]);
        match result {
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::ValueValidation, "{seconds}");
                assert!(error.to_string().contains(seconds), "{error}");
            }
            Ok(_) => panic!("invalid duration {seconds} must fail during argument parsing"),
        }
    }
    for seconds in ["NaN", "inf", "1e30"] {
        assert!(Opts::try_parse_from(["fedimint-cli", "dev", "wait", seconds]).is_err());
    }
    match Opts::try_parse_from(["fedimint-cli", "dev", "wait", "-1"]) {
        Err(error) => assert_eq!(error.kind(), ErrorKind::UnknownArgument),
        Ok(_) => panic!("negative duration without a delimiter must remain an unexpected flag"),
    }
}

#[test]
fn dev_wait_preserves_optional_and_finite_durations() {
    for (args, expected) in [
        (vec![], None),
        (vec!["0"], Some(Duration::ZERO)),
        (vec!["1.5"], Some(Duration::from_millis(1500))),
        (vec!["--", "1.5"], Some(Duration::from_millis(1500))),
        (vec!["0.1"], Some(Duration::from_secs_f32(0.1))),
    ] {
        let opts = Opts::try_parse_from(["fedimint-cli", "dev", "wait"].into_iter().chain(args))
            .expect("valid wait arguments");
        match opts.command {
            Command::Dev(DevCmd::Wait { seconds }) => assert_eq!(seconds, expected),
            _ => panic!("expected dev wait"),
        }
    }
}

#[test]
fn dev_wait_complete_accepts_an_optional_timeout_in_seconds() {
    let command = ["fedimint-cli", "dev", "wait-complete"];
    for (args, expected) in [
        (vec![], None),
        (vec!["--timeout", "60"], Some(Duration::from_secs(60))),
        (vec!["--timeout", "0.5"], Some(Duration::from_millis(500))),
    ] {
        let opts = Opts::try_parse_from(command.into_iter().chain(args))
            .expect("valid wait-complete arguments");
        match opts.command {
            Command::Dev(DevCmd::WaitComplete { timeout }) => assert_eq!(timeout, expected),
            _ => panic!("expected dev wait-complete"),
        }
    }
    for invalid in ["-1", "NaN", "inf"] {
        assert!(Opts::try_parse_from(command.into_iter().chain(["--timeout", invalid])).is_err());
    }
}

/// Build a CLI with no database so local commands cannot accidentally open one.
fn local_cli() -> FedimintCli {
    let mut cli_args = Opts::try_parse_from(["fedimint-cli", "version-hash"]).expect("valid CLI");
    cli_args.data_dir = None;
    cli_args.federation_secret_hex = None;
    FedimintCli {
        module_inits: ClientModuleInitRegistry::new(),
        cli_args,
    }
}

#[tokio::test]
async fn invite_encoding_and_decoding_do_not_open_a_client() {
    let mut cli = local_cli();
    let url: SafeUrl = "wss://example.com".parse().expect("valid URL");
    let federation_id: FederationId = "00".repeat(32).parse().expect("valid ID");
    let mut opts = cli.cli_args.clone();
    opts.command = Command::Dev(DevCmd::Encode {
        encode_type: EncodeType::InviteCode {
            url: url.clone(),
            federation_id,
            peer: 3.into(),
            api_secret: Some("secret".to_owned()),
            api_secret_file: None,
        },
    });
    let Ok(CliOutput::InviteCode {
        invite_code: encoded,
    }) = cli.handle_command(opts.clone()).await
    else {
        panic!("encoding must succeed without a database");
    };
    assert_eq!(encoded.api_secret().as_deref(), Some("secret"));
    opts.command = Command::Dev(DevCmd::Decode {
        decode_type: DecodeType::InviteCode {
            invite_code: Some(encoded.to_string()),
            invite_code_file: None,
        },
    });
    match cli.handle_command(opts).await {
        Ok(CliOutput::DecodeInviteCode {
            url: decoded_url,
            federation_id: decoded_id,
        }) => {
            assert_eq!(decoded_url, url);
            assert_eq!(decoded_id, federation_id);
        }
        _ => panic!("decoding must succeed without a database"),
    }
}

#[tokio::test]
async fn malformed_transaction_is_rejected_before_opening_a_client() {
    let mut cli = local_cli();
    let mut opts = cli.cli_args.clone();
    opts.command = Command::Dev(DevCmd::Decode {
        decode_type: DecodeType::Transaction {
            hex_string: "not hex".to_owned(),
        },
    });
    match cli.handle_command(opts).await {
        Err(error) => assert!(error.error.starts_with("failed to decode transaction:")),
        Ok(_) => panic!("invalid transaction must fail"),
    }
}

#[tokio::test]
async fn join_secret_conflict_precedes_invite_parsing_and_database_access() {
    let mut cli = local_cli();
    let mut opts = cli.cli_args.clone();
    opts.federation_secret_hex = Some("invalid secret".to_owned());
    opts.command = Command::Join {
        invite_code: Some("invalid invite".to_owned()),
        invite_code_file: None,
    };
    match cli.handle_command(opts).await {
        Err(error) => assert_eq!(
            error.error,
            "--federation-secret-hex cannot be used with join"
        ),
        Ok(_) => panic!("conflicting options must fail"),
    }
}

#[test]
fn config_crypto_uses_output_salt_for_encrypt_and_input_salt_for_decrypt() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let plaintext = dir.path().join("plain");
    let encrypted_dir = dir.path().join("encrypted");
    let restored_dir = dir.path().join("restored");
    std::fs::create_dir(&encrypted_dir).expect("encrypted directory");
    std::fs::create_dir(&restored_dir).expect("restored directory");
    std::fs::File::create_new(encrypted_dir.join(SALT_FILE))
        .expect("salt file")
        .write_all(b"test salt")
        .expect("salt");
    std::fs::File::create_new(&plaintext)
        .expect("plaintext file")
        .write_all(b"configuration")
        .expect("plaintext");
    let encrypted = encrypted_dir.join("config");
    let restored = restored_dir.join("config");
    assert!(encrypt_config(plaintext, encrypted.clone(), None, "password").is_ok());
    assert!(decrypt_config(encrypted, restored.clone(), None, "password").is_ok());
    assert_eq!(std::fs::read(restored).expect("restored"), b"configuration");
}

fn iroh_guardian_report(connectivity: &'static str) -> GuardianPrivacyReport {
    GuardianPrivacyReport {
        name: "guardian".to_owned(),
        api_url: SafeUrl::parse(
            "iroh://3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        )
        .expect("valid Iroh URL"),
        addresses: std::collections::BTreeMap::new(),
        iroh: Some(IrohConnectionReport {
            node_id: "node".to_owned(),
            connectivity,
            direct_addr: None,
            relay_url: None,
        }),
        error: None,
    }
}

#[test]
fn require_direct_accepts_direct_paths_and_rejects_relay_only() {
    use fedimint_core::PeerId;

    for (connectivity, direct) in [
        ("direct", true),
        ("mixed", true),
        ("relay", false),
        ("unknown", false),
    ] {
        let reports = [(PeerId::from(0), iroh_guardian_report(connectivity))];
        assert_eq!(
            all_iroh_guardians_direct(&reports),
            direct,
            "{connectivity}"
        );
    }
}
