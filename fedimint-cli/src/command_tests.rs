use std::io::Write;
use std::time::Duration;

use clap::Parser;
use clap::error::ErrorKind;
use fedimint_client::module_init::ClientModuleInitRegistry;
use fedimint_core::config::FederationId;
use fedimint_core::encoding::Decodable;
use fedimint_core::module::registry::ModuleRegistry;
use fedimint_core::util::SafeUrl;
use fedimint_core::{Amount, TieredMulti};
use fedimint_mint_client::{OOBNotes, SpendableNote};

use super::cli::{Command, DecodeType, DevCmd, EncodeType, Opts};
use super::{CliOutput, FedimintCli, SALT_FILE, decrypt_config, encrypt_config};

fn sample_oob_notes() -> OOBNotes {
    let notes = vec![(
        Amount::from_sats(1),
        SpendableNote::consensus_decode_hex(
            "a5dd3ebacad1bc48bd8718eed5a8da1d68f91323bef2848ac4fa2e6f8eed710f3178fd4aef047cc234e6b1127086f33cc408b39818781d9521475360de6b205f3328e490a6d99d5e2553a4553207c8bd",
            &ModuleRegistry::default(),
        )
        .expect("valid spendable note hex"),
    )]
    .into_iter()
    .collect::<TieredMulti<_>>();
    OOBNotes::new(FederationId::dummy().to_prefix(), notes)
}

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
async fn decode_notes_writes_json_to_output_file_without_echoing_payload() {
    let mut cli = local_cli();
    let notes = sample_oob_notes();
    let expected = notes.notes_json().expect("notes encode to json");
    let dir = tempfile::tempdir().expect("temporary directory");
    let output = dir.path().join("decoded.json");

    let mut opts = cli.cli_args.clone();
    opts.command = Command::Dev(DevCmd::Decode {
        decode_type: DecodeType::Notes {
            notes: Some(notes.to_string()),
            file: None,
            output_file: Some(output.clone()),
        },
    });
    match cli.handle_command(opts).await {
        Ok(CliOutput::Raw(value)) => {
            assert_eq!(
                value.get("written_to").and_then(|v| v.as_str()),
                Some(output.to_str().expect("utf-8 path"))
            );
            assert!(
                value.get("notes").is_none(),
                "decoded note payload must not appear on stdout"
            );
        }
        Err(error) => panic!("decode to file must succeed: {}", error.error),
        Ok(_) => panic!("decode to file must return Raw output"),
    }

    let on_disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output).expect("read output"))
            .expect("output is json");
    assert_eq!(on_disk, expected);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&output)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "decoded notes file must be owner-only");
    }

    let mut opts = cli.cli_args.clone();
    opts.command = Command::Dev(DevCmd::Decode {
        decode_type: DecodeType::Notes {
            notes: Some(notes.to_string()),
            file: None,
            output_file: Some(output.clone()),
        },
    });
    match cli.handle_command(opts).await {
        Err(error) => assert!(
            error.error.contains("failed to create output file"),
            "overwrite must fail: {}",
            error.error
        ),
        Ok(_) => panic!("existing output file must not be overwritten"),
    }
}

#[tokio::test]
async fn decode_notes_still_prints_json_when_output_file_is_omitted() {
    let mut cli = local_cli();
    let notes = sample_oob_notes();
    let expected = notes.notes_json().expect("notes encode to json");
    let mut opts = cli.cli_args.clone();
    opts.command = Command::Dev(DevCmd::Decode {
        decode_type: DecodeType::Notes {
            notes: Some(notes.to_string()),
            file: None,
            output_file: None,
        },
    });
    match cli.handle_command(opts).await {
        Ok(CliOutput::Raw(value)) => assert_eq!(value, expected),
        Err(error) => panic!("decode to stdout must succeed: {}", error.error),
        Ok(_) => panic!("decode to stdout must return Raw output"),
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
