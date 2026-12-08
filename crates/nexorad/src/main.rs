//! `nexorad` — Nexora daemon binary.
//!
//! Continuous monitoring daemon: scans /proc/net tables for listening
//! and outbound connections, evaluates policy rules, emits JSONL events.
//!
//! Usage:
//!   nexorad --config /etc/nexora/config.yaml
//!   nexorad --config /etc/nexora/config.yaml --output /var/log/nexora/events.jsonl
//!
//! Failure reporting follows the TASK-003 contract: `main` collects
//! the arguments and calls `run`, which parses them and loads config.
//! Errors are reported with `error: {err}` on stderr, and the numeric
//! exit code from the error is translated to `ExitCode` at the single
//! exit point in `main`.

use std::env;
use std::process::ExitCode;

use nexora_core::{DaemonConfig, Error, Result};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            report(&err);
            ExitCode::from(err.exit_code())
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    let config = parse_args(args)?;
    let config = load_config(&config)?;
    let engine = nexora_core::PolicyEngine::from_file(&config.rules_path)?;
    let events = engine.evaluate(&[]);
    // Daemon loop will process events — for now just emit to stdout/stdout-file
    for event in &events {
        println!("{}", serde_yaml::to_string(event).unwrap_or_default());
    }
    Ok(())
}

/// Parses CLI arguments: `--config <path>` (required), `--output <path>` (optional).
/// Pure: no I/O.
fn parse_args(args: &[String]) -> Result<Args> {
    let mut config_path: Option<String> = None;
    let mut output_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                if i >= args.len() {
                    return Err(Error::usage("--config requires a value"));
                }
                config_path = Some(args[i].clone());
            }
            "--output" => {
                i += 1;
                if i >= args.len() {
                    return Err(Error::usage("--output requires a value"));
                }
                output_path = Some(args[i].clone());
            }
            _ => {
                return Err(Error::usage("unexpected argument"));
            }
        }
        i += 1;
    }

    if config_path.is_none() {
        return Err(Error::usage("--config <path> is required"));
    }

    Ok(Args {
        config_path: config_path.unwrap(),
        output_path,
    })
}

#[derive(Debug)]
struct Args {
    config_path: String,
    output_path: Option<String>,
}

/// Loads and validates a DaemonConfig from a YAML file.
fn load_config(args: &Args) -> Result<DaemonConfig> {
    let content = std::fs::read_to_string(&args.config_path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => {
            Error::usage("cannot read config file")
        }
        _ => Error::internal("cannot read config file"),
    })?;

    let mut config: DaemonConfig =
        serde_yaml::from_str(&content).map_err(|_| Error::usage("invalid config format"))?;

    // Override output_path from CLI if specified
    if let Some(ref out) = args.output_path {
        config.output_path = Some(out.clone());
    }

    config.validate()?;
    Ok(config)
}

/// Prints `error: {err}` to stderr.
fn report(err: &Error) {
    eprintln!("error: {err}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexora_core::ErrorKind;

    #[test]
    fn parse_no_arguments_is_usage_error() {
        let err = parse_args(&[]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Usage);
        assert!(err.message().contains("--config"));
    }

    #[test]
    fn parse_config_only() {
        let args = vec![
            "--config".to_string(),
            "/etc/nexora/config.yaml".to_string(),
        ];
        let result = parse_args(&args).unwrap();
        assert_eq!(result.config_path, "/etc/nexora/config.yaml");
        assert!(result.output_path.is_none());
    }

    #[test]
    fn parse_config_and_output() {
        let args = vec![
            "--config".to_string(),
            "/etc/nexora/config.yaml".to_string(),
            "--output".to_string(),
            "/var/log/events.jsonl".to_string(),
        ];
        let result = parse_args(&args).unwrap();
        assert_eq!(result.config_path, "/etc/nexora/config.yaml");
        assert_eq!(
            result.output_path,
            Some("/var/log/events.jsonl".to_string())
        );
    }

    #[test]
    fn parse_unknown_flag_is_usage_error() {
        let args = vec!["--bogus".to_string()];
        let err = parse_args(&args).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Usage);
    }

    #[test]
    fn parse_missing_value_is_usage_error() {
        let args = vec!["--config".to_string()];
        let err = parse_args(&args).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Usage);
        assert!(err.message().contains("requires a value"));
    }
}
