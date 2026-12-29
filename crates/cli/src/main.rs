//! Headless portability CLI (`ecclesiamail-cli`) for `.mbox`, `.eml`, and `.pst` inspection
//! and lossless conversion.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use ecclesiamail_cli::{
    DEFAULT_ENVELOPE_DATE, MboxMessage, export_eml, export_mbox, import_eml, import_mbox,
    inspect_pst_file,
};

const USAGE: &str = "\
Usage: ecclesiamail-cli <command> [options]

Commands:
  count-mbox <PATH>                     Count messages in a streaming RFC 4155 .mbox archive
  export-eml <MBOX_PATH> <OUT_DIR>      Extract every message from an .mbox archive into .eml files
  pack-mbox <EML_DIR> <OUT_MBOX>        Pack .eml files into a lossless mboxrd .mbox archive
  inspect-pst <PST_PATH>                Validate and inspect a read-only MS-PST archive header
  help                                  Show this help message";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some((cmd, rest)) = args.split_first() else {
        println!("{USAGE}");
        return Ok(());
    };
    match cmd.as_str() {
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        "count-mbox" => {
            let path = rest
                .first()
                .map(PathBuf::from)
                .ok_or_else(|| "count-mbox requires <PATH>".to_owned())?;
            let msgs = import_mbox(&path).map_err(|e| e.to_string())?;
            println!("{} messages", msgs.len());
            Ok(())
        }
        "export-eml" => {
            let mbox_path = rest
                .first()
                .map(PathBuf::from)
                .ok_or_else(|| "export-eml requires <MBOX_PATH> <OUT_DIR>".to_owned())?;
            let out_dir = rest
                .get(1)
                .map(PathBuf::from)
                .ok_or_else(|| "export-eml requires <MBOX_PATH> <OUT_DIR>".to_owned())?;
            std::fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
            let msgs = import_mbox(&mbox_path).map_err(|e| e.to_string())?;
            for (idx, msg) in msgs.iter().enumerate() {
                let target = out_dir.join(format!("message-{:06}.eml", idx + 1));
                export_eml(&target, &msg.raw_rfc5322).map_err(|e| e.to_string())?;
            }
            println!("exported {} .eml files", msgs.len());
            Ok(())
        }
        "pack-mbox" => {
            let eml_dir = rest
                .first()
                .map(PathBuf::from)
                .ok_or_else(|| "pack-mbox requires <EML_DIR> <OUT_MBOX>".to_owned())?;
            let out_mbox = rest
                .get(1)
                .map(PathBuf::from)
                .ok_or_else(|| "pack-mbox requires <EML_DIR> <OUT_MBOX>".to_owned())?;
            let mut entries: Vec<PathBuf> = std::fs::read_dir(&eml_dir)
                .map_err(|e| e.to_string())?
                .filter_map(|e| e.ok().map(|d| d.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("eml"))
                .collect();
            entries.sort();
            let mut messages = Vec::with_capacity(entries.len());
            for path in entries {
                let raw = import_eml(&path).map_err(|e| e.to_string())?;
                messages.push(MboxMessage {
                    envelope_sender: "MAILER-DAEMON".to_owned(),
                    envelope_date: DEFAULT_ENVELOPE_DATE.to_owned(),
                    raw_rfc5322: raw,
                });
            }
            let count = export_mbox(&out_mbox, &messages).map_err(|e| e.to_string())?;
            println!("packed {count} messages");
            Ok(())
        }
        "inspect-pst" => {
            let path = rest
                .first()
                .map(PathBuf::from)
                .ok_or_else(|| "inspect-pst requires <PST_PATH>".to_owned())?;
            let info = inspect_pst_file(&path).map_err(|e| e.to_string())?;
            let encoded = serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?;
            println!("{encoded}");
            Ok(())
        }
        other => Err(format!("unknown command `{other}`\n\n{USAGE}")),
    }
}
