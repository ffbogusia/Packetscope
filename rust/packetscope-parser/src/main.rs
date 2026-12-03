use std::env;
use std::fs::File;
use std::io::{self, BufWriter, Write};

use packetscope_parser::parse_capture;

fn main() {
    if let Err(error) = run() {
        eprintln!("packetscope-parser: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os();
    let program = args.next().unwrap_or_default();
    let Some(input_path) = args.next() else {
        return Err(format!(
            "usage: {} <capture.pcap|capture.pcapng>",
            program.to_string_lossy()
        )
        .into());
    };
    if args.next().is_some() {
        return Err(format!(
            "usage: {} <capture.pcap|capture.pcapng>",
            program.to_string_lossy()
        )
        .into());
    }

    let input = File::open(input_path)?;
    let stdout = io::stdout();
    let mut output = BufWriter::new(stdout.lock());

    parse_capture(input, |record| {
        serde_json::to_writer(&mut output, &record).map_err(io::Error::other)?;
        output.write_all(b"\n")
    })?;
    output.flush()?;
    Ok(())
}
