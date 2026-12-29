//! What the live tests of `conformance-tests` run in a microVM: a program with an OpenTelemetry SDK, both ends of a TCP connection, one that holds a lock, one that draws random numbers, and one that limits another program.
//!
//! `export` sends a span to every OTLP endpoint of the guest. `serve <address> <text>` answers one connection with the text. `ask <address>` prints what it is answered. `keep <address>` takes every connection and `hold <address>` makes one, and both keep them for as long as they run. An address has a port. `lock <path>` makes the file and holds a record lock on it until the file is gone. `draw <file>` prints a line with what the file has and a random number, again and again. `limit <process> <files>` lets the process open no file with a descriptor of that number or above.

use std::error::Error;
use std::fs::{File, read_to_string};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread::sleep;
use std::time::Duration;

use opentelemetry::trace::{Span, Tracer, TracerProvider};
use opentelemetry_otlp::{SpanExporter, WithExportConfig};
use opentelemetry_sdk::trace::SdkTracerProvider;

fn export(exporter: SpanExporter, name: &'static str) -> Result<(), Box<dyn Error>> {
    let provider = SdkTracerProvider::builder().with_batch_exporter(exporter).build();
    provider.tracer("guest_probe").start(name).end();
    Ok(provider.shutdown()?)
}

/// OTLP/HTTP with JSON on the unix socket, as an SDK configured for one sends it.
#[cfg(unix)]
fn export_on_the_socket() -> Result<(), Box<dyn Error>> {
    let body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"over-unix"}]}]}]}"#;
    let mut stream = std::os::unix::net::UnixStream::connect("/run/fabric/otel.sock")?;
    let length = body.len();
    write!(
        stream,
        "POST /v1/traces HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {length}\r\n\r\n{body}",
    )?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    if answer.starts_with("HTTP/1.1 200") { Ok(()) } else { Err(answer.into()) }
}

fn export_to_every_endpoint() -> Result<(), Box<dyn Error>> {
    let runtime = tokio::runtime::Runtime::new()?;
    let grpc = {
        // The channel of the exporter belongs to the runtime it is made in.
        let _context = runtime.enter();
        // Without an endpoint of its own, the exporter reads the variable that the guest gives its commands.
        SpanExporter::builder().with_tonic().build()?
    };
    export(grpc, "over-grpc")?;
    let http = SpanExporter::builder().with_http().with_endpoint("http://127.0.0.1:4318/v1/traces").build()?;
    export(http, "over-http")?;
    #[cfg(unix)]
    export_on_the_socket()?;
    Ok(())
}

/// The lock is one of `fcntl`, not the one of `flock` that [`std::fs::File::lock`] takes.
#[cfg(unix)]
fn hold_a_lock(path: &str) -> Result<(), Box<dyn Error>> {
    let file = std::fs::File::create(path)?;
    rustix::fs::fcntl_lock(&file, rustix::fs::FlockOperation::LockExclusive)?;
    while std::fs::exists(path)? {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Ok(())
}

/// Let the process with the id `process` have only descriptors below `files`. Those that it has stay open.
#[cfg(target_os = "linux")]
fn limit_open_files(process: &str, files: &str) -> Result<(), Box<dyn Error>> {
    use rustix::process::{Pid, Resource, Rlimit, prlimit};

    let process = Pid::from_raw(process.parse()?).ok_or("no process has the id 0")?;
    let files = Some(files.parse()?);
    prlimit(Some(process), Resource::Nofile, Rlimit { current: files, maximum: files })?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["export"] => export_to_every_endpoint(),
        ["serve", address, text] => {
            let (mut client, _) = TcpListener::bind(address)?.accept()?;
            Ok(client.write_all(text.as_bytes())?)
        }
        ["ask", address] => {
            let mut answer = String::new();
            TcpStream::connect(address)?.read_to_string(&mut answer)?;
            print!("{answer}");
            Ok(())
        }
        ["keep", address] => {
            let clients = TcpListener::bind(address)?;
            let mut kept = Vec::new();
            loop {
                kept.push(clients.accept()?);
            }
        }
        ["hold", address] => {
            let _held = TcpStream::connect(address)?;
            loop {
                std::thread::park();
            }
        }
        #[cfg(unix)]
        ["lock", path] => hold_a_lock(path),
        #[cfg(target_os = "linux")]
        ["limit", process, files] => limit_open_files(process, files),
        ["draw", file] => {
            let mut generator = File::open("/dev/urandom")?;
            loop {
                let label = read_to_string(file)?;
                // The kernel advances its generator once for one read of this size, and nothing else here has it advance. So two guests with the same generator draw the same numbers in the same order.
                let mut number = [0; 16];
                generator.read_exact(&mut number)?;
                println!("{} {:032x}", label.trim(), u128::from_ne_bytes(number));
                sleep(Duration::from_millis(1));
            }
        }
        _ => Err("usage: guest_probe export | serve <address> <text> | ask <address> | keep <address> | hold <address> | lock <path> | draw <file> | limit <process> <files>".into()),
    }
}
