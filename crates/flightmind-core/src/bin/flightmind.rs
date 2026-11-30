use clap::Parser;

/// FlightMind command-line interface.
#[derive(Parser)]
#[command(
    name = "flightmind",
    version,
    about = "FlightMind command-line interface"
)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
    println!("flightmind {}", env!("CARGO_PKG_VERSION"));
}
