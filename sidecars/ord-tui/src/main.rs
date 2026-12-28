//! Entry point for `ord-tui`, an opt-in Ratatui terminal UI over `ord --json`.

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use ord_tui::app::App;
use ord_tui::client::OrdClient;
use ord_tui::ui;

/// Opt-in Ratatui terminal UI for Ordinality over the `ordinality.cli.v1` JSON contract.
#[derive(Debug, Parser)]
#[command(name = "ord-tui", version, about)]
struct Args {
    /// Target Ordinality repository directory (defaults to current directory).
    #[arg(short = 'C', long = "repo", default_value = ".")]
    repo: PathBuf,
    /// Path to the `ord` binary (defaults to `ORD_BIN` env var or `ord` on PATH).
    #[arg(long = "ord-bin")]
    ord_bin: Option<PathBuf>,
    /// Repository lock timeout passed to `ord --lock-timeout`.
    #[arg(long = "lock-timeout", default_value = "5s")]
    lock_timeout: String,
    /// Optional `.ocp` proof bundle to inspect in the Proof/Waves tab.
    #[arg(long = "proof")]
    proof: Option<PathBuf>,
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(io::Error::other(
                "ord-tui requires an interactive terminal (stdin and stdout must be a TTY)",
            ));
        }
        enable_raw_mode()?;
        if let Err(err) = execute!(io::stdout(), EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let ord_bin = args
        .ord_bin
        .or_else(|| std::env::var_os("ORD_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("ord"));

    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let client = OrdClient::new(ord_bin, args.repo, args.lock_timeout);
    let mut app = App::new(client, args.proof);

    while !app.should_quit {
        app.poll_worker();
        terminal.draw(|frame| ui::draw(frame, &app))?;
        if event::poll(Duration::from_millis(50))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            app.handle_key(key);
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    if let Err(err) = run(args) {
        eprintln!("ord-tui: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
