//! Entry point for `ord-tui`, an opt-in Ratatui terminal UI over `ord --json`.

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Parser;
use crossterm::event::{self, Event, KeyEventKind, MouseEventKind};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use serde::Serialize;

use ord_tui::app::App;
use ord_tui::app_commands::{execute_external_command, ExternalCommandOutcome};
use ord_tui::cli::Args;
use ord_tui::client::OrdClient;
use ord_tui::custom_commands::CommandOutputMode;
use ord_tui::terminal::{install_panic_hook, write_osc52, TerminalGuard};
use ord_tui::ui;

const VERSION_SCHEMA: &str = "ordinality.tui.v1";

#[derive(Serialize)]
struct VersionData {
    product: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct VersionEnvelope {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    data: VersionData,
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let ord_bin = args
        .ord_bin
        .or_else(|| std::env::var_os("ORD_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("ord"));

    install_panic_hook();
    let enable_mouse = !args.no_mouse;
    let mut guard = TerminalGuard::enter(enable_mouse)?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let config_result = ord_tui::config::load_config(args.config.as_deref());
    let client = OrdClient::new(ord_bin, args.repo, args.lock_timeout);
    let mut app = App::new(client, args.proof);
    app.apply_config(config_result);
    app.set_mouse_capture_enabled(enable_mouse);

    const POLL_TICK: Duration = Duration::from_millis(50);
    let mut needs_redraw = true;
    let mut last_tick = Instant::now();

    while !app.should_quit {
        if needs_redraw || last_tick.elapsed() >= POLL_TICK {
            app.poll_worker();
            terminal.draw(|frame| ui::draw(frame, &app))?;
            needs_redraw = false;
            last_tick = Instant::now();
        }
        let wait = POLL_TICK.saturating_sub(last_tick.elapsed());
        if event::poll(wait)? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    app.handle_key(key);
                    needs_redraw = true;
                }
                Event::Mouse(mouse) => {
                    if !matches!(mouse.kind, MouseEventKind::Moved | MouseEventKind::Drag(_))
                        && app.handle_mouse(mouse)
                    {
                        needs_redraw = true;
                    }
                }
                Event::Resize(_, _) => {
                    needs_redraw = true;
                }
                _ => {}
            }
            if let Some(cmd) = app.take_pending_external_command() {
                let repo_dir = app.client.repo_dir().to_path_buf();
                let outcome = match cmd.output_mode {
                    CommandOutputMode::Terminal => {
                        match guard.suspend_for(|| execute_external_command(&cmd, &repo_dir)) {
                            Ok(outcome) => {
                                terminal.clear()?;
                                outcome
                            }
                            Err(err) => {
                                let _ = terminal.clear();
                                ExternalCommandOutcome {
                                    label: cmd.label.clone(),
                                    status_code: None,
                                    stdout: String::new(),
                                    stderr: String::new(),
                                    spawn_error: Some(format!(
                                        "terminal suspend/resume failed: {err}"
                                    )),
                                    output_mode: cmd.output_mode,
                                }
                            }
                        }
                    }
                    CommandOutputMode::Banner | CommandOutputMode::Modal => {
                        execute_external_command(&cmd, &repo_dir)
                    }
                };
                app.finish_external_command(outcome);
                needs_redraw = true;
            }
            if let Some(text) = app.take_pending_clipboard()
                && let Err(err) = write_osc52(&text)
            {
                app.record_error(
                    app.active_tab,
                    format!("failed to copy to clipboard via OSC 52: {err}"),
                    None,
                );
                app.banner = Some(ord_tui::app::Banner {
                    is_error: true,
                    message: format!("failed to copy to clipboard via OSC 52: {err}"),
                    hint: None,
                });
                needs_redraw = true;
            }
            if let Err(err) = guard.set_mouse_capture(app.mouse_capture_enabled()) {
                app.set_mouse_capture_enabled(guard.mouse_captured());
                app.record_error(
                    app.active_tab,
                    format!("failed to toggle mouse capture: {err}"),
                    None,
                );
                app.banner = Some(ord_tui::app::Banner {
                    is_error: true,
                    message: format!("failed to toggle mouse capture: {err}"),
                    hint: None,
                });
                needs_redraw = true;
            }
        }
    }

    app.shutdown();
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.version {
        if args.json {
            let envelope = VersionEnvelope {
                schema: VERSION_SCHEMA,
                command: "version",
                ok: true,
                data: VersionData {
                    product: "ord-tui",
                    version: env!("CARGO_PKG_VERSION"),
                },
            };
            match serde_json::to_string(&envelope) {
                Ok(json) => {
                    println!("{json}");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("ord-tui: failed to serialize version JSON: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        println!("ord-tui {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.json {
        eprintln!("ord-tui: --json is only supported together with --version");
        return ExitCode::from(2);
    }
    if let Err(err) = run(args) {
        eprintln!("ord-tui: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
