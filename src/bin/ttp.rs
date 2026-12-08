//! Interactive client. Commands may also be given as arguments, e.g.
//! `ttp set rate 500M connect host get file quit`; once they are used up
//! the client continues at its prompt.

use std::collections::VecDeque;
use std::io::{self, BufRead, Write};
use std::path::Path;

use ttp::client::config::FIELDS;
use ttp::client::{ClientConfig, FileRejected, Session};
use ttp::protocol::PROTOCOL_REVISION;

/// Maximum number of words in a command, as in the original client.
const MAX_COMMAND_WORDS: usize = 10;

fn main() {
    eprintln!(
        "ttp {} for protocol rev {PROTOCOL_REVISION:X}",
        env!("CARGO_PKG_VERSION")
    );
    let mut scripted = commands_from_args(std::env::args().skip(1).collect());
    let mut cfg = ClientConfig::default();
    let mut session: Option<Session> = None;
    let stdin = io::stdin();

    loop {
        let line = match scripted.pop_front() {
            Some(l) => l,
            None => {
                print!("ttp> ");
                let _ = io::stdout().flush();
                let mut l = String::new();
                match stdin.lock().read_line(&mut l) {
                    Ok(0) | Err(_) => {
                        println!();
                        break;
                    }
                    Ok(_) => l,
                }
            }
        };
        let words: Vec<&str> = line.split_whitespace().take(MAX_COMMAND_WORDS).collect();
        let Some(cmd) = words.first() else { continue };
        match cmd.to_ascii_lowercase().as_str() {
            "connect" => {
                if let Some(host) = words.get(1) {
                    cfg.server = host.to_string();
                }
                if let Some(port) = words.get(2) {
                    match port.parse() {
                        Ok(p) => cfg.port = p,
                        Err(_) => {
                            eprintln!("Warning: invalid port '{port}'");
                            continue;
                        }
                    }
                }
                session = None;
                match Session::connect(&cfg) {
                    Ok(s) => {
                        session = Some(s);
                        if cfg.verbose {
                            println!("Connected.\n");
                        }
                    }
                    Err(e) => eprintln!("Warning: {e:#}"),
                }
            }
            "close" => {
                if session.take().is_some() {
                    if cfg.verbose {
                        println!("Connection closed.\n");
                    }
                } else {
                    eprintln!("Warning: session was not active");
                }
            }
            "dir" => match session.as_mut() {
                None => eprintln!("Warning: not connected to a server"),
                Some(s) => match s.list_files() {
                    Ok(files) => {
                        println!("Remote file list:");
                        for (i, (name, size)) in files.iter().enumerate() {
                            println!(" {:2}) {name:<64}{size:>8} bytes", i + 1);
                        }
                        println!();
                    }
                    Err(e) => {
                        eprintln!("Warning: {e:#}");
                        session = None;
                    }
                },
            },
            "get" => {
                let Some(remote) = words.get(1) else {
                    eprintln!("Warning: invalid command syntax (use 'help get' for details)");
                    continue;
                };
                let Some(s) = session.as_mut() else {
                    eprintln!("Warning: not connected to a server");
                    continue;
                };
                let result = if *remote == "*" {
                    s.get_all(&mut cfg).map(|_| ())
                } else {
                    s.get(&mut cfg, remote, words.get(2).map(Path::new))
                        .map(|_| ())
                };
                if let Err(e) = result {
                    eprintln!("Warning: {e:#}");
                    if e.downcast_ref::<FileRejected>().is_none() {
                        eprintln!(
                            "Transfer not successful; connection closed (reconnect to continue).\n"
                        );
                        session = None;
                    }
                }
            }
            "set" => command_set(&mut cfg, &words),
            "help" => command_help(words.get(1).copied()),
            "quit" | "exit" | "bye" => break,
            other => eprintln!("Unrecognized command: '{other}'.  Use 'help' for help.\n"),
        }
    }
    drop(session);
}

/// Groups command-line arguments into commands by each command's arity.
fn commands_from_args(args: Vec<String>) -> VecDeque<String> {
    let mut out = VecDeque::new();
    let mut i = 0;
    while i < args.len() {
        let arity = match args[i].to_ascii_lowercase().as_str() {
            "close" | "quit" | "exit" | "bye" | "help" | "dir" => 0,
            "connect" | "get" => 1,
            "set" => 2,
            other => {
                eprintln!("Unsupported command-line command: {other}");
                i += 1;
                continue;
            }
        };
        if i + arity >= args.len() {
            eprintln!("{}: missing argument", args[i]);
            std::process::exit(1);
        }
        out.push_back(args[i..=i + arity].join(" "));
        i += arity + 1;
    }
    out
}

fn command_set(cfg: &mut ClientConfig, words: &[&str]) {
    match words.len() {
        1 => {
            for f in FIELDS {
                println!("{}", cfg.show(f).unwrap());
            }
        }
        2 => match cfg.show(words[1]) {
            Some(v) => println!("{v}"),
            None => eprintln!("Warning: unknown setting '{}'", words[1]),
        },
        _ => match cfg.set(words[1], words[2]) {
            Ok(()) => println!("{}", cfg.show(words[1]).unwrap()),
            Err(e) => eprintln!("Warning: {e:#}"),
        },
    }
    println!();
}

fn command_help(topic: Option<&str>) {
    let text = match topic.map(|t| t.to_ascii_lowercase()).as_deref() {
        None => "Help is available for the following commands:\n\n    \
                 close    connect    get    dir    help    quit    set\n\n\
                 Use 'help <command>' for help on an individual command.\n"
            .to_string(),
        Some("close") => "Usage: close\n\nCloses the current connection to a remote server.\n".into(),
        Some("connect") => "Usage: connect\n       connect <remote-host>\n       connect <remote-host> <remote-port>\n\n\
                            Opens a connection to a remote server.  If the host and port are not\n\
                            specified, default values are used.  (Use the 'set' command to modify\n\
                            these values; 'set passphrase' sets the shared secret.)\n"
            .into(),
        Some("get") => "Usage: get <remote-file>\n       get <remote-file> <local-file>\n       get *\n\n\
                        Retrieves the remote file.  If the local filename is not specified, the\n\
                        final part of the remote filename (after the last path separator) is\n\
                        used.  'get *' retrieves every file the server shares.\n"
            .into(),
        Some("dir") => "Usage: dir\n\nLists the files the server shares.\n".into(),
        Some("help") => "Come on.  You know what that command does.\n".into(),
        Some("quit") => "Usage: quit\n\nCloses any open connection and exits the client.\n".into(),
        Some("set") => format!(
            "Usage: set\n       set <field>\n       set <field> <value>\n\n\
             Sets one of the defaults to the given value.  If the value is omitted,\n\
             the current value of the field is shown.  If the field is also omitted,\n\
             all values are shown.\n\nFields: {}\n",
            FIELDS.join(" ")
        ),
        Some(other) => format!("'{other}' is not a recognized command.\nUse 'help' for a list of commands.\n"),
    };
    println!("{text}");
}
