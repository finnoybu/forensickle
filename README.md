<a name="top"></a>

<!-- PROJECT LOGO -->
![Forensickle: Endpoint Forensics Collection](/images/svg/logo.svg)

## About The Project

**Forensickle** is an endpoint forensics collector for Windows, macOS and Linux. It gathers forensic artifacts from a machine, parses them into structured results, and writes everything into a single package that can be reviewed offline or sent to a server for analysis.

It is built for people who need forensic data without a forensics department: solo incident response consultants, small and midsize businesses, and organizations with no dedicated forensics staff.

Forensickle is a forensics tool only. It does not monitor endpoints, block threats, or replace an EDR or XDR product.

> **Status: early development.** The collector runs and produces verified packages today, but only a few artifacts are parsed so far, and the server side is a prototype. Expect things to change.

## How It Works

- **Agent.** A single native program, written in [Rust](https://www.rust-lang.org/), that runs on the endpoint. It can run on its own from a command prompt, or (planned) as a managed agent that reports to a server.
- **Package.** Each run produces one zip file holding a manifest, the parsed results, and any source files that were collected. Every source file is hashed, and collected files keep the folder path they had on the endpoint, so other forensic tools can be pointed at an extracted package.
- **Offline report.** The agent can turn a package into one self-contained HTML file that opens in any browser, with no server and no internet connection.
- **Tenant server.** (Prototype) Receives packages, verifies them against their manifest, and stores them per organization.
- **Registration server.** (Planned) Tells a new agent which tenant it belongs to and how to reach it.

## Design Principles

- **Small footprint.** The agent stores nothing on the endpoint. The only file it writes is the package, in the location you choose.
- **Read once.** Each source file is read a single time. The hash, the preserved copy and the parsed results all come from the same bytes.
- **No dependence on Windows to read its own files.** Registry hives are parsed directly, with their transaction logs replayed, so the same parser runs on the endpoint or on a server.
- **Locked files included.** Files the operating system holds open, such as registry hives, are read directly from the volume.
- **Data on par with established tools.** Each artifact is compared, field by field and on the same machine, against established forensic tools before it is considered done. See [docs/PARITY.md](docs/PARITY.md).
- **Elevated runs only.** A collection always runs with administrator rights, and asks for them if started without.

## Current State

| Area | State |
| --- | --- |
| Artifact definitions | 116 defined across Windows, macOS and Linux |
| Artifacts parsed on the endpoint | Process list, network connections, DNS cache, PowerShell history, hosts file, Amcache (files, programs, shortcuts, devices, drivers), Shimcache, services and drivers, USB devices, mounted devices, portable devices, mount points, autostart registry keys, UserAssist, installed software, Prefetch, the Master File Table |
| Source file collection | Working, including locked files on Windows (NTFS) |
| Offline HTML report | Working |
| Tenant server | Prototype (package verification and storage) |
| Managed agent, registration server | Planned |

## Getting Started

You need a current [Rust toolchain](https://rustup.rs/) (run `rustup update` if the build asks for a newer one). Python 3 is needed only for the demo, the comparison tools and the prototype server.

```
cd agent
cargo build --release
```

The program is written to `agent/target/release/forensickle-agent` (`forensickle-agent.exe` on Windows).

For a build with the command line only and no window, add `--no-default-features`.

## Usage

Start the program with no command and it opens a window: choose where the package goes, pick a profile (or tick the artifacts yourself), watch the collection run, then open the report.

```
forensickle-agent
```

Everything the window does is also a command, for scripts and remote sessions:

```
forensickle-agent list                     List the artifacts available on this platform
forensickle-agent profile triage           Print a collection profile you can edit
forensickle-agent collect --profile triage --output <folder> --report
                                           Run a collection, write the package and its report
forensickle-agent view <package> --open    Show the report for an existing package
forensickle-agent identity                 Show how this machine identifies itself
```

To see a whole run from collection to server, including the report:

```
python demo/demo.py
```

## Repository Layout

| Path | Contents |
| --- | --- |
| `agent/` | The Rust agent |
| `forensickle/registry/` | Artifact definitions |
| `server/tenant/` | Prototype tenant server |
| `parity/` | Tools that compare Forensickle's results against other forensic tools |
| `demo/` | End-to-end demonstration |
| `docs/` | [Architecture](docs/ARCHITECTURE.md) and [parity](docs/PARITY.md) notes |

The repository also still holds the original Python prototype (`app.py`, `gui/` and the script folders under `forensickle/`). It is being replaced by the Rust agent and is kept only as a reference while artifacts are ported.

## License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for more information.

***
[[top]]

<!-- Relative Links -->
[top]: #top
