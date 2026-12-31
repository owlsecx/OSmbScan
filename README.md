<h1 align="center">🦉 OSmbScan</h1>

<p align="center"><b>SMB / NetBIOS Exposure Scanner</b><br/>
discover · negotiate · dialects · signing · SMBv1 · NetBIOS · null-session · vuln hints · report</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSmbScan/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORIZED USE ONLY.** Scan only hosts you own or have explicit written
> permission to assess. OSmbScan performs safe enumeration — **no exploitation,
> no brute force, no file listing beyond an IPC$ tree-connect boolean.**

## 📌 Overview

OSmbScan is a **pure-standard-library** SMB / NetBIOS exposure scanner. It does
threaded TCP discovery on 139/445, then hand-builds **SMB1** and **SMB2/3**
`NEGOTIATE` packets with `struct` to read dialects, **signing** state
(enabled / required), SMBv1 support, server GUID and capabilities. It runs a
**NetBIOS** UDP 137 node-status query (names, workgroup/domain, adapter MAC),
an **anonymous / null-session** hint (login as the anonymous user + a safe IPC$ tree-connect),
and distils everything into **vulnerability hints** (SMBv1 enabled, signing not
required, guest/null session) with severity and remediation. Reports export to
TXT / CSV / JSON, and there is a full non-interactive CLI plus a `--fail-on`
CI gate.

No impacket, smbprotocol or pysmb — every packet is built and parsed by hand.

## 💭 Why I built this

I wanted to know whether a host still speaks SMBv1, whether it requires signing,
and whether it hands out a null session — the three things that turn a file
server into an easy foothold — without dragging in a heavy SMB library or
anything that could be mistaken for an exploit. So OSmbScan builds the packets
itself, reads just the negotiate response, and stops there: enumeration, hints
and remediation, nothing offensive.

## ✨ Features

- **Discovery** — threaded TCP connect on 139/445 with a /24 CIDR safety guard
- **SMB1 probe** — hand-built `SMB_COM_NEGOTIATE`, dialect-index parser, SMBv1 / MS17-010 hint
- **SMB2/3 probe** — `NEGOTIATE` request, dialect, signing mode, server GUID, capabilities
- **NetBIOS** — UDP 137 node-status: names, workgroup/domain, MAC
- **Null session** — anonymous `SESSION_SETUP` + safe IPC$ tree-connect (no brute force)
- **Vuln hints** — SMBv1 / signing / guest-session findings with severity + fix
- **Reports** — per-host report; HTML / TXT / CSV / JSON export with save-location chooser and clipboard
- **Targets from a file** — one host, IP or CIDR per line
- **Comparison** — new and gone hosts, changed dialect, signing, SMBv1, null session
- **CLI** — `--target`, `--file`, `--ports`, `--baseline`, `--compare`, `--json`, `-o`, `--fail-on`, `--selftest`
- Interactive menu, remediation cheatsheets and an offline self-test

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSmbScan.git
cd OSmbScan
pip install .           # installs the `OSmbScan` command
# or: python3 -m osmbscan
```

Pure standard library — no third-party dependencies.

## 🚀 Usage

```bash
OSmbScan                                   # interactive menu
OSmbScan --target 192.168.1.10
OSmbScan --target 192.168.1.0/24 --threads 64 -o monday.json
OSmbScan --file servers.txt --baseline monday.json -o changes.html
OSmbScan --compare monday.json friday.json
OSmbScan --target fileserver.local --ports 445 --json -o report.json
OSmbScan --target 10.0.0.5 --netbios --null-session
OSmbScan --target 127.0.0.1 --timeout 1 --fail-on high
OSmbScan --selftest
OSmbScan --version
```

The ending of `-o` decides the format (`.html`, `.json`, `.csv`, `.txt`). Exit codes: 0 done,
1 error, 2 `--fail-on` matched or wrong use, 3 a comparison found changes.

## 🗂️ Project layout

A Python package (`osmbscan/`): `identity`, `colours`, `ui`, `config`,
`findings`, `targets`, `discovery`, `smb_const`, `netbios_proto`, `transport`,
`smb`, `netbios_status`, `probes`, `analyze`, `scan`, `render`,
`export`, `compare`, `htmlkit`, `modules`, `menu`, `cli`, `protocol_notes`, `remediation` and
`entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSmbScan/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
