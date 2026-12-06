<h1 align="center">🦉 ORouteX</h1>

<p align="center"><b>Routing Protocol Attack Suite</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack%20%20%2F%20%20Offensive-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ORouteX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use ORouteX only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ORouteX is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

ORouteX is a routing-protocol security testing suite for Linux. It bundles modules for CDP, HSRP, IGRP, OSPF and RIP manipulation, ARP spoofing and network scanning. It stays in a safe dry-run mode by default and requires `--i-am-authorized` plus typed confirmation before transmitting live packets.

---

## 💭 Why I built this

Routing-protocol abuse still works in labs and some production nets, and I wanted one suite that covers the classic CDP / HSRP / OSPF / RIP / ARP paths with a hard dry-run default so I never fire a live packet by accident.

— Khaled.s.Haddad

---
## ✨ Features

- Modules: CDP Spoof, HSRP Hijack, IGRP Injection, OSPF Injection, RIP Poisoning
- ARP Spoof (classic cache poisoning / MITM)
- Netmass Scanner — ICMP discovery + threaded TCP port scan
- Session Logger — view and export the current session log
- Direct module launch via `--module N` (1–8)
- SAFE dry-run by default; live TX needs `--i-am-authorized` + typed confirmation

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Optional: `netifaces`
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ORouteX` from the
[v1.0 release](https://github.com/owlsecx/ORouteX/releases/tag/v1.0):

```bash
chmod +x ORouteX
sudo ./ORouteX
```

**From source:**

```bash
git clone https://github.com/owlsecx/ORouteX.git
cd ORouteX
pip install scapy
sudo python3 ORouteX.py
```

---

## 🚀 Usage

Launch with no arguments for the interactive menu:

```bash
sudo ./ORouteX
sudo ./ORouteX --module 7
sudo ./ORouteX --module 4 --i-am-authorized
./ORouteX --help
```

---

## 🗂️ Project layout

```
ORouteX.py     single-file source (routing-protocol modules + interactive menu)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

ORouteX is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/ORouteX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

ORouteX is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0](LICENSE).

This tool links against Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0. Its full source code is published in this repository (`ORouteX.py`).

> Other OwlSec tools are separate, independent programs and remain under their
> own licences. This licence applies only to this repository.
