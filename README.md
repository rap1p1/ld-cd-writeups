# CyberDefenders Writeups

Tổng hợp các bài writeup giải các lab Blue Team CTF trên [CyberDefenders](https://cyberdefenders.org/).

## Danh sách các bài đã giải

| Lab | Category | Tactics | Tools | Writeup |
| :--- | :--- | :--- | :--- | :--- |
| [Maromalix Nightmare Lab](https://cyberdefenders.org/blueteam-ctf-challenges/maromalix-nightmare/) | [Threat Hunting](https://cyberdefenders.org/blueteam-ctf-challenges/?categories=threat-hunting) | [Initial Access](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=initial-access), [Execution](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=execution), [Privilege Escalation](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=privilege-escalation), [Stealth](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=stealth), [Credential Access](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=credential-access), [Discovery](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=discovery), [Lateral Movement](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=lateral-movement), [Command and Control](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=command-and-control) | [ELK](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=elk), [MFTECmd](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=mftecmd), [Timeline Explorer](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=timeline-explorer), [JLECmd](https://github.com/EricZimmerman/JLECmd), [RegRipper](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=regripper), [Registry Explorer/RECmd](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=registry-explorerrecmd), [Strings](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=strings), [Impacket](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=impacket) | [Xem Writeup](./MaromalixNightmare/README.md) |
| [GhostTunnel](https://cyberdefenders.org/blueteam-ctf-challenges/ghosttunnel/) | [Endpoint Forensics](https://cyberdefenders.org/blueteam-ctf-challenges/?categories=endpoint-forensics) | [Privilege Escalation](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=privilege-escalation), [Collection](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=collection), [Command and Control](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=command-and-control), [Exfiltration](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=exfiltration) | [PowerShell](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=powershell), [CyberChef](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=cyberchef), [Volatility 3](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=volatility-3), [Wireshark](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=wireshark) | [Xem Writeup](./GhostTunnel/README.md) |
| [Kerberoasted](https://cyberdefenders.org/blueteam-ctf-challenges/kerberoasted/) | [Threat Hunting](https://cyberdefenders.org/blueteam-ctf-challenges/?categories=threat-hunting) | [Credential Access](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=credential-access), [Discovery](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=discovery) | [Splunk](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=splunk), [ELK](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=elk) | [Xem Writeup](./Kerberoasted/README.md) |

---

## Chi tiết từng Lab

### 1. [Maromalix Nightmare Lab](./MaromalixNightmare/README.md)
> A deal was stolen before it was ever signed. Someone got in, found exactly what they needed, and vanished. Your job is to prove it.

- **Challenge:** https://cyberdefenders.org/blueteam-ctf-challenges/maromalix-nightmare/
- **Category:** [Threat Hunting](https://cyberdefenders.org/blueteam-ctf-challenges/?categories=threat-hunting)
- **Tactics:** [Initial Access](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=initial-access), [Execution](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=execution), [Privilege Escalation](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=privilege-escalation), [Stealth](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=stealth), [Credential Access](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=credential-access), [Discovery](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=discovery), [Lateral Movement](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=lateral-movement), [Command and Control](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=command-and-control)
- **Tools:** [ELK](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=elk), [MFTECmd](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=mftecmd), [Timeline Explorer](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=timeline-explorer), [JLECmd](https://github.com/EricZimmerman/JLECmd), [RegRipper](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=regripper), [Registry Explorer/RECmd](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=registry-explorerrecmd), [Strings](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=strings), [Impacket](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=impacket)
- **Writeup:** [MaromalixNightmare/README.md](./MaromalixNightmare/README.md)

---

### 2. [GhostTunnel](./GhostTunnel/README.md)
> Investigate a Linux payments server caught streaming encrypted traffic to an unknown host, and prove exactly what data the attacker stole before the connection went dark.

- **Challenge:** https://cyberdefenders.org/blueteam-ctf-challenges/ghosttunnel/
- **Category:** [Endpoint Forensics](https://cyberdefenders.org/blueteam-ctf-challenges/?categories=endpoint-forensics)
- **Tactics:** [Privilege Escalation](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=privilege-escalation), [Collection](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=collection), [Command and Control](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=command-and-control), [Exfiltration](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=exfiltration)
- **Tools:** [PowerShell](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=powershell), [CyberChef](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=cyberchef), [Volatility 3](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=volatility-3), [Wireshark](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=wireshark)
- **Writeup:** [GhostTunnel/README.md](./GhostTunnel/README.md)

---

### 3. [Kerberoasted](./Kerberoasted/README.md)
> Detect, analyze, and respond to Kerberoasting attacks by investigating Kerberos logs, identifying compromised accounts, and uncovering attacker persistence methods.

- **Challenge:** https://cyberdefenders.org/blueteam-ctf-challenges/kerberoasted/
- **Category:** [Threat Hunting](https://cyberdefenders.org/blueteam-ctf-challenges/?categories=threat-hunting)
- **Tactics:** [Credential Access](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=credential-access), [Discovery](https://cyberdefenders.org/blueteam-ctf-challenges/?tactics=discovery)
- **Tools:** [Splunk](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=splunk), [ELK](https://cyberdefenders.org/blueteam-ctf-challenges/?tools=elk)
- **Writeup:** [Kerberoasted/README.md](./Kerberoasted/README.md)
