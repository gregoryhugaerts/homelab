# Tools for CTFs and TryHackMe rooms. `nix develop .#ctf` (flake.nix) puts them on the
# PATH of one shell. A machine can also install them for good:
#   environment.systemPackages = import ../../pkgs/ctf-tools.nix pkgs;
pkgs: with pkgs; [
  # Python tools that are also used as libraries in exploit scripts (`import pwn`)
  (python3.withPackages (p: [ p.bloodyad p.impacket p.pwntools p.pypykatz p.requests ]))

  # Recon
  nmap
  rustscan
  enum4linux-ng
  whatweb

  # Active Directory and Windows
  bloodhound-py
  certipy
  coercer
  evil-winrm
  freerdp
  kerbrute
  krb5
  mitm6
  netexec
  openldap # ldapsearch
  responder
  samba # smbclient, rpcclient

  # Web
  burpsuite
  feroxbuster
  ffuf
  nikto
  sqlmap
  wpscan
  zap

  # Passwords
  hashcat
  hashid
  john
  thc-hydra

  # Forensics, steganography, reversing
  binwalk
  exiftool
  foremost
  gdb
  ghidra
  radare2
  steghide
  stegseek

  # Exploitation, tunnels, wordlists
  chisel
  exploitdb
  ligolo-ng
  metasploit
  netcat-openbsd
  penelope # reverse shell handler: `penelope`, listens on 4444
  proxychains-ng
  rockyou # $ROCKYOU in the shell
  seclists # $SECLISTS in the shell
  socat
]
