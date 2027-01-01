# Forensics and detection tools, for investigations and Hack The Box's SOC Analyst path.
# `nix develop .#dfir` (flake.nix) puts them on the PATH of one shell, like ctf-tools.nix.
# volatility3 is why this shell may not go in the public Cachix cache: its license.
pkgs: with pkgs;
let wrappers = callPackage ./analysis-wrappers.nix { }; in
[
  # Memory
  wrappers.volatility3 # vol

  # Rules
  sigma-cli
  yara # the original, which most courses use
  yara-x # its successor: yr

  # Network
  snort
  wrappers.suricata
  tcpdump
  wireshark-cli # tshark, capinfos, editcap
  zeek

  # Windows logs and registry
  chainsaw
  evtx # evtx_dump: event logs to JSON or XML
  regripper

  # Disks and files
  exiftool
  libewf # ewfmount, ewfinfo: E01 images
  sleuthkit # mmls, fls, icat, mactime
  ssdeep

  # Malware, without running it
  binwalk
  capa # what a program can do, mapped to ATT&CK
  flare-floss # floss: hidden strings
  oletools # olevba: macros in Office files

  jq
]
