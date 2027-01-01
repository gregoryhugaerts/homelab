# room: state and actions for one CTF room or course module (TryHackMe, Hack The Box).
#
# Every action reads the same small state file, so a terminal, the Emacs menu and any
# other launcher share one target. The tools themselves come from the `ctf` command,
# or from the room's own shell/flake.nix, which adds tools to it (template: room-flake.nix).

usage() {
  cat <<'USAGE'
room                          show the room, the target and the VPN
room status --json            the same for programs
room new NAME [DIR]           start or return to a room (default DIR: ~/rooms/NAME)
room platform thm|htb|academy  where the room is from; each has its own VPN file
room target IP[:PORT] [HOSTNAME...]
                              set the machine to work on
room hosts add|remove         put the host names in /etc/hosts, or take them out (sudo)
room vpn up [FILE.ovpn]       connect; without a file, the platform's last one (sudo)
room vpn down                 disconnect (sudo)
room scan [initial|full]      nmap: common ports with scripts, or all ports
room listen [PORT[,PORT]]     Penelope on the VPN address (default 4444, open: 4444-4450)
room serve [DIR]              web server on the VPN address, port 8000 (default DIR/www)
room shell [COMMAND...]       CTF tools in the room folder, with $IP, $PORT, $DOMAIN and $LHOST
room forensics [COMMAND...]   the same with the forensics tools (dfir) instead
room tools                    give this room extra tools: makes DIR/shell/flake.nix to edit
room tools update             move those tools to the newest versions
room screenshot               save a part of the screen in DIR/img and print the file name
room open PAGE                web|thm|htb|academy|siem|brief|admin in the browser
room url PAGE                 only print the address of that page
USAGE
}

die() { echo "room: $*" >&2; exit 1; }

state=${XDG_STATE_HOME:-$HOME/.local/state}/room/state.json
unit=room-vpn
# The firewall opens ports on this interface only (modules/roles/ctf.nix).
tun=tun0
# Marks the line in /etc/hosts that belongs to this command.
mark='# room'

get() { if [ -f "$state" ]; then jq -r --arg k "$1" '.[$k] // empty' "$state"; fi; }

# put KEY VALUE [KEY VALUE...]
put() {
  mkdir -p "$(dirname "$state")"
  [ -f "$state" ] || echo '{}' > "$state"
  local new
  new=$(jq '. + ([$ARGS.positional | range(0; length; 2) as $i | {(.[$i]): .[$i + 1]}] | add)' \
    "$state" --args "$@")
  printf '%s\n' "$new" > "$state.new"
  mv "$state.new" "$state"
}

vpn_ip() {
  ip -json -4 address show dev "$tun" 2>/dev/null |
    jq -r '[.[].addr_info[]?.local][0] // empty' || true
}

need_vpn() {
  lhost=$(vpn_ip)
  [ -n "$lhost" ] || die "the VPN is down. Connect first: room vpn up FILE.ovpn"
}
# Hack The Box's machines and its Academy have different VPN files, so each platform keeps
# its own. Without a platform, and for TryHackMe the first time: the file from before that.
vpn_file_key() {
  local platform
  platform=$(get platform)
  printf 'vpn_file%s' "${platform:+_$platform}"
}
vpn_file() {
  local file
  file=$(get "$(vpn_file_key)")
  if [ -z "$file" ] && [ "$(get platform)" = thm ]; then file=$(get vpn_file); fi
  printf '%s' "$file"
}

need_target() {
  target=$(get target)
  [ -n "$target" ] || die "no target yet: room target IP [HOSTNAME...]"
}

room_dir() {
  local dir
  dir=$(get dir)
  if [ -z "$dir" ]; then
    dir=$HOME/rooms/scratch
    put name scratch dir "$dir"
  fi
  mkdir -p "$dir"
  printf '%s\n' "$dir"
}

# The room's own flake as a Nix URL, for folders with spaces too. "path:" also keeps Nix from
# looking for a git repository around it, which would hide a file that is not added yet.
flake_url() {
  jq -rn --arg dir "$1/shell" '"path:" + ($dir | split("/") | map(@uri) | join("/"))'
}

hosts_line() { printf '%s %s %s' "$(get target)" "$(get hosts)" "$mark"; }

# The interface that traffic to the target uses. Tailscale's routes win over the VPN's, so
# a room inside the lab's 10.77.0.0/24 would silently go to the lab.
target_dev() {
  local target
  target=$(get target)
  [ -n "$target" ] || return 0
  ip -json route get "$target" 2>/dev/null | jq -r '.[0].dev // empty' || true
}

status_json() {
  local hosts_ok=false tools=""
  if [ -n "$(get hosts)" ] && grep -qxF "$(hosts_line)" /etc/hosts; then hosts_ok=true; fi
  if [ -f "$(get dir)/shell/flake.nix" ]; then tools=$(get dir)/shell/flake.nix; fi
  jq -n --arg tools "$tools" --arg name "$(get name)" --arg dir "$(get dir)" --arg target "$(get target)" \
    --arg port "$(get port)" --arg platform "$(get platform)" \
    --arg hosts "$(get hosts)" --arg vpn_file "$(vpn_file)" --arg vpn_ip "$(vpn_ip)" \
    --arg target_dev "$(target_dev)" --arg tun "$tun" --argjson hosts_ok "$hosts_ok" \
    '$ARGS.named | del(.tun) + {
      on_vpn: (.target_dev == $tun),
      # Academy also has targets on the internet, a public address with a port: no VPN needed.
      public: ($target != "" and ($target | test("^(10|192\\.168|172\\.(1[6-9]|2[0-9]|3[01]))\\.") | not))
    }'
}

status() {
  status_json | jq -r '
    "Room    \(if .name == "" then "none" else "\(.name)  \(.dir)" end)",
    "Target  \(if .target == "" then "none" else "\(.target)\(if .port == "" then "" else ":" + .port end)  \(.hosts)" end)" +
      (if .hosts != "" and (.hosts_ok | not) then "  (not in /etc/hosts)" else "" end),
    (if .tools == "" then empty else "Tools   \(.tools)" end),
    "VPN     \(if .vpn_ip == "" then "down" else "up, you are \(.vpn_ip)" end)",
    (if .vpn_ip != "" and .target != "" and (.on_vpn or .public | not)
     then "Warning: \(.target) is reached through \(.target_dev), not the VPN" else empty end)'
}

vpn_up() {
  local file=${1:-$(vpn_file)} ip=""
  [ -n "$file" ] || die "which file? room vpn up FILE.ovpn"
  file=$(realpath -e -- "$file") || die "no such file: $file"
  [ -z "$(vpn_ip)" ] || die "$tun is already up. Disconnect first: room vpn down"

  # A service, so the VPN outlives this terminal or Emacs, and its log is in the journal.
  # The options after --config override the file: a fixed interface name for the firewall,
  # no default route or DNS server from the room, no scripts from the file.
  sudo systemd-run --quiet --collect --unit="$unit" --description="VPN for CTF rooms" \
    --property=ProtectHome=read-only --property=ProtectSystem=strict \
    --property=RuntimeDirectory="$unit" \
    --working-directory="$(dirname "$file")" \
    "$(command -v openvpn)" --config "$file" \
    --dev "$tun" --dev-type tun --script-security 1 --tmp-dir "/run/$unit" \
    --pull-filter ignore redirect-gateway --pull-filter ignore "dhcp-option"
  put "$(vpn_file_key)" "$file"

  for _ in $(seq 60); do
    ip=$(vpn_ip)
    if [ -n "$ip" ]; then echo "VPN up, you are $ip"; return; fi
    systemctl is-active --quiet "$unit" || break
    sleep 0.5
  done
  echo "Last lines of the log:" >&2
  sudo journalctl --unit="$unit" --lines=8 --output=cat >&2 || true
  sudo systemctl stop "$unit" 2>/dev/null || true
  die "no connection with $file"
}

vpn_down() {
  if systemctl is-active --quiet "$unit"; then
    sudo systemctl stop "$unit"
    echo "VPN down"
  elif [ -n "$(vpn_ip)" ]; then
    die "$tun was not started by this command, stop it where you started it"
  else
    echo "VPN was already down"
  fi
}

hosts() {
  local content
  content=$(grep -v " $mark\$" /etc/hosts || true)
  case "${1:-}" in
    add)
      need_target
      [ -n "$(get hosts)" ] || die "no host names yet: room target $target HOSTNAME..."
      content+=$'\n'$(hosts_line)
      ;;
    remove) ;;
    *) die "room hosts add|remove" ;;
  esac
  printf '%s\n' "$content" | sudo tee /etc/hosts > /dev/null
  if [ "$1" = add ]; then echo "/etc/hosts: $(hosts_line)"; else echo "/etc/hosts: room removed"; fi
}

action=${1:-status}
[ $# -eq 0 ] || shift
case "$action" in
  status) if [ "${1:-}" = --json ]; then status_json; else status; fi ;;

  new)
    name=${1:-}
    [[ $name =~ ^[[:alnum:]][[:alnum:]._-]*$ ]] || die "room new NAME [DIR], with a NAME without spaces"
    dir=$(realpath -m -- "${2:-$HOME/rooms/$name}")
    mkdir -p "$dir"
    # Another room means another machine; the VPN files stay.
    if [ "$name" != "$(get name)" ]; then put target "" port "" hosts "" platform ""; fi
    put name "$name" dir "$dir"
    status
    ;;

  platform)
    case "${1:-}" in
      thm | htb | academy) put platform "$1" ;;
      *) die "room platform thm|htb|academy" ;;
    esac
    ;;

  target)
    [ $# -gt 0 ] || die "room target IP[:PORT] [HOSTNAME...]"
    [[ $1 =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3})(:([0-9]{1,5}))?$ ]] || die "not an IPv4 address: $1"
    target=${BASH_REMATCH[1]} port=${BASH_REMATCH[4]}
    for name in "${@:2}"; do
      [[ $name =~ ^[[:alnum:]][[:alnum:]._-]*$ ]] || die "not a host name: $name"
    done
    room_dir > /dev/null
    put target "$target" port "$port" hosts "${*:2}"
    status
    ;;

  hosts) hosts "$@" ;;

  vpn)
    case "${1:-}" in
      up) vpn_up "${2:-}" ;;
      down) vpn_down ;;
      *) die "room vpn up [FILE.ovpn] | down" ;;
    esac
    ;;

  scan)
    need_target
    kind=${1:-initial}
    case "$kind" in
      initial) args=(-sV -sC) ;;
      full) args=(-p- --min-rate 1000) ;;
      *) die "room scan [initial|full]" ;;
    esac
    # A public address is shared with other players: only the port that is ours.
    port=$(get port)
    if [ -n "$port" ]; then args=(-sV -sC -p "$port"); fi
    dir=$(room_dir)
    mkdir -p "$dir/nmap"
    # -Pn: many Windows machines do not answer ping.
    exec ctf nmap -Pn -T4 --open "${args[@]}" -oA "$dir/nmap/$kind" "$target"
    ;;

  listen)
    need_vpn
    exec ctf penelope -i "$tun" -p "${1:-4444}"
    ;;

  serve)
    need_vpn
    # Not the room folder itself: other players can reach this address, and notes and loot are there.
    dir=${1:-$(room_dir)/www}
    mkdir -p "$dir"
    echo "Serving $dir on http://$lhost:8000/"
    exec python3 -m http.server 8000 --bind "$lhost" --directory "$dir"
    ;;

  shell | forensics)
    dir=$(room_dir)
    cd "$dir"
    IP=$(get target) DOMAIN=$(get hosts | cut -d' ' -f1) LHOST=$(vpn_ip) PORT=$(get port)
    export IP DOMAIN LHOST PORT
    [ "$action" = shell ] || exec dfir "$@"
    [ -f "$dir/shell/flake.nix" ] || exec ctf "$@"
    [ $# -gt 0 ] || set -- zsh
    # One profile for all rooms: it keeps the last used tools out of garbage collection,
    # and `nix-collect-garbage -d` frees those of earlier rooms.
    profile=${XDG_STATE_HOME:-$HOME/.local/state}/nix/profiles/room
    mkdir -p "$(dirname "$profile")"
    exec nix develop "$(flake_url "$dir")" --profile "$profile" -c "$@"
    ;;

  tools)
    dir=$(room_dir)
    case "${1:-}" in
      "")
        if [ ! -e "$dir/shell/flake.nix" ]; then
          mkdir -p "$dir/shell"
          install -m 644 "$template" "$dir/shell/flake.nix"
        fi
        echo "$dir/shell/flake.nix"
        ;;
      update)
        [ -f "$dir/shell/flake.nix" ] || die "this room has no extra tools yet: room tools"
        nix flake update --flake "$(flake_url "$dir")"
        ;;
      *) die "room tools [update]" ;;
    esac
    ;;

  screenshot)
    dir=$(room_dir)/img
    mkdir -p "$dir"
    file=$dir/$(date +%Y%m%dT%H%M%S).png
    if [ -n "${WAYLAND_DISPLAY:-}" ]; then
      area=$(slurp) || die "cancelled"
      grim -g "$area" "$file"
    else
      maim --select "$file" || die "cancelled"
    fi
    echo "$file"
    ;;

  open | url)
    case "${1:-}" in
      web) need_target; host=$(get hosts | cut -d' ' -f1); port=$(get port)
        url=http://${host:-$target}${port:+:$port}/ ;;
      thm) url=https://tryhackme.com/ ;;
      htb) url=https://app.hackthebox.com/ ;;
      academy) url=https://academy.hackthebox.com/ ;;
      # The lab, over Tailscale.
      siem) url=http://10.77.0.40:5000/ ;;
      brief) url=http://lab:8081/ ;;
      admin) url=http://lab:8080/ ;;
      *) die "room $action web|thm|htb|academy|siem|brief|admin" ;;
    esac
    if [ "$action" = url ]; then echo "$url"; else exec xdg-open "$url"; fi
    ;;

  help | -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac
