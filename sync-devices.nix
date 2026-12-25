# The devices that share the notes with the laptop (modules/workstation/notes-sync.nix).
# Empty here on purpose: a device ID is not a password, but together with the address it says
# which machines exist and where. One entry per device:
#
#   phone = { id = "<device ID>"; address = "<its Tailscale address>"; };
#
# Compare a device's copy with ~/Org before adding it here: once it is listed, the next
# rebuild starts syncing. See INSTALL.org, "Notes on several devices".
{
}
