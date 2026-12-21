# Remote colleagues. One unprivileged host account per entry (modules/guest.nix),
# mirrored in containers that import modules/container-guest.nix.
# Use handles, never real names. Each entry needs a password hash file, public keys, or both:
#   alice = {
#     passwordFile = "/persist/guests/alice";  # crypt hash, NEVER in the repo
#     keys = [ "ssh-ed25519 AAAA... alice" ];  # optional
#   };
{
}
