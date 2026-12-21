{ config, lib, ... }:
let
  secretsFile = ../secrets/lab.yaml;
  haveSecrets = builtins.pathExists secretsFile;
in
{
  # The age key is derived from the host SSH key on /persist.
  sops.age.sshKeyPaths = [ "/persist/etc/ssh/ssh_host_ed25519_key" ];
  sops.age.generateKey = false;

  # Secrets are optional until secrets/lab.yaml exists (and is `git add`-ed).
  sops.defaultSopsFile = lib.mkIf haveSecrets secretsFile;
  sops.secrets = lib.mkMerge [
    (lib.mkIf haveSecrets {
      "mini-siem/token" = { };
    })
    (lib.mkIf (haveSecrets && config.lab.tailscale.authKeyFromSops) {
      "tailscale/authkey" = { };
    })
  ];
}
