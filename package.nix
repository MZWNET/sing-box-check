{
  lib,
  buildGoApplication,
}:
buildGoApplication {
  pname = "sing-box-check";
  version = "0.1.0";

  src = lib.cleanSource ./.;
  modules = ./gomod2nix.toml;
  subPackages = ["cmd/sing-box-check"];

  CGO_ENABLED = "0";

  ldflags = [
    "-s"
    "-w"
  ];

  meta = {
    description = "Probe proxy subscriptions and build sing-box outbound groups";
    homepage = "https://github.com/MZWNET/sing-box-check";
    license = lib.licenses.mit;
    mainProgram = "sing-box-check";
    maintainers = [
      {
        name = "mzwing";
      }
    ];
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
      "aarch64-darwin"
    ];
  };
}
