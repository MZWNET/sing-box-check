{
  inputs,
  pkgs,
  ...
}: {
  overlays = [inputs.gomod2nix.overlays.default];

  languages.go = {
    enable = true;
    enableHardeningWorkaround = true;
    delve.enable = true;
  };

  git-hooks.hooks = {
    alejandra.enable = true;
    gofmt.enable = true;
    govet.enable = true;
    golangci-lint.enable = true;
  };

  packages = [
    pkgs.alejandra
    pkgs.golangci-lint
    pkgs.gomod2nix
  ];

  files = let
    mcpServers.devenv = {
      command = "devenv";
      args = ["mcp"];
    };
  in {
    ".mcp.json".json = {inherit mcpServers;};
    ".agents/plugins/devenv/plugin.json".json.name = "devenv";
    ".agents/plugins/devenv/mcp_config.json".json = {inherit mcpServers;};
  };

  enterTest = ''
    go version
    dlv version
    gopls version
    alejandra --version
    golangci-lint --version
    gomod2nix --help >/dev/null
  '';
}
