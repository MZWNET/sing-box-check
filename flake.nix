{
  description = "Probe proxy subscriptions and build sing-box outbound groups";

  nixConfig = {
    extra-substituters = ["https://nix-cache.service.mzwing.eu.org"];
    extra-trusted-public-keys = ["nix-cache.service.mzwing.eu.org-1:ZI+74ziFu8O5j5jSAz45VTPo09uLYH7O8F2dBYBQYsk="];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    gomod2nix = {
      url = "github:mzwing/gomod2nix";
      flake = false;
    };
  };

  outputs = {
    nixpkgs,
    gomod2nix,
    ...
  }: let
    forAllSystems = nixpkgs.lib.genAttrs [
      "x86_64-linux"
      "aarch64-linux"
      # x86_64-darwin: dropped by nixpkgs 26.11
      "aarch64-darwin"
    ];
    gomod2nixOverlay = import (gomod2nix + "/overlay.nix");
  in {
    packages = forAllSystems (system: let
      pkgs = nixpkgs.legacyPackages.${system}.extend gomod2nixOverlay;
    in {
      default = pkgs.callPackage ./package.nix {};
    });

    overlays.default = final: _prev: {
      sing-box-check = (final.extend gomod2nixOverlay).callPackage ./package.nix {};
    };
  };
}
