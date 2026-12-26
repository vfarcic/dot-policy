{
  description = "Kyverno CLI 1.17.0 from the official release (nixpkgs never packaged this version)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/f61ba59c9d59bf7bba03c38529c4d6fcdb74e677";

  outputs = { self, nixpkgs }:
    let
      version = "1.17.0";
      # sha256 values from checksums.txt of the v1.17.0 release
      assets = {
        x86_64-linux = { name = "linux_x86_64"; sha256 = "f3ed671574fcca224e30c259131e524b0594f84f864c7c5087cdcfdae6d605e2"; };
        aarch64-linux = { name = "linux_arm64"; sha256 = "ebb5249f5d10eba6eb071fe359398be2d3b812711042fb2c7fec503e6f6cbddd"; };
        x86_64-darwin = { name = "darwin_x86_64"; sha256 = "c20d87c88ea8c22ba83fcbc4da136326c9933d93ae37790fbfc2b5e3a3593c1e"; };
        aarch64-darwin = { name = "darwin_arm64"; sha256 = "bcfaf4056494d1f4e1387bdbd6350a7ba79f8596480697f633a374c66dd3c760"; };
      };
    in {
      packages = builtins.mapAttrs (system: asset:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          kyverno = pkgs.stdenvNoCC.mkDerivation {
            pname = "kyverno";
            inherit version;
            src = pkgs.fetchurl {
              url = "https://github.com/kyverno/kyverno/releases/download/v${version}/kyverno-cli_v${version}_${asset.name}.tar.gz";
              inherit (asset) sha256;
            };
            sourceRoot = ".";
            dontConfigure = true;
            dontBuild = true;
            installPhase = "install -Dm755 kyverno $out/bin/kyverno";
          };
        }) assets;
    };
}
