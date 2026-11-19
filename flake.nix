{
  description = "ndi — Nix Desktop Isolation (TOMOYO MAC + bubblewrap GUI sandboxing + CLI projects)";

  inputs.nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;

      mkWaySecure = pkgs:
        let
          src = pkgs.fetchzip {
            url = "https://git.sr.ht/~whynothugo/way-secure/archive/51ff3bb4f30305e698d95d8d0dfcb79982f602b6.tar.gz";
            hash = "sha256-fyoSNS2R+Pr8xQEUj7rkFKCfrQ95VeH+nwaLCLNNfpw=";
          };
        in
        pkgs.rustPlatform.buildRustPackage {
          pname = "way-secure";
          version = "0.1.0-51ff3bb";
          inherit src;
          cargoLock.lockFile = "${src}/Cargo.lock";
        };

      mkNdi = pkgs:
        let
          goTools = pkgs.buildGoModule {
            pname = "ndi-go";
            version = "0.1.0";
            src = self;
            vendorHash = null;
            subPackages = [ "cmd/ndi" "cmd/ndi-daemon" ];
            env.CGO_ENABLED = "0";
            checkPhase = ''
              runHook preCheck
              go test ./...
              runHook postCheck
            '';
          };
          tomoyoExec = pkgs.stdenv.mkDerivation {
            pname = "ndi-tomoyo-exec";
            version = "0.1.0";
            dontUnpack = true;
            buildInputs = [ pkgs.glibc.static ];
            buildPhase = ''
              $CC -O2 -static ${./c/tomoyo-exec.c} -o ndi-tomoyo-exec
            '';
            installPhase = ''
              mkdir -p "$out/bin"
              install -m 0755 ndi-tomoyo-exec "$out/bin/"
            '';
          };
        in
        pkgs.runCommand "ndi-0.1.0" { } ''
          mkdir -p "$out/bin"
          install -m 0755 ${goTools}/bin/ndi "$out/bin/ndi"
          install -m 0755 ${goTools}/bin/ndi-daemon "$out/bin/ndi-daemon"
          install -m 0755 ${tomoyoExec}/bin/ndi-tomoyo-exec "$out/bin/ndi-tomoyo-exec"
          install -m 0755 ${./bin/ndi-pick-path} "$out/bin/ndi-pick-path"
        '';
    in
    {
      packages = forAllSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          ndi = mkNdi pkgs;
          way-secure = mkWaySecure pkgs;
          default = mkNdi pkgs;
        });

      nixosModules.default = { pkgs, ... }@args:
        import ./module.nix (args // {
          ndiPackage = mkNdi pkgs;
          waySecurePackage = mkWaySecure pkgs;
        });

      checks = forAllSystems (system:
        let pkgs = nixpkgs.legacyPackages.${system};
        in {
          ndi = mkNdi pkgs;
        });
    };
}
