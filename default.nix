{
  sources ? import ./npins,
  pkgs ? import sources.nixpkgs { },
}:
let
  src = pkgs.lib.cleanSourceWith {
    src = ./.;
    filter =
      path: type:
      let
        base = baseNameOf path;
      in
      !(base == ".git" || base == "result" || pkgs.lib.hasPrefix "result-" base);
  };

  way-secure =
    let
      waySrc = pkgs.fetchzip {
        url = "https://git.sr.ht/~whynothugo/way-secure/archive/51ff3bb4f30305e698d95d8d0dfcb79982f602b6.tar.gz";
        hash = "sha256-fyoSNS2R+Pr8xQEUj7rkFKCfrQ95VeH+nwaLCLNNfpw=";
      };
    in
    pkgs.rustPlatform.buildRustPackage {
      pname = "way-secure";
      version = "0.1.0-51ff3bb";
      src = waySrc;
      cargoLock.lockFile = "${waySrc}/Cargo.lock";
    };

  goBins = [
    "ndi"
    "ndi-daemon"
    "ndi-app"
    "ndi-project"
    "ndi-proxy"
    "ndi-agent"
    "ndi-broker"
    "ndi-open"
    "ndi-prompt"
    "ndi-wrap-gui"
  ];

  goTools = pkgs.buildGoModule {
    pname = "ndi-go";
    version = "0.1.0";
    inherit src;
    vendorHash = null;
    subPackages = map (b: "cmd/${b}") goBins;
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

  ndi = pkgs.runCommand "ndi-0.1.0"
    {
      passthru = {
        inherit way-secure;
        nixosModule = import ./nixos-module.nix;
      };
    }
    ''
      mkdir -p "$out/bin"
      ${pkgs.lib.concatMapStringsSep "\n" (b: ''
        install -m 0755 ${goTools}/bin/${b} "$out/bin/${b}"
      '') goBins}
      install -m 0755 ${tomoyoExec}/bin/ndi-tomoyo-exec "$out/bin/ndi-tomoyo-exec"
      install -m 0755 ${./bin/ndi-pick-path} "$out/bin/ndi-pick-path"
    '';
in
ndi
