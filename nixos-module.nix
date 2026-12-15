{ pkgs, ... }@args:
let
  ndiPackage = import ./default.nix { inherit pkgs; };
in
import ./module.nix (
  args
  // {
    inherit ndiPackage;
    waySecurePackage = ndiPackage.passthru.way-secure;
  }
)
