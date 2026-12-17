{
  description = "Stellio Rust development shell";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.rust-overlay = {
    url = "github:oxalica/rust-overlay";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    { nixpkgs, rust-overlay, ... }:
    {
      devShells = nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };
        in
        {
          default = pkgs.mkShell {
            packages = [
              (pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml)
              pkgs.llvmPackages.clang-unwrapped
            ];
            buildInputs = with pkgs; [
              libbpf
              elfutils
              zlib
            ];
            # clang's BPF target needs explicit headers for the host architecture.
            CPATH = "${pkgs.libbpf}/include:${pkgs.linuxHeaders}/include";
          };
        }
      );
    };
}
