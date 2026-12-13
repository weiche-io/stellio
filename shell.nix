{ pkgs ? import <nixpkgs> { } }:
pkgs.mkShell {
  nativeBuildInputs = [ pkgs.llvmPackages.clang-unwrapped ];
  buildInputs = with pkgs; [ libbpf elfutils zlib ];
  CPATH = "${pkgs.libbpf}/include:${pkgs.linuxHeaders}/include";
}
