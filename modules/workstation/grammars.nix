# Lets Emacs read Python, Go and Rust files: highlighting, indentation and moving by function.
# The modes for these languages are part of Emacs, the grammars are not.
emacsPackages:
emacsPackages.treesit-grammars.with-grammars (g: with g; [
  tree-sitter-python
  tree-sitter-go
  tree-sitter-gomod
  tree-sitter-gowork
  tree-sitter-rust
])
