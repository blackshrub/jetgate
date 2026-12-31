# Syntax highlighting for editors

Syntax highlighting makes it easier to read a jetgate configuration. It distinguishes directives, site names, paths,
addresses, quantities, variables such as `{host}`, quoted strings and comments.

The editor recognises `*.jetgate`, `jetgate.conf` and any `.conf` file in a `jetgate/sites` directory.

Clone the repository and run the commands for your editor from the root of the repository.

## Visual Studio Code

Open the command palette, choose "Developer: Install Extension from Location..." and select the folder `editors/vscode`.

## Vim

```sh
mkdir -p ~/.vim/pack/jetgate/start
cp -r editors/vim ~/.vim/pack/jetgate/start/jetgate
```

## Neovim

```sh
mkdir -p ~/.local/share/nvim/site/pack/jetgate/start
cp -r editors/vim ~/.local/share/nvim/site/pack/jetgate/start/jetgate
```

## JetBrains editors and Sublime Text

Both read TextMate grammars, so they use the one in `editors/vscode`.

- JetBrains: open Settings, Editor, TextMate Bundles, and add the folder `editors/vscode`.
- Sublime Text reads the grammar as a property list. This command converts it on Linux. On other systems, write the file to the folder
  `User` that "Browse Packages" opens.

```sh
python3 -c 'import json, plistlib, sys; plistlib.dump(json.load(sys.stdin), sys.stdout.buffer)' \
  < editors/vscode/syntaxes/jetgate.tmLanguage.json > ~/.config/sublime-text/Packages/User/jetgate.tmLanguage
```

## Changes

`cargo test -p config --test editors` lists missing or obsolete directives and values in the syntax files.
