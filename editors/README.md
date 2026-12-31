# Syntax highlighting for editors

These files colour the configuration of jetgate: directives, names of sites, paths, addresses, quantities, values such as `{host}`, quoted
texts and comments. They apply to `*.jetgate`, to `jetgate.conf` and to every `.conf` file in a folder `jetgate/sites`.

Clone the repository first, and run the commands below in its main folder.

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

`cargo test -p config --test editors` names every directive and value that is missing from one of the files, or that jetgate no longer has.
