# filecrypt

Utilitaire Win32 (GUI) de chiffrement / déchiffrement de fichiers par **RC4**, en assembleur x86 (TASM 5).

Copyright © PetiK (2026)

## Prérequis

- [TASM 5](https://en.wikipedia.org/wiki/Turbo_Assembler) (`tasm32`, `tlink32`, `import32.lib`)
- Borland Resource Compiler (`brcc32`) pour `filecrypt.rc`

## Compilation

Sous Windows, depuis ce dossier :

```bat
build_crypt.bat
```

Compilation manuelle :

```bat
brcc32 filecrypt.rc
tasm32 /ml /m3 /z filecrypt.asm
tlink32 /Tpe /aa /c /x filecrypt.obj,,,import32.lib,,filecrypt.res
```

## Binaire

Un exécutable précompilé est disponible dans les [Releases](../../releases) GitHub (`filecrypt.exe`).