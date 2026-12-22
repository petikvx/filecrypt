; =============================================================================
; filecrypt.asm - Utilitaire Win32 GUI de chiffrement/dechiffrement RC4
; Copyright : PetiK (c) 2026
;
; Compilation (TASM 5) :
;   tasm32 /ml /m3 /z filecrypt.asm
;   tlink32 /Tpe /aa /c /x filecrypt.obj,,,import32.lib
; =============================================================================

.586
.model flat, stdcall
locals @@

; -----------------------------------------------------------------------------
; Constantes Win32
; -----------------------------------------------------------------------------
NULL                equ 0
SW_SHOWNORMAL       equ 1
CW_USEDEFAULT       equ 80000000h

CS_HREDRAW          equ 0002h
CS_VREDRAW          equ 0001h

COLOR_BTNFACE       equ 15
IDC_ARROW           equ 32512
IDI_APPLICATION     equ 32512
DEFAULT_GUI_FONT    equ 17

WS_OVERLAPPED       equ 00000000h
WS_CAPTION          equ 00C00000h
WS_SYSMENU          equ 00080000h
WS_MINIMIZEBOX      equ 00020000h
WS_VISIBLE          equ 10000000h
WS_CHILD            equ 40000000h
WS_TABSTOP          equ 00010000h
WS_BORDER           equ 00800000h

WS_EX_CLIENTEDGE    equ 00000200h

ES_AUTOHSCROLL      equ 0080h
ES_LEFT             equ 0000h
ES_PASSWORD         equ 0020h
BS_PUSHBUTTON       equ 0000h
BS_DEFPUSHBUTTON    equ 0001h
BS_AUTOCHECKBOX     equ 0003h
BM_GETCHECK         equ 00F0h
BST_CHECKED         equ 1
SS_LEFT             equ 0000h
SS_RIGHT            equ 0002h

WM_CREATE           equ 0001h
WM_DESTROY          equ 0002h
WM_CLOSE            equ 0010h
WM_SETFONT          equ 0030h
WM_COMMAND          equ 0111h
WM_CTLCOLORBTN      equ 0135h
WM_CTLCOLORSTATIC   equ 0138h
WM_DROPFILES        equ 0233h

EM_SETLIMITTEXT     equ 00C5h
EM_SETPASSWORDCHAR  equ 00CCh

; CreateFileA
GENERIC_READ        equ 80000000h
GENERIC_WRITE       equ 40000000h
FILE_SHARE_READ     equ 00000001h
CREATE_ALWAYS       equ 2
OPEN_EXISTING       equ 3
FILE_ATTRIBUTE_NORMAL equ 00000080h
INVALID_HANDLE_VALUE equ -1

; GetOpenFileNameA / GetSaveFileNameA
OFN_FILEMUSTEXIST   equ 00001000h
OFN_PATHMUSTEXIST   equ 00000800h
OFN_OVERWRITEPROMPT equ 00000002h

; Identifiants des controles
ID_EDIT_SRC         equ 101
ID_BTN_BROWSE_SRC   equ 102
ID_EDIT_DST         equ 103
ID_BTN_BROWSE_DST   equ 104
ID_EDIT_PASS        equ 105
ID_CHK_DELETE       equ 106
ID_CHK_SHOWPASS     equ 107
ID_BTN_CRYPT        equ 201
ID_BTN_QUIT         equ 202
ID_LABEL_STATUS     equ 301

; -----------------------------------------------------------------------------
; Importations Win32 (import32.lib)
; -----------------------------------------------------------------------------
extrn GetModuleHandleA:PROC
extrn ExitProcess:PROC
extrn RegisterClassA:PROC
extrn CreateWindowExA:PROC
extrn ShowWindow:PROC
extrn UpdateWindow:PROC
extrn GetMessageA:PROC
extrn IsDialogMessageA:PROC
extrn TranslateMessage:PROC
extrn DispatchMessageA:PROC
extrn DefWindowProcA:PROC
extrn PostQuitMessage:PROC
extrn DestroyWindow:PROC
extrn LoadCursorA:PROC
extrn LoadIconA:PROC
extrn SendMessageA:PROC
extrn GetWindowTextA:PROC
extrn SetWindowTextA:PROC
extrn SetFocus:PROC
extrn InvalidateRect:PROC
extrn GetStockObject:PROC
extrn GetSysColor:PROC
extrn GetSysColorBrush:PROC
extrn SetBkColor:PROC
extrn CreateFileA:PROC
extrn ReadFile:PROC
extrn WriteFile:PROC
extrn CloseHandle:PROC
extrn DeleteFileA:PROC
extrn GetOpenFileNameA:PROC
extrn GetSaveFileNameA:PROC
extrn DragAcceptFiles:PROC
extrn DragQueryFileA:PROC
extrn DragFinish:PROC
extrn GetTickCount:PROC
extrn GetCommandLineA:PROC
extrn lstrcmpiA:PROC

; -----------------------------------------------------------------------------
; Structures Win32 (champs prefixes pour compatibilite TASM 5)
; -----------------------------------------------------------------------------
WNDCLASSA struc
    wc_style         dd ?
    wc_lpfnWndProc   dd ?
    wc_cbClsExtra    dd ?
    wc_cbWndExtra    dd ?
    wc_hInstance     dd ?
    wc_hIcon         dd ?
    wc_hCursor       dd ?
    wc_hbrBackground dd ?
    wc_lpszMenuName  dd ?
    wc_lpszClassName dd ?
WNDCLASSA ends

MSG struc
    msg_hwnd         dd ?
    msg_message      dd ?
    msg_wParam       dd ?
    msg_lParam       dd ?
    msg_time         dd ?
    msg_pt_x         dd ?
    msg_pt_y         dd ?
MSG ends

OPENFILENAMEA struc
    ofn_lStructSize       dd ?
    ofn_hwndOwner         dd ?
    ofn_hInstance         dd ?
    ofn_lpstrFilter       dd ?
    ofn_lpstrCustomFilter dd ?
    ofn_nMaxCustFilter    dd ?
    ofn_nFilterIndex      dd ?
    ofn_lpstrFile         dd ?
    ofn_nMaxFile          dd ?
    ofn_lpstrFileTitle    dd ?
    ofn_nMaxFileTitle     dd ?
    ofn_lpstrInitialDir   dd ?
    ofn_lpstrTitle        dd ?
    ofn_Flags             dd ?
    ofn_nFileOffset       dw ?
    ofn_nFileExtension    dw ?
    ofn_lpstrDefExt       dd ?
    ofn_lCustData         dd ?
    ofn_lpfnHook          dd ?
    ofn_lpTemplateName    dd ?
OPENFILENAMEA ends

; -----------------------------------------------------------------------------
; Donnees initialisees
; -----------------------------------------------------------------------------
.data
szClassName     db "FileCryptClass", 0
szWindowTitle   db "FileCrypt RC4 (TASM 5)", 0

szStaticClass   db "STATIC", 0
szEditClass     db "EDIT", 0
szButtonClass   db "BUTTON", 0

szLblSrc        db "Fichier source :", 0
szLblDst        db "Fichier destination :", 0
szLblPass       db "Mot de passe :", 0
szBtnBrowse     db "...", 0
szBtnCrypt      db "Chiffrer / Dechiffrer", 0
szBtnQuit       db "Quitter", 0
szChkDelete     db "Effacer le fichier d'origine apres traitement", 0
szChkShowPass   db "Afficher le mot de passe", 0
szCopyright     db "PetiK (c) 2026", 0
szEmpty         db 0
szExtEnc        db ".ptk", 0

szFilter        db "Tous les fichiers (*.*)", 0, "*.*", 0, 0
szTitleOpen     db "Choisir le fichier source", 0
szTitleSave     db "Choisir le fichier destination", 0

szStatusReady   db "Selectionnez un fichier et saisissez un mot de passe.", 0
szStatusOk      db "Succes : fichier chiffre / dechiffre.", 0
szStatusNoSrc   db "Erreur : fichier source manquant.", 0
szStatusNoDst   db "Erreur : fichier destination manquant.", 0
szStatusNoPass  db "Erreur : mot de passe manquant.", 0
szStatusOpenErr db "Erreur : impossible d'ouvrir le fichier source.", 0
szStatusSaveErr db "Erreur : impossible de creer le fichier destination.", 0
szStatusIoErr   db "Erreur : echec de lecture ou d'ecriture.", 0
szStatusBadPass db "Erreur : mot de passe incorrect.", 0
szStatusSame    db "Erreur : source et destination identiques.", 0

; -----------------------------------------------------------------------------
; Donnees non initialisees
; -----------------------------------------------------------------------------
.data?
hInstance       dd ?
hWndMain        dd ?
hFont           dd ?
hEditSrc        dd ?
hEditDst        dd ?
hEditPass       dd ?
hChkDelete      dd ?
hChkShowPass    dd ?
hLblStatus      dd ?

wc              WNDCLASSA <>
msg             MSG <>
ofn             OPENFILENAMEA <>

szSrcPath       db 260 dup (?)
szDstPath       db 260 dup (?)
szPassword      db 128 dup (?)

hFileIn         dd ?
hFileOut        dd ?
dwBytesRead     dd ?
dwBytesWritten  dd ?

rc4_S           db 256 dup (?)
rc4_i           dd ?
rc4_j           dd ?
hdrBuf          db 16 dup (?)
saltBuf         db 8 dup (?)
keyMixBuf       db 136 dup (?)
ioBuffer        db 4096 dup (?)

; -----------------------------------------------------------------------------
; Code
; -----------------------------------------------------------------------------
.code

start:
    push NULL
    call GetModuleHandleA
    mov  hInstance, eax

    mov  wc.wc_style, CS_HREDRAW or CS_VREDRAW
    mov  wc.wc_lpfnWndProc, offset WndProc
    mov  wc.wc_cbClsExtra, 0
    mov  wc.wc_cbWndExtra, 0
    mov  eax, hInstance
    mov  wc.wc_hInstance, eax

    push 1
    push hInstance
    call LoadIconA
    mov  wc.wc_hIcon, eax

    push IDC_ARROW
    push NULL
    call LoadCursorA
    mov  wc.wc_hCursor, eax

    mov  wc.wc_hbrBackground, COLOR_BTNFACE + 1
    mov  wc.wc_lpszMenuName, NULL
    mov  wc.wc_lpszClassName, offset szClassName

    push offset wc
    call RegisterClassA
    test eax, eax
    jz   @@exit_err

    push NULL
    push hInstance
    push NULL
    push NULL
    push 294                        ; hauteur
    push 480                        ; largeur
    push CW_USEDEFAULT
    push CW_USEDEFAULT
    push WS_OVERLAPPED or WS_CAPTION or WS_SYSMENU or WS_MINIMIZEBOX or WS_VISIBLE
    push offset szWindowTitle
    push offset szClassName
    push 0
    call CreateWindowExA
    test eax, eax
    jz   @@exit_err
    mov  hWndMain, eax

    push SW_SHOWNORMAL
    push hWndMain
    call ShowWindow

    push hWndMain
    call UpdateWindow

@@msg_loop:
    push 0
    push 0
    push NULL
    push offset msg
    call GetMessageA
    test eax, eax
    jz   @@exit_ok
    cmp  eax, -1
    je   @@exit_err

    push offset msg
    push hWndMain
    call IsDialogMessageA
    test eax, eax
    jnz  @@msg_loop

    push offset msg
    call TranslateMessage

    push offset msg
    call DispatchMessageA
    jmp  @@msg_loop

@@exit_ok:
    push msg.msg_wParam
    call ExitProcess

@@exit_err:
    push 1
    call ExitProcess

; -----------------------------------------------------------------------------
; Helper : Applique hFont a un controle
; -----------------------------------------------------------------------------
SetCtrlFont proc hwndCtrl:DWORD
    push 1
    push hFont
    push WM_SETFONT
    push hwndCtrl
    call SendMessageA
    ret
SetCtrlFont endp

; -----------------------------------------------------------------------------
; RC4_Init : Initialise la table S avec le mot de passe
;   Entree : ESI -> mot de passe, ECX = longueur (> 0)
; -----------------------------------------------------------------------------
RC4_Init proc
    push ebx
    push edx
    push edi

    ; S[i] = i
    xor  eax, eax
@@init_s:
    mov  rc4_S[eax], al
    inc  eax
    cmp  eax, 256
    jb   @@init_s

    ; KSA
    xor  eax, eax                   ; i = 0
    xor  ebx, ebx                   ; j = 0
    xor  edi, edi                   ; idx_key = 0
@@ksa_loop:
    movzx edx, rc4_S[eax]
    add  ebx, edx
    movzx edx, byte ptr [esi + edi]
    add  ebx, edx
    and  ebx, 0FFh

    ; swap(S[i], S[j])
    mov  dl, rc4_S[eax]
    mov  dh, rc4_S[ebx]
    mov  rc4_S[eax], dh
    mov  rc4_S[ebx], dl

    inc  edi
    cmp  edi, ecx
    jb   @@next_i
    xor  edi, edi
@@next_i:
    inc  eax
    cmp  eax, 256
    jb   @@ksa_loop

    mov  rc4_i, 0
    mov  rc4_j, 0

    pop  edi
    pop  edx
    pop  ebx
    ret
RC4_Init endp

; -----------------------------------------------------------------------------
; RC4_Crypt : Chiffre/dechiffre ECX octets en place dans ioBuffer
; -----------------------------------------------------------------------------
RC4_Crypt proc
    test ecx, ecx
    jz   @@done

    push ebx
    push edx
    push esi
    push edi

    mov  esi, offset ioBuffer
    mov  eax, rc4_i
    mov  ebx, rc4_j

@@loop:
    inc  eax
    and  eax, 0FFh
    movzx edx, rc4_S[eax]
    add  ebx, edx
    and  ebx, 0FFh

    ; swap(S[i], S[j])
    mov  dl, rc4_S[eax]
    mov  dh, rc4_S[ebx]
    mov  rc4_S[eax], dh
    mov  rc4_S[ebx], dl

    ; k = S[(S[i] + S[j]) & 0FFh]
    movzx edx, dl
    movzx edi, dh
    add  edx, edi
    and  edx, 0FFh
    mov  dl, rc4_S[edx]
    xor  [esi], dl

    inc  esi
    dec  ecx
    jnz  @@loop

    mov  rc4_i, eax
    mov  rc4_j, ebx

    pop  edi
    pop  esi
    pop  edx
    pop  ebx
@@done:
    ret
RC4_Crypt endp

; -----------------------------------------------------------------------------
; ZeroSecretMem : Efface le mot de passe et la table RC4 en memoire
; -----------------------------------------------------------------------------
ZeroSecretMem proc
    push edi
    push ecx
    xor  eax, eax
    mov  edi, offset szPassword
    mov  ecx, 128
    rep  stosb
    mov  edi, offset keyMixBuf
    mov  ecx, 136
    rep  stosb
    mov  edi, offset rc4_S
    mov  ecx, 256
    rep  stosb
    pop  ecx
    pop  edi
    ret
ZeroSecretMem endp

; -----------------------------------------------------------------------------
; GenSalt8 : Genere 8 octets pseudo-aleatoires dans saltBuf
; -----------------------------------------------------------------------------
GenSalt8 proc
    push ebx
    call GetTickCount
    mov  ebx, eax
    db   0Fh, 31h               ; rdtsc
    xor  eax, ebx
    mov  dword ptr saltBuf, eax
    db   0Fh, 31h               ; rdtsc
    rol  edx, 7
    xor  eax, edx
    add  eax, 9E3779B9h
    mov  dword ptr [saltBuf + 4], eax
    pop  ebx
    ret
GenSalt8 endp

; -----------------------------------------------------------------------------
; SuggestDstPath : Propose <source>.ptk ou retire .ptk
; -----------------------------------------------------------------------------
SuggestDstPath proc
    mov  esi, offset szSrcPath
    mov  edi, offset szDstPath
    xor  ecx, ecx
@@cpy:
    mov  al, [esi]
    mov  [edi], al
    test al, al
    jz   @@chk_ptk
    inc  esi
    inc  edi
    inc  ecx
    jmp  @@cpy

@@chk_ptk:
    cmp  ecx, 5
    jb   @@add_ext
    cmp  byte ptr [edi - 4], '.'
    jne  @@add_ext
    mov  al, [edi - 3]
    or   al, 20h
    cmp  al, 'p'
    jne  @@add_ext
    mov  al, [edi - 2]
    or   al, 20h
    cmp  al, 't'
    jne  @@add_ext
    mov  al, [edi - 1]
    or   al, 20h
    cmp  al, 'k'
    jne  @@add_ext

    ; Retirer .ptk
    mov  byte ptr [edi - 4], 0
    jmp  @@set_dst

@@add_ext:
    mov  esi, offset szExtEnc
@@cpy_ext:
    mov  al, [esi]
    mov  [edi], al
    test al, al
    jz   @@set_dst
    inc  esi
    inc  edi
    jmp  @@cpy_ext

@@set_dst:
    push offset szDstPath
    push hEditDst
    call SetWindowTextA
@@ret:
    ret
SuggestDstPath endp

; -----------------------------------------------------------------------------
; DoBrowseSrc : Ouvre la boite de dialogue pour choisir le fichier source
; -----------------------------------------------------------------------------
DoBrowseSrc proc
    push 260
    push offset szSrcPath
    push hEditSrc
    call GetWindowTextA

    mov  ofn.ofn_lStructSize, SIZE OPENFILENAMEA
    mov  eax, hWndMain
    mov  ofn.ofn_hwndOwner, eax
    mov  eax, hInstance
    mov  ofn.ofn_hInstance, eax
    mov  ofn.ofn_lpstrFilter, offset szFilter
    mov  ofn.ofn_lpstrCustomFilter, NULL
    mov  ofn.ofn_nMaxCustFilter, 0
    mov  ofn.ofn_nFilterIndex, 1
    mov  ofn.ofn_lpstrFile, offset szSrcPath
    mov  ofn.ofn_nMaxFile, 260
    mov  ofn.ofn_lpstrFileTitle, NULL
    mov  ofn.ofn_nMaxFileTitle, 0
    mov  ofn.ofn_lpstrInitialDir, NULL
    mov  ofn.ofn_lpstrTitle, offset szTitleOpen
    mov  ofn.ofn_Flags, OFN_FILEMUSTEXIST or OFN_PATHMUSTEXIST
    mov  ofn.ofn_lpstrDefExt, NULL

    push offset ofn
    call GetOpenFileNameA
    test eax, eax
    jz   @@ret

    push offset szSrcPath
    push hEditSrc
    call SetWindowTextA

    call SuggestDstPath

@@ret:
    ret
DoBrowseSrc endp

; -----------------------------------------------------------------------------
; DoBrowseDst : Ouvre la boite de dialogue pour choisir le fichier destination
; -----------------------------------------------------------------------------
DoBrowseDst proc
    push 260
    push offset szDstPath
    push hEditDst
    call GetWindowTextA

    mov  ofn.ofn_lStructSize, SIZE OPENFILENAMEA
    mov  eax, hWndMain
    mov  ofn.ofn_hwndOwner, eax
    mov  eax, hInstance
    mov  ofn.ofn_hInstance, eax
    mov  ofn.ofn_lpstrFilter, offset szFilter
    mov  ofn.ofn_lpstrCustomFilter, NULL
    mov  ofn.ofn_nMaxCustFilter, 0
    mov  ofn.ofn_nFilterIndex, 1
    mov  ofn.ofn_lpstrFile, offset szDstPath
    mov  ofn.ofn_nMaxFile, 260
    mov  ofn.ofn_lpstrFileTitle, NULL
    mov  ofn.ofn_nMaxFileTitle, 0
    mov  ofn.ofn_lpstrInitialDir, NULL
    mov  ofn.ofn_lpstrTitle, offset szTitleSave
    mov  ofn.ofn_Flags, OFN_PATHMUSTEXIST or OFN_OVERWRITEPROMPT
    mov  ofn.ofn_lpstrDefExt, NULL

    push offset ofn
    call GetSaveFileNameA
    test eax, eax
    jz   @@ret

    push offset szDstPath
    push hEditDst
    call SetWindowTextA

@@ret:
    ret
DoBrowseDst endp

; -----------------------------------------------------------------------------
; DoCryptFile : Valide les champs et chiffre/dechiffre le fichier par blocs
; -----------------------------------------------------------------------------
DoCryptFile proc
    push 260
    push offset szSrcPath
    push hEditSrc
    call GetWindowTextA
    test eax, eax
    jnz  @@chk_dst
    push offset szStatusNoSrc
    push hLblStatus
    call SetWindowTextA
    ret

@@chk_dst:
    push 260
    push offset szDstPath
    push hEditDst
    call GetWindowTextA
    test eax, eax
    jnz  @@chk_pass
    push offset szStatusNoDst
    push hLblStatus
    call SetWindowTextA
    ret

@@chk_pass:
    push 128
    push offset szPassword
    push hEditPass
    call GetWindowTextA
    test eax, eax
    jnz  @@chk_same
    push offset szStatusNoPass
    push hLblStatus
    call SetWindowTextA
    ret

@@chk_same:
    push eax                        ; sauvegarder longueur mot de passe
    push offset szDstPath
    push offset szSrcPath
    call lstrcmpiA
    test eax, eax
    pop  eax                        ; restaurer longueur mot de passe
    jnz  @@open_src
    call ZeroSecretMem
    push offset szStatusSame
    push hLblStatus
    call SetWindowTextA
    ret

@@open_src:
    mov  ebx, eax                   ; EBX = longueur mot de passe

    ; Ouvrir fichier source
    push NULL
    push FILE_ATTRIBUTE_NORMAL
    push OPEN_EXISTING
    push NULL
    push FILE_SHARE_READ
    push GENERIC_READ
    push offset szSrcPath
    call CreateFileA
    cmp  eax, INVALID_HANDLE_VALUE
    jne  @@open_dst
    call ZeroSecretMem
    push offset szStatusOpenErr
    push hLblStatus
    call SetWindowTextA
    ret

@@open_dst:
    mov  hFileIn, eax

    ; Lire jusqu'a 16 octets pour detecter "PTK2" ou "PTK1"
    push NULL
    push offset dwBytesRead
    push 16
    push offset hdrBuf
    push hFileIn
    call ReadFile
    test eax, eax
    jz   @@io_err_in

    cmp  dwBytesRead, 16
    jb   @@chk_ptk1
    cmp  dword ptr hdrBuf, 324B5450h ; "PTK2"
    jne  @@chk_ptk1

    ; --- Mode Dechiffrement PTK2 (avec sel 8 octets) ---
    mov  esi, offset szPassword
    mov  edi, offset keyMixBuf
    mov  ecx, ebx
    rep  movsb
    mov  esi, offset hdrBuf + 4
    mov  ecx, 8
    rep  movsb
    mov  ecx, ebx
    add  ecx, 8
    mov  esi, offset keyMixBuf
    call RC4_Init

    mov  eax, dword ptr [hdrBuf + 12]
    mov  dword ptr ioBuffer, eax
    mov  ecx, 4
    call RC4_Crypt
    cmp  dword ptr ioBuffer, 59414B4Fh ; "OKAY"
    je   @@create_out_dec

@@bad_pass:
    push hFileIn
    call CloseHandle
    call ZeroSecretMem
    push offset szStatusBadPass
    push hLblStatus
    call SetWindowTextA
    ret

@@chk_ptk1:
    cmp  dwBytesRead, 8
    jb   @@encrypt_mode
    cmp  dword ptr hdrBuf, 314B5450h ; "PTK1"
    jne  @@encrypt_mode

    ; --- Mode Dechiffrement PTK1 (sans sel, compatibilite) ---
    mov  ecx, ebx
    mov  esi, offset szPassword
    call RC4_Init

    mov  eax, dword ptr [hdrBuf + 4]
    mov  dword ptr ioBuffer, eax
    mov  ecx, 4
    call RC4_Crypt
    cmp  dword ptr ioBuffer, 59414B4Fh ; "OKAY"
    jne  @@bad_pass

    ; Si on avait lu > 8 octets, les dechiffrer apres ouverture
    jmp  @@create_out_dec

@@create_out_dec:
    push NULL
    push FILE_ATTRIBUTE_NORMAL
    push CREATE_ALWAYS
    push NULL
    push 0
    push GENERIC_WRITE
    push offset szDstPath
    call CreateFileA
    cmp  eax, INVALID_HANDLE_VALUE
    je   @@save_err
    mov  hFileOut, eax

    ; Si PTK1 et dwBytesRead > 8, ecrire le reste de hdrBuf[8..dwBytesRead]
    cmp  dword ptr hdrBuf, 314B5450h
    jne  @@read_next
    mov  ecx, dwBytesRead
    sub  ecx, 8
    jbe  @@read_next
    push ecx
    mov  esi, offset hdrBuf + 8
    mov  edi, offset ioBuffer
    rep  movsb
    pop  ecx
    push ecx
    call RC4_Crypt
    pop  ecx
    push NULL
    push offset dwBytesWritten
    push ecx
    push offset ioBuffer
    push hFileOut
    call WriteFile
    test eax, eax
    jz   @@io_err
    jmp  @@read_next

@@encrypt_mode:
    push NULL
    push FILE_ATTRIBUTE_NORMAL
    push CREATE_ALWAYS
    push NULL
    push 0
    push GENERIC_WRITE
    push offset szDstPath
    call CreateFileA
    cmp  eax, INVALID_HANDLE_VALUE
    jne  @@write_hdr

@@save_err:
    push hFileIn
    call CloseHandle
    call ZeroSecretMem
    push offset szStatusSaveErr
    push hLblStatus
    call SetWindowTextA
    ret

@@write_hdr:
    mov  hFileOut, eax

    ; Generer sel 8 octets et initialiser RC4(password + salt)
    call GenSalt8
    mov  esi, offset szPassword
    mov  edi, offset keyMixBuf
    mov  ecx, ebx
    rep  movsb
    mov  esi, offset saltBuf
    mov  ecx, 8
    rep  movsb
    mov  ecx, ebx
    add  ecx, 8
    mov  esi, offset keyMixBuf
    call RC4_Init

    ; Ecrire "PTK2" (4) + salt (8) + "OKAY" chiffre (4)
    mov  dword ptr ioBuffer, 324B5450h
    mov  eax, dword ptr saltBuf
    mov  dword ptr [ioBuffer + 4], eax
    mov  eax, dword ptr [saltBuf + 4]
    mov  dword ptr [ioBuffer + 8], eax
    push NULL
    push offset dwBytesWritten
    push 12
    push offset ioBuffer
    push hFileOut
    call WriteFile
    test eax, eax
    jz   @@io_err

    mov  dword ptr ioBuffer, 59414B4Fh
    mov  ecx, 4
    call RC4_Crypt
    push NULL
    push offset dwBytesWritten
    push 4
    push offset ioBuffer
    push hFileOut
    call WriteFile
    test eax, eax
    jz   @@io_err

    ; Chiffrer les premiers octets deja lus (0..16)
    mov  ecx, dwBytesRead
    test ecx, ecx
    jz   @@read_next
    push ecx
    mov  esi, offset hdrBuf
    mov  edi, offset ioBuffer
    rep  movsb
    pop  ecx
    call RC4_Crypt

    push NULL
    push offset dwBytesWritten
    push dwBytesRead
    push offset ioBuffer
    push hFileOut
    call WriteFile
    test eax, eax
    jz   @@io_err
    jmp  @@read_next

@@io_err_in:
    push hFileIn
    call CloseHandle
    push offset szStatusIoErr
    push hLblStatus
    call SetWindowTextA
    ret

@@copy_loop:
    mov  hFileOut, eax

@@read_next:
    push NULL
    push offset dwBytesRead
    push 4096
    push offset ioBuffer
    push hFileIn
    call ReadFile
    test eax, eax
    jz   @@io_err

    mov  ecx, dwBytesRead
    test ecx, ecx
    jz   @@done_ok

    call RC4_Crypt

    push NULL
    push offset dwBytesWritten
    push dwBytesRead
    push offset ioBuffer
    push hFileOut
    call WriteFile
    test eax, eax
    jz   @@io_err

    mov  eax, dwBytesWritten
    cmp  eax, dwBytesRead
    jne  @@io_err
    jmp  @@read_next

@@done_ok:
    push hFileOut
    call CloseHandle
    push hFileIn
    call CloseHandle

    push 0
    push 0
    push BM_GETCHECK
    push hChkDelete
    call SendMessageA
    cmp  eax, BST_CHECKED
    jne  @@skip_del
    push offset szSrcPath
    call DeleteFileA
@@skip_del:
    call ZeroSecretMem
    push offset szStatusOk
    push hLblStatus
    call SetWindowTextA
    ret

@@io_err:
    push hFileOut
    call CloseHandle
    push hFileIn
    call CloseHandle
    call ZeroSecretMem
    push offset szStatusIoErr
    push hLblStatus
    call SetWindowTextA
    ret
DoCryptFile endp

; -----------------------------------------------------------------------------
; WndProc : Procedure de fenetre principale
; -----------------------------------------------------------------------------
WndProc proc hwnd:DWORD, uMsg:DWORD, wParam:DWORD, lParam:DWORD
    push ebx
    push esi
    push edi

    mov  eax, uMsg
    cmp  eax, WM_CREATE
    je   @@on_create
    cmp  eax, WM_COMMAND
    je   @@on_command
    cmp  eax, WM_CTLCOLORBTN
    je   @@on_ctlcolorstatic
    cmp  eax, WM_CTLCOLORSTATIC
    je   @@on_ctlcolorstatic
    cmp  eax, WM_DROPFILES
    je   @@on_dropfiles
    cmp  eax, WM_CLOSE
    je   @@on_close
    cmp  eax, WM_DESTROY
    je   @@on_destroy

    push lParam
    push wParam
    push uMsg
    push hwnd
    call DefWindowProcA
    jmp  @@exit

@@on_create:
    push DEFAULT_GUI_FONT
    call GetStockObject
    mov  hFont, eax

    ; --- Fichier source ---
    push NULL
    push hInstance
    push 0
    push hwnd
    push 20
    push 120
    push 20
    push 16
    push WS_CHILD or WS_VISIBLE or SS_LEFT
    push offset szLblSrc
    push offset szStaticClass
    push 0
    call CreateWindowExA
    push eax
    call SetCtrlFont

    push NULL
    push hInstance
    push ID_EDIT_SRC
    push hwnd
    push 24
    push 272
    push 16
    push 140
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or WS_BORDER or ES_LEFT or ES_AUTOHSCROLL
    push offset szEmpty
    push offset szEditClass
    push WS_EX_CLIENTEDGE
    call CreateWindowExA
    mov  hEditSrc, eax
    push eax
    call SetCtrlFont
    push 0
    push 259
    push EM_SETLIMITTEXT
    push hEditSrc
    call SendMessageA

    push NULL
    push hInstance
    push ID_BTN_BROWSE_SRC
    push hwnd
    push 24
    push 36
    push 16
    push 420
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or BS_PUSHBUTTON
    push offset szBtnBrowse
    push offset szButtonClass
    push 0
    call CreateWindowExA
    push eax
    call SetCtrlFont

    ; --- Fichier destination ---
    push NULL
    push hInstance
    push 0
    push hwnd
    push 20
    push 120
    push 60
    push 16
    push WS_CHILD or WS_VISIBLE or SS_LEFT
    push offset szLblDst
    push offset szStaticClass
    push 0
    call CreateWindowExA
    push eax
    call SetCtrlFont

    push NULL
    push hInstance
    push ID_EDIT_DST
    push hwnd
    push 24
    push 272
    push 56
    push 140
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or WS_BORDER or ES_LEFT or ES_AUTOHSCROLL
    push offset szEmpty
    push offset szEditClass
    push WS_EX_CLIENTEDGE
    call CreateWindowExA
    mov  hEditDst, eax
    push eax
    call SetCtrlFont
    push 0
    push 259
    push EM_SETLIMITTEXT
    push hEditDst
    call SendMessageA

    push NULL
    push hInstance
    push ID_BTN_BROWSE_DST
    push hwnd
    push 24
    push 36
    push 56
    push 420
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or BS_PUSHBUTTON
    push offset szBtnBrowse
    push offset szButtonClass
    push 0
    call CreateWindowExA
    push eax
    call SetCtrlFont

    ; --- Mot de passe ---
    push NULL
    push hInstance
    push 0
    push hwnd
    push 20
    push 120
    push 100
    push 16
    push WS_CHILD or WS_VISIBLE or SS_LEFT
    push offset szLblPass
    push offset szStaticClass
    push 0
    call CreateWindowExA
    push eax
    call SetCtrlFont

    push NULL
    push hInstance
    push ID_EDIT_PASS
    push hwnd
    push 24
    push 316
    push 96
    push 140
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or WS_BORDER or ES_LEFT or ES_AUTOHSCROLL or ES_PASSWORD
    push offset szEmpty
    push offset szEditClass
    push WS_EX_CLIENTEDGE
    call CreateWindowExA
    mov  hEditPass, eax
    push eax
    call SetCtrlFont
    push 0
    push 127
    push EM_SETLIMITTEXT
    push hEditPass
    call SendMessageA

    ; --- Case a cocher Afficher mot de passe ---
    push NULL
    push hInstance
    push ID_CHK_SHOWPASS
    push hwnd
    push 20
    push 316
    push 126
    push 140
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or BS_AUTOCHECKBOX
    push offset szChkShowPass
    push offset szButtonClass
    push 0
    call CreateWindowExA
    mov  hChkShowPass, eax
    push eax
    call SetCtrlFont

    ; --- Case a cocher Effacer source ---
    push NULL
    push hInstance
    push ID_CHK_DELETE
    push hwnd
    push 20
    push 316
    push 150
    push 140
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or BS_AUTOCHECKBOX
    push offset szChkDelete
    push offset szButtonClass
    push 0
    call CreateWindowExA
    mov  hChkDelete, eax
    push eax
    call SetCtrlFont

    ; --- Bouton Chiffrer / Dechiffrer ---
    push NULL
    push hInstance
    push ID_BTN_CRYPT
    push hwnd
    push 28
    push 160
    push 184
    push 96
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or BS_DEFPUSHBUTTON
    push offset szBtnCrypt
    push offset szButtonClass
    push 0
    call CreateWindowExA
    push eax
    call SetCtrlFont

    ; --- Bouton Quitter ---
    push NULL
    push hInstance
    push ID_BTN_QUIT
    push hwnd
    push 28
    push 100
    push 184
    push 276
    push WS_CHILD or WS_VISIBLE or WS_TABSTOP or BS_PUSHBUTTON
    push offset szBtnQuit
    push offset szButtonClass
    push 0
    call CreateWindowExA
    push eax
    call SetCtrlFont

    ; --- Label Statut ---
    push NULL
    push hInstance
    push ID_LABEL_STATUS
    push hwnd
    push 20
    push 336
    push 230
    push 16
    push WS_CHILD or WS_VISIBLE or SS_LEFT
    push offset szStatusReady
    push offset szStaticClass
    push 0
    call CreateWindowExA
    mov  hLblStatus, eax
    push eax
    call SetCtrlFont

    ; --- Label Copyright ---
    push NULL
    push hInstance
    push 0
    push hwnd
    push 20
    push 100
    push 230
    push 356
    push WS_CHILD or WS_VISIBLE or SS_RIGHT
    push offset szCopyright
    push offset szStaticClass
    push 0
    call CreateWindowExA
    push eax
    call SetCtrlFont

    push 1
    push hwnd
    call DragAcceptFiles

    ; Verifier si un fichier a ete passe en argument (glisser sur l'exe)
    call GetCommandLineA
    mov  esi, eax
    cmp  byte ptr [esi], '"'
    jne  @@cmd_noquote
    inc  esi
@@cmd_skipq:
    mov  al, [esi]
    test al, al
    jz   @@cmd_none
    inc  esi
    cmp  al, '"'
    jne  @@cmd_skipq
    jmp  @@cmd_ws
@@cmd_noquote:
    mov  al, [esi]
    test al, al
    jz   @@cmd_none
    cmp  al, ' '
    je   @@cmd_ws
    inc  esi
    jmp  @@cmd_noquote
@@cmd_ws:
    mov  al, [esi]
    test al, al
    jz   @@cmd_none
    cmp  al, ' '
    jne  @@cmd_arg
    inc  esi
    jmp  @@cmd_ws
@@cmd_arg:
    mov  edi, offset szSrcPath
    cmp  byte ptr [esi], '"'
    jne  @@cmd_cpy
    inc  esi
@@cmd_cpy:
    mov  al, [esi]
    test al, al
    jz   @@cmd_end
    cmp  al, '"'
    je   @@cmd_end
    mov  [edi], al
    inc  esi
    inc  edi
    jmp  @@cmd_cpy
@@cmd_end:
    mov  byte ptr [edi], 0
    push offset szSrcPath
    push hEditSrc
    call SetWindowTextA
    call SuggestDstPath
    push hEditPass
    call SetFocus
    xor  eax, eax
    jmp  @@exit

@@cmd_none:
    push hEditSrc
    call SetFocus

    xor  eax, eax
    jmp  @@exit

@@on_command:
    mov  eax, wParam
    movzx ecx, ax

    cmp  ecx, ID_BTN_BROWSE_SRC
    je   @@cmd_browse_src
    cmp  ecx, ID_BTN_BROWSE_DST
    je   @@cmd_browse_dst
    cmp  ecx, ID_CHK_SHOWPASS
    je   @@cmd_showpass
    cmp  ecx, ID_BTN_CRYPT
    je   @@cmd_crypt
    cmp  ecx, 1                     ; IDOK (touche Entree)
    je   @@cmd_crypt
    cmp  ecx, ID_BTN_QUIT
    je   @@on_close
    xor  eax, eax
    jmp  @@exit

@@cmd_browse_src:
    call DoBrowseSrc
    xor  eax, eax
    jmp  @@exit

@@cmd_browse_dst:
    call DoBrowseDst
    xor  eax, eax
    jmp  @@exit

@@cmd_showpass:
    push 0
    push 0
    push BM_GETCHECK
    push hChkShowPass
    call SendMessageA
    cmp  eax, BST_CHECKED
    je   @@show_plain
    push 0
    push '*'
    jmp  @@set_pwchar
@@show_plain:
    push 0
    push 0
@@set_pwchar:
    push EM_SETPASSWORDCHAR
    push hEditPass
    call SendMessageA
    push 1
    push NULL
    push hEditPass
    call InvalidateRect
    xor  eax, eax
    jmp  @@exit

@@cmd_crypt:
    call DoCryptFile
    xor  eax, eax
    jmp  @@exit

@@on_ctlcolorstatic:
    push COLOR_BTNFACE
    call GetSysColor
    push eax
    push wParam
    call SetBkColor
    push COLOR_BTNFACE
    call GetSysColorBrush
    jmp  @@exit

@@on_dropfiles:
    push 260
    push offset szSrcPath
    push 0
    push wParam
    call DragQueryFileA

    push wParam
    call DragFinish

    push offset szSrcPath
    push hEditSrc
    call SetWindowTextA

    call SuggestDstPath

@@drop_focus:
    push hEditPass
    call SetFocus
    xor  eax, eax
    jmp  @@exit

@@on_close:
    push hwnd
    call DestroyWindow
    xor  eax, eax
    jmp  @@exit

@@on_destroy:
    push 0
    call PostQuitMessage
    xor  eax, eax

@@exit:
    pop  edi
    pop  esi
    pop  ebx
    ret
WndProc endp

end start
