; INNERNET desktop app for Windows: installs for this user only (no admin), adds Start menu and
; desktop shortcuts, and an uninstaller. Built by provider/pack/build.sh with makensis.
Unicode true
!define NAME "INNERNET"
!ifndef VERSION
  !define VERSION "0.0.0"
!endif
Name "${NAME}"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\INNERNET"
RequestExecutionLevel user
SetCompressor /SOLID lzma
Icon "icon.ico"
UninstallIcon "icon.ico"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "INNERNET"
VIAddVersionKey "FileDescription" "INNERNET machine app"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Apache License 2.0"

Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section "Install"
  SetOutPath "$INSTDIR"
  File /oname=innernet-app.exe "${EXE}"
  File "icon.ico"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateDirectory "$SMPROGRAMS\INNERNET"
  CreateShortcut "$SMPROGRAMS\INNERNET\INNERNET.lnk" "$INSTDIR\innernet-app.exe" "" "$INSTDIR\icon.ico"
  CreateShortcut "$SMPROGRAMS\INNERNET\Uninstall INNERNET.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\INNERNET.lnk" "$INSTDIR\innernet-app.exe" "" "$INSTDIR\icon.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\INNERNET" "DisplayName" "INNERNET"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\INNERNET" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\INNERNET" "Publisher" "INNERNET"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\INNERNET" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\INNERNET" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\INNERNET" "NoModify" 1
  IfSilent +2
  Exec '"$INSTDIR\innernet-app.exe"'
SectionEnd

Section "Uninstall"
  ; Stop the background service first; the machine key in %USERPROFILE%\.innernet stays, so a
  ; reinstall is the same machine. innernet-app uninstall (in a terminal) removes everything.
  ExecWait '"$INSTDIR\innernet-app.exe" service uninstall'
  Delete "$INSTDIR\innernet-app.exe"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\INNERNET\INNERNET.lnk"
  Delete "$SMPROGRAMS\INNERNET\Uninstall INNERNET.lnk"
  RMDir "$SMPROGRAMS\INNERNET"
  Delete "$DESKTOP\INNERNET.lnk"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\INNERNET"
SectionEnd
