!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\Classes\wpmmcc" "" "URL:wpmmcc-dev Protocol"
  WriteRegStr HKCU "Software\Classes\wpmmcc" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\wpmmcc\DefaultIcon" "" "$INSTDIR\${MAINBINARYNAME}.exe,0"
  WriteRegStr HKCU "Software\Classes\wpmmcc\shell\open\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'

  WriteRegStr HKCU "Software\Classes\wpmmcc-dev" "" "URL:wpmmcc-dev Protocol"
  WriteRegStr HKCU "Software\Classes\wpmmcc-dev" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\wpmmcc-dev\DefaultIcon" "" "$INSTDIR\${MAINBINARYNAME}.exe,0"
  WriteRegStr HKCU "Software\Classes\wpmmcc-dev\shell\open\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DeleteRegKey HKCU "Software\Classes\wpmmcc"
  DeleteRegKey HKCU "Software\Classes\wpmmcc-dev"
!macroend
