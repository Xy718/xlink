!macro NSIS_HOOK_PREINSTALL
  ;覆盖安装或升级前先静默停止XlinkDaemon后台任务与活跃进程，释放exe及wintun.dll文件锁
  nsExec::ExecToLog 'schtasks.exe /End /TN "XlinkDaemon"'
  nsExec::ExecToLog 'taskkill.exe /F /IM xlink-gui.exe'
  nsExec::ExecToLog 'taskkill.exe /F /IM xlink.exe'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ;卸载前停止守护与面板进程，移除XlinkDaemon开机计划任务并清理在线热更新残留备份
  nsExec::ExecToLog 'schtasks.exe /End /TN "XlinkDaemon"'
  nsExec::ExecToLog 'schtasks.exe /Delete /TN "XlinkDaemon" /F'
  nsExec::ExecToLog 'taskkill.exe /F /IM xlink-gui.exe'
  nsExec::ExecToLog 'taskkill.exe /F /IM xlink.exe'
  Delete "$INSTDIR\*.exe.old*"
  Delete "$INSTDIR\*.dll.old*"
  RMDir /r "$INSTDIR\_update_stage"
!macroend
