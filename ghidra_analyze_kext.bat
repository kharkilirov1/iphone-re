@echo off
set JAVA_HOME=C:\Users\Kharki\Desktop\sequoia_re\jdk_install\jdk-21.0.11+10
set PATH=%JAVA_HOME%\bin;%PATH%
set GHIDRA=C:\Users\Kharki\Desktop\sequoia_re\ghidra_install\ghidra_12.1.2_PUBLIC\support\analyzeHeadless.bat
call %GHIDRA% C:\Users\Kharki\Desktop\iphone_re\ghidra_kexts Kexts -import %1 -analysisTimeoutPerFile 240 -log C:\Users\Kharki\Desktop\iphone_re\kext_import_log.txt
