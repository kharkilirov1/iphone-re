@echo off
set JAVA_HOME=C:\Users\Kharki\Desktop\sequoia_re\jdk_install\jdk-21.0.11+10
set PATH=%JAVA_HOME%\bin;%PATH%
set GHIDRA=C:\Users\Kharki\Desktop\sequoia_re\ghidra_install\ghidra_12.1.2_PUBLIC\support\analyzeHeadless.bat
call %GHIDRA% C:\Users\Kharki\Desktop\iphone_re\ghidra_proj iPhone2652 -import C:\Users\Kharki\Desktop\iphone_re\kernelcache.macho -noanalysis -log C:\Users\Kharki\Desktop\iphone_re\import_log.txt
