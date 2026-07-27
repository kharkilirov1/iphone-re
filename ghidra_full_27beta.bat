@echo off
REM One-shot: import + analyze + decompile necp targets from iOS 27 beta kernelcache.
REM Analysis handles arm64e PAC chained-pointer fixup automatically in Ghidra 12.1.2.
set JAVA_HOME=C:\Users\Kharki\Desktop\sequoia_re\jdk_install\jdk-21.0.11+10
set PATH=%JAVA_HOME%\bin;%PATH%
set GHIDRA=C:\Users\Kharki\Desktop\sequoia_re\ghidra_install\ghidra_12.1.2_PUBLIC\support\analyzeHeadless.bat
call %GHIDRA% C:\Users\Kharki\Desktop\iphone_re\ghidra_proj iPhone27beta ^
    -import C:\Users\Kharki\Desktop\iphone_re\ios27_beta\kernelcache.macho ^
    -analysisTimeoutPerFile 1200 ^
    -scriptPath C:\Users\Kharki\Desktop\iphone_re\ghidra_scripts ^
    -postScript DecompileTargets27beta.java ^
    -log C:\Users\Kharki\Desktop\iphone_re\ghidra_full_27beta.log
