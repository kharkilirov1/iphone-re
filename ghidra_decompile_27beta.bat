@echo off
REM Decompile necp targets from iOS 27 beta kernelcache (after import + auto-analysis).
set JAVA_HOME=C:\Users\Kharki\Desktop\sequoia_re\jdk_install\jdk-21.0.11+10
set PATH=%JAVA_HOME%\bin;%PATH%
set GHIDRA=C:\Users\Kharki\Desktop\sequoia_re\ghidra_install\ghidra_12.1.2_PUBLIC\support\analyzeHeadless.bat
call %GHIDRA% C:\Users\Kharki\Desktop\iphone_re\ghidra_proj iPhone27beta -process kernelcache.macho -noanalysis -scriptPath C:\Users\Kharki\Desktop\iphone_re\ghidra_scripts -postScript DecompileTargets27beta.java -log C:\Users\Kharki\Desktop\iphone_re\decomp_log_27beta.txt
