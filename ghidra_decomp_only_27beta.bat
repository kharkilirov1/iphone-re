@echo off
REM Step 2: DECOMPILE targeted necp functions (noanalysis; script disassembles
REM only the target addresses + their callees on demand). Fast and bounded.
set JAVA_HOME=C:\Users\Kharki\Desktop\sequoia_re\jdk_install\jdk-21.0.11+10
set PATH=%JAVA_HOME%\bin;%PATH%
set GHIDRA=C:\Users\Kharki\Desktop\sequoia_re\ghidra_install\ghidra_12.1.2_PUBLIC\support\analyzeHeadless.bat
call %GHIDRA% C:\Users\Kharki\Desktop\iphone_re\ghidra_proj iPhone27beta ^
    -process kernelcache.macho -noanalysis ^
    -scriptPath C:\Users\Kharki\Desktop\iphone_re\ghidra_scripts ^
    -postScript DecompileTargets27beta.java ^
    -log C:\Users\Kharki\Desktop\iphone_re\ghidra_decomp_only_27beta.log
