"""Точка входу портативного пакета: Sysmon.exe → runtime\\pythonw.exe app\\launcher.py"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
if sys.platform == "win32":
    runtime = os.path.dirname(os.path.abspath(sys.executable))
    for d in (os.path.join(runtime, "Library", "bin"), os.path.join(runtime, "DLLs"), runtime):
        if os.path.isdir(d): os.add_dll_directory(d)
    sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)
import app
sys.exit(app.main())
