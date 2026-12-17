# -*- mode: python ; coding: utf-8 -*-
# PyInstaller 6.x spec.  Build:  pyinstaller VolvoV8-ECU-Toolkit.spec
#   Linux / Windows -> one portable single-file binary (.exe on Windows)
#   macOS           -> a proper one-dir .app bundle (one-file .app is deprecated
#                      and clashes with Gatekeeper, so we use one-dir there)
import sys
IS_MAC = sys.platform == 'darwin'

a = Analysis(
    ['volvo_ecu_gui.py'],
    pathex=[],
    binaries=[],
    datas=[('data', 'data'), ('wiring', 'wiring'), ('params_registry.json', '.')],
    hiddenimports=['swap_calcs'],
    hookspath=[], hooksconfig={}, runtime_hooks=[], excludes=[], noarchive=False,
)
pyz = PYZ(a.pure)

if IS_MAC:
    exe = EXE(
        pyz, a.scripts, [], exclude_binaries=True,
        name='VolvoV8-ECU-Toolkit',
        debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
        console=False, disable_windowed_traceback=False, argv_emulation=False,
        target_arch=None, codesign_identity=None, entitlements_file=None,
    )
    coll = COLLECT(
        exe, a.binaries, a.datas, strip=False, upx=False, upx_exclude=[],
        name='VolvoV8-ECU-Toolkit',
    )
    app = BUNDLE(
        coll,
        name='VolvoV8-ECU-Toolkit.app',
        icon=None,
        bundle_identifier='com.hsmasteryoda.volvov8ecutoolkit',
    )
else:
    exe = EXE(
        pyz, a.scripts, a.binaries, a.datas, [],
        name='VolvoV8-ECU-Toolkit',
        debug=False, bootloader_ignore_signals=False, strip=False, upx=False,
        runtime_tmpdir=None, console=False, windowed=True,
        disable_windowed_traceback=False, argv_emulation=False,
        target_arch=None, codesign_identity=None, entitlements_file=None,
        icon=None,
    )
