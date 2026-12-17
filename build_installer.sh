#!/usr/bin/env bash
# Build the one-file installer for the current OS. Needs: python3, pip, (Linux) python3-tk.
set -e
python3 -m pip install --upgrade pyinstaller
pyinstaller --noconfirm VolvoV8-ECU-Toolkit.spec
echo "Built: dist/VolvoV8-ECU-Toolkit*  (one file)"
