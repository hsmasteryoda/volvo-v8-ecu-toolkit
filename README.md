# Volvo V8 (B8444S / Denso SH7058) ECU Toolkit

A free, open **diagnostics + tune editor + wiring reference** for the Volvo 4.4 V8 (B8444S, Yamaha-built, 60° bank) and its Denso SH7058 ECU — built to make the **V8-into-anything engine swap** possible without a standalone ECU. Keep the factory 4-cam CVVT tune, read live data, edit maps, and rewire the engine harness from an interactive pinout.

> Reverse-engineered from a bench ECU + a known-good factory flash. Shared so the next person doing this swap doesn't start from zero.

![The tune editor showing a 16x16 fuel/VE map from the factory flash as a colour-coded heat-map grid](docs/screenshot.png)

*The tune editor — a 16×16 fuel/VE map read live from the factory flash, one of **639** editable maps/tables. Pick a map from the list, edit cells on the heat-map grid, and save checksum-corrected.*

## What it does

| Tab | What you get |
|---|---|
| **CAN** | Bench/vehicle diagnostics over SocketCAN: session, security unlock (seed/key), read DIDs (414 live signals), read DTCs, ReadMemory (0x23), actuator tests (0x2F), run routines (0x31). |
| **Tune editor** | Loads a factory `.bin`, finds **600+ maps/tables** (fuel/VE, ignition, lambda, cam-phase, warmup, dwell, idle, …), edits cells with a heat-map grid, and saves **checksum-corrected** (Denso 16-block). |
| **Parameters** | Named editable scalars — e.g. cooling-fan kick-ON / kick-OFF temp — from `params_registry.json`. |
| **Wiring** | Interactive engine-harness pinout: click an ECU pin → where it goes, wire colour, next junction, destination. For rewiring into a swap chassis. |
| **Calculators** | Swap helpers: radiator sizing, MPG estimate, lean-cruise, injector/fuel, wire-gauge/fuse, octane/boost, and more. |
| **Datalog** | Stream live channels (RPM, MAP, MAF, ECT, IAT, TPS, spark, trims, battery, cmd-AFR) to a timestamped CSV. |

## Install

Download the one-file build for your OS from the [**Releases**](../../releases) page (or from any CI run's artifacts):

- **Windows** — `VolvoV8-ECU-Toolkit.exe` (double-click)
- **Linux** — `VolvoV8-ECU-Toolkit-linux-x86_64` (`chmod +x`, then run)
- **macOS** — `VolvoV8-ECU-Toolkit-macos.zip` (unzip → `VolvoV8-ECU-Toolkit.app`; right-click → Open the first time)

### Run from source

No third-party runtime dependencies — Python 3.9+ standard library + `tkinter`.

```bash
# Debian/Ubuntu: sudo apt install python3-tk
python3 volvo_ecu_gui.py
```

## Hardware you need

- A **CAN interface** the OS sees as SocketCAN (`can0`) for live diagnostics — e.g. a USB-CAN adapter (`slcan`/`gs_usb`) or an SPI MCP2515. Bring it up at **500 kbit/s**:
  ```bash
  sudo ip link set can0 type can bitrate 500000 && sudo ip link set up can0
  ```
- **Flashing** the ECU (writing a tune or immobiliser change) is **boot-mode only** — it is *not* done over the running-app CAN bus and *not* by this tool. Use a boot-mode flasher (K-TAG / FoxFlash class) on the SH7058. This toolkit reads, decodes, edits and checksum-corrects the `.bin`; a boot-mode tool writes it back.

## About the maps

The tune editor exposes maps found two ways: a live descriptor scan of the loaded bin, plus a bundled catalog of the firmware's second descriptor format (`data/`), decoded from fixed addresses and **gated on axis monotonicity** so a different calibration self-filters. Functional labels are **heuristic** — derived from axis-breakpoint ranges and value ranges, with a confidence. **Verify a map on the bench or by code-trace before trusting a label for a tune change.** Labels ending `(role?)` mean "axis known, exact role not proven."

## Safety & legal

This is a tool for **off-road / educational / research use and your own vehicle.** Editing an engine ECU can affect emissions compliance and drivability; modifying emissions controls on a road vehicle may be illegal in your jurisdiction. A bad flash can brick an ECU or damage an engine. **No warranty — you assume all risk.** Nothing here is affiliated with or endorsed by Volvo, Yamaha or Denso; names are used only to identify the hardware.

## License

**GPLv3** — see [LICENSE](LICENSE). Forks and derivatives must stay open-source.
