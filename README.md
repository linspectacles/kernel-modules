# Kernel Modules

**Expose. Explore. Explain.**

Kernel Modules is a read-only inspector for loaded Linux kernel modules, combining the runtime module list with static `modinfo` metadata, sysfs runtime state, taint context and selected-module symbol lookup.

Current release: **1.0.7**

Repository: <https://github.com/linspectacles/kernel-modules>

<p align="center">
  <a href="https://github.com/brunonlinespace/brunonlinespace/blob/main/linspectacles/kernel-modules.png">
    <img
      src="https://raw.githubusercontent.com/brunonlinespace/brunonlinespace/main/linspectacles/kernel-modules.png"
      alt="Kernel Modules screenshot"
      width="900"
    >
  </a>
</p>

## What Kernel Modules is

Kernel Modules answers a focused question: **which modules are loaded, what metadata and relationships do they report, and what runtime state is exposed for the selected module?**

The applet reports information available from its documented Linux sources. Data that is unavailable, restricted, or not reported by those sources remains explicitly unavailable rather than being inferred.

## Highlights

- Loaded-module inventory from `/proc/modules` including reported size, use count, state and **Used By** relationships.
- Static module metadata, aliases, declared dependencies and module file information from `modinfo`.
- Runtime refcount, parameters, holders and module taint markers from `/sys/module/<module>/...`.
- Selected-module **Symbols...** lookup through `/proc/kallsyms`.
- Global kernel taint value from `/proc/sys/kernel/tainted` shown as running-kernel context rather than falsely attributed to one module.
- Search/category filtering and persistent Metadata Details presentation.

## Data sources and acquisition

- `/proc/modules`.
- `modinfo`.
- `/sys/module/<module>/...`.
- `/proc/kallsyms` for explicit selected-module symbol lookup.
- `/proc/sys/kernel/tainted`.

The applet uses those sources according to the acquisition paths implemented in this release. Optional tools or privileged helpers only affect the views/actions that explicitly use them; they are not treated as silent substitutes for unrelated sources.

## Interface

Kernel Modules follows the LinSpectacles inventory + **Metadata Details** pattern where applicable: an acquired inventory remains separate from the details for the selected record, and search/filter controls operate on the data the applet has actually collected.

The applet's **Options** surface provides the presentation/source/about controls implemented by this release, together with export controls where present in the source. Applet-specific actions remain explicit rather than being folded into background collection.

## Read-only and scope boundaries

Kernel Modules inventories loaded runtime modules, not every component built into the kernel. It does not load/unload modules, write module parameters or change module state. Declared `modinfo` dependencies and current sysfs holder relationships are reported separately.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details | `F3` |
| Toggle Horizontal / Vertical details | `Ctrl+L` |
| Refresh | `Shift+F5` |
| Symbols | `F4` |
| Options | `Ctrl+/` |

## Running from source

The supplied source is directly runnable on Linux. The Python-side requirements are:

- Python 3.
- PyQt6 for the graphical interface.

Create a local virtual environment if you do not already have the required Python packages in the environment you want to use:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_kernel_modules/standalone.py
```

Linux commands, procfs/sysfs interfaces, system services, or optional helpers mentioned in **Data sources and acquisition** are applet-specific runtime inputs. Data that is unavailable, restricted, or not reported by those sources remains explicitly unavailable rather than being inferred.

No RPM installation instructions are included in this README.

## LinSpectacles Hub

This applet can run independently, but it can also be installed and used inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**.

LinSpectacles Hub is the optional workbench for the LinSpectacles applet family. It provides shared applet discovery, navigation and management while each inspector remains independently runnable.

To install a portable or user applet through the Hub, open **Configuration... → Applets** and add the applet ZIP. Once discovered, the applet can be enabled and opened from the Hub navigation.

System-installed applets are discovered by the Hub from its system applet store and remain managed by the system package manager.

## Source layout and LinSpectacles integration

The applet source is contained in:

```text
linspectacles_kernel_modules/
├── __init__.py
├── applet.json
├── standalone.py
├── README.md
├── LICENSE
└── kernel_modules/
    ├── __init__.py
    ├── applet.py
    ├── _support.py
    └── icon.png
```

`applet.json` defines the applet's LinSpectacles identity and integration metadata. `standalone.py` provides direct standalone launching, while the applet entrypoint allows the same inspector to run inside LinSpectacles Hub.

## Configuration

Presentation and inspection preferences are persisted only through the settings mechanisms already implemented by the applet. Persisted UI state does not grant the applet permission to modify the inspected Linux subsystem.

## Scope

Kernel Modules is intentionally specialist. Related Linux information that belongs to another LinSpectacles subsystem remains outside this applet rather than being inferred or duplicated here.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- Repository: <https://github.com/linspectacles/kernel-modules>
- Issues: <https://github.com/linspectacles/kernel-modules/issues>

<p align="center">
  <a href="https://github.com/linspectacles/kernel-modules">
    <img
      src="kernel_modules/icon.png"
      alt="Kernel Modules"
      width="256"
    >
  </a>
</p>
