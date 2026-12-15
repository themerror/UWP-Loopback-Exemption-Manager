# Loopback Exemption Manager

A modern Windows desktop utility for managing loopback network exemptions for Universal Windows Platform / MSIX / AppContainer applications.

This is an independent rewrite built with **WinUI 3**, **Windows App SDK**, **CsWin32** generated Win32 bindings, and **.NET Native AOT**, using only public Windows API documentation. It replaces the earlier WPF implementation with native Fluent Design UI, improved performance, and both packaged and unpackaged deployment options.

## Features

- Lists installed AppContainers with display name, container name, and working directory
- Search by app name or directory
- Filter between all, exempted, and non-exempted apps
- Toggle exemptions, select all/deselect all, save, and refresh
- Resizable columns by dragging the header splitters
- Per-row copy button copies display name, container name, working directory, and SID
- Unsaved-changes protection when closing the window
- Native Fluent Design UI with Mica backdrop, custom title bar, InfoBar notifications, and accessible controls
- Portable single-file build (~72 MB compressed) for convenient distribution
- Four publish profiles: `MSIX-Depend`, `MSIX-SelfContain`, `Unpackaged-SelfContain`, `Unpackaged-SelfContain-SingleFile`
- Windows 11 / .NET 11 Native AOT builds for MSIX and unpackaged folder distributions

## Requirements

- Windows 10 version 1809 or later (elevated packaged WinUI 3 apps require Windows 11)
- Administrator privileges to change system-wide loopback exemptions
- [.NET 11 SDK](https://dotnet.microsoft.com/)
- Visual Studio 2022 17.13+ / Visual Studio 2026, or VS Code + C# Dev Kit
- **Desktop development with C++** workload or Build Tools for Native AOT
- [WinApp CLI](https://github.com/microsoft/WinAppCli) 0.7 or later (and its VS Code extension for F5 debugging)
- **Developer Mode** enabled in Windows Settings for packaged MSIX debugging

## Using Visual Studio

1. Open `Loopback.slnx` in Visual Studio 2022 (17.13+) or Visual Studio 2026 with these workloads installed:
   - **Desktop development with C++** (required for Native AOT)
   - **.NET desktop development**
   - Enable **Developer Mode** in Windows Settings for packaged MSIX debugging.
2. In the toolbar choose configuration **Debug** and platform **x64** or **ARM64** (`Loopback.slnx` exposes both).
3. Choose the launch target:
   - `Loopback (Package)` — packaged MSIX debug with package identity.
   - `Loopback (Unpackaged)` — direct unpackaged debug.
4. Press **F5** (or **Ctrl+F5** to run without debugging). The app requests Administrator privileges because of `app.manifest`.
5. Publish from the **Publish** page / right-click project **Publish** by selecting one of the four profiles in `Loopback/Properties/PublishProfiles/` (`MSIX-Depend`, `MSIX-SelfContain`, `Unpackaged-SelfContain`, `Unpackaged-SelfContain-SingleFile`). The profiles already specify `Configuration`, `Platform`, `TargetFramework`, and `RuntimeIdentifier`. For MSIX single-project projects, the **Package and Publish** wizard can also be used. If your VS installation hides folder publish profiles for a WinUI MSIX project, run the `dotnet publish` command in the integrated terminal (see below).

## Using VS Code

1. Install the recommended extensions when prompted (`.vscode/extensions.json`):
   - **WinApp CLI** (`Microsoft-WinAppCLI.winapp`) for launch/debug, UI inspection, and packaging.
   - **C# Dev Kit** for C# editing/build integration.
2. Install the [WinApp CLI](https://github.com/microsoft/WinAppCli) and enable **Developer Mode** in Windows Settings.
3. Open the repository root folder (not `Loopback/`).
4. Build: press **Ctrl+Shift+B** to run the default `Build` task; pick `x64` or `ARM64` when prompted (defaults to `x64`).
5. Run/debug: press **F5** and choose **WinApp: Launch and Attach**, or run the `Run (packaged dev)` task from **Terminal → Run Task**.
6. Publish: **Terminal → Run Task** → choose `Publish: MSIX-Depend`, `Publish: MSIX-SelfContain`, `Publish: Unpackaged-SelfContain`, or `Publish: Unpackaged-SelfContain-SingleFile`; choose `x64` or `ARM64` when prompted.

## Build and run (CLI)

```powershell
# Build the solution
dotnet build Loopback.slnx -p:Platform=x64

# Run the packaged development build (requires Administrator / UAC)
cd Loopback
winapp run . --detach --json

# Run the Native AOT packaged build
winapp run . --aot -c Release --arch x64 --detach --json
```

## Publish profiles

All profiles default to x64; add `-p:Platform=ARM64` to publish for ARM64.

| Profile | Output | Runtime |
|---------|--------|---------|
| `MSIX-Depend` | `Loopback\AppPackages\Loopback_2.0.0.0_x64_Test\Loopback_2.0.0.0_x64.msix` (~4 MB unsigned) | MSIX, framework-dependent on Windows App Runtime 2.7, .NET Native AOT |
| `MSIX-SelfContain` | `Loopback\AppPackages\Loopback_2.0.0.0_x64_Test\Loopback_2.0.0.0_x64.msix` (~27 MB unsigned) | MSIX, self-contained Windows App SDK, .NET Native AOT |
| `Unpackaged-SelfContain` | folder under `Loopback\bin\Release\net11.0-windows10.0.26100.0\win-x64\Unpackaged-SelfContain\` | Unpackaged self-contained, .NET Native AOT |
| `Unpackaged-SelfContain-SingleFile` | single `Loopback.exe` under `...\win-x64\Unpackaged-SelfContain-SingleFile\` (~72 MB compressed) | Unpackaged self-contained, single-file CoreCLR |

```powershell
dotnet publish Loopback\Loopback.csproj -c Release -p:Platform=x64 -p:PublishProfile=MSIX-Depend
dotnet publish Loopback\Loopback.csproj -c Release -p:Platform=x64 -p:PublishProfile=MSIX-SelfContain
dotnet publish Loopback\Loopback.csproj -c Release -p:Platform=x64 -p:PublishProfile=Unpackaged-SelfContain
dotnet publish Loopback\Loopback.csproj -c Release -p:Platform=x64 -p:PublishProfile=Unpackaged-SelfContain-SingleFile

# ARM64 example
dotnet publish Loopback\Loopback.csproj -c Release -p:Platform=ARM64 -p:PublishProfile=Unpackaged-SelfContain-SingleFile
```

> **Single-file + Native AOT limitation:** .NET Native AOT does not support bundling the native Windows App SDK runtime files into a single self-extracting executable (`IncludeNativeLibrariesForSelfExtract` is not implemented for `PublishAot`). The `Unpackaged-SelfContain-SingleFile` profile therefore uses self-contained CoreCLR + compressed single-file extraction so it produces an actual single EXE. The other three profiles use Native AOT. `MSIX-Depend` requires the Windows App Runtime 2.7 to be installed on the target machine.
>
> The Native AOT profiles set `UseOptimizedPublish=false` because .NET 11's optimized AOT publish path skips the WinUI compiled XAML/PRI generation step; without it `Loopback.pri` is missing compiled resources and the app exits at startup with a XAML resource error.

### Signing an MSIX (optional)

```powershell
cd Loopback
winapp cert generate --manifest .\Package.appxmanifest

# Option 1: trust the dev certificate (admin), then install the published MSIX
winapp cert install .\devcert.pfx

# Option 2: sign the published MSIX before distribution
winapp sign .\AppPackages\Loopback_2.0.0.0_x64_Test\Loopback_2.0.0.0_x64.msix .\devcert.pfx
```

Keep generated `.pfx` files and passwords out of source control.

## How it works

The application enumerates AppContainers and reads the current loopback exemption list through the Windows Firewall Network Isolation APIs:

- `NetworkIsolationEnumAppContainers`
- `NetworkIsolationFreeAppContainers`
- `NetworkIsolationGetAppContainerConfig`
- `NetworkIsolationSetAppContainerConfig`

Saving writes the full desired exemption list back to Windows. Changes are applied only when **Save** is clicked; **Refresh** reloads the list from the operating system.

## Project structure

```text
Loopback/
  App.xaml(.cs)              WinUI application entry point
  MainWindow.xaml(.cs)       Mica window, custom title bar, window sizing
  MainPage.xaml(.cs)         App list UI, filtering, close confirmation
  Models/AppEntry.cs         Observable AppContainer row model
  NativeMethods.txt          CsWin32 API list
  NativeMethods.json         CsWin32 settings (AOT-safe, no runtime marshaling)
  Services/LoopbackService.cs Enumeration, reading, and saving exemptions via CsWin32 bindings
  ViewModels/MainViewModel.cs MVVM commands, filtering, dirty state, status
  Assets/                    Application icons and package artwork
  Package.appxmanifest       MSIX identity and capabilities
  app.manifest               Administrator execution level and DPI awareness
```

## License

MIT — see [LICENSE](LICENSE).
